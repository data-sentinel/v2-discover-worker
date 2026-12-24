# read_access_pg.py - who can open a table: the PostgreSQL reader (architect 2026-49-319 §1.3; contract 2026.48.60.37)
#
# From the catalog, in the walk's own session. No row of a table is read. Read once a walk: the roles, and who is in
# which. Read once a schema: who may use it. Read with each page of tables: each table's owner and grants.
# The lines are read_access's. "public" is PUBLIC; a role is "role:<name>".
import threading

import read_access as ra

ROLES_SQL = "select oid, rolname, rolcanlogin, rolsuper from pg_roles"
MEMBERS_SQL_16 = "select roleid, member, inherit_option, set_option from pg_auth_members"
MEMBERS_SQL = ("select m.roleid, m.member, r.rolinherit, true from pg_auth_members m "
               "join pg_roles r on r.oid = m.member")
OWNER_SQL = "select datdba from pg_database where datname = current_database()"
SCHEMA_SQL = ("select a.grantee from pg_namespace n "
              "cross join lateral aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a "
              "where n.oid = %s and a.privilege_type = 'USAGE'")
# a page's tables: each one's owner and marks; then each distinct set of grants once
TABLES_SQL = ("select c.oid, c.relowner, c.relacl::text, c.relrowsecurity, "
              "exists (select 1 from pg_attribute k where k.attrelid = c.oid and k.attacl is not null and not k.attisdropped) "
              "from pg_class c where c.oid = any(%s::oid[])")
GRANTS_SQL = ("select x.oid, a.grantee, string_agg(a.privilege_type, ',') "
              "from (select distinct on (relowner, relacl::text) oid, relacl, relowner from pg_class where oid = any(%s::oid[])) x "
              "cross join lateral aclexplode(coalesce(x.relacl, acldefault('r', x.relowner))) a group by 1, 2")
COLUMNS_SQL = ("select k.attrelid, a.grantee, string_agg(distinct a.privilege_type, ',') "
               "from pg_attribute k cross join lateral aclexplode(k.attacl) a "
               "where k.attrelid = any(%s::oid[]) and k.attacl is not null and not k.attisdropped group by 1, 2")
# the roles PostgreSQL itself lets read or write every table, with no grant on any
EVERYWHERE = {"pg_read_all_data": "r", "pg_write_all_data": "w"}
PUBLIC = 0                              # the grantee's oid for PUBLIC


def can_of(privileges):
    p = set(privileges.split(","))
    return ra.rights(("r" if "SELECT" in p else "") + ("w" if p & {"INSERT", "UPDATE", "DELETE", "TRUNCATE"} else ""))


class Roles(object):
    """The server's roles, and who is in which. Also how they are handed in (read_access.AccessBook's whos)."""

    def __init__(self, query, version):
        self.name, self.oid, self.login, self.superusers = {}, {}, set(), set()
        for oid, name, login, superuser in query(ROLES_SQL):
            self.name[oid] = name
            self.oid[name] = oid
            if login:
                self.login.add(oid)
            if superuser:
                self.superusers.add(oid)
        # a membership that neither passes its rights on nor lets the member take the role gives nothing
        rows = [r for r in query(MEMBERS_SQL_16 if version >= 160000 else MEMBERS_SQL) if r[2] or r[3]]
        if "pg_database_owner" in self.oid:                 # its one member is the database's owner: in no table
            rows.append((self.oid["pg_database_owner"], query(OWNER_SQL)[0][0], True, True))
        self._inherits, self._members = {}, {}
        for role, member, inherit, _set in rows:
            self._members.setdefault(role, set()).add(member)
            if inherit:
                self._inherits.setdefault(member, set()).add(role)
        self._has, self._under = {}, {}
        self.open_all = tuple([(self.who(o), "rwp") for o in sorted(self.superusers)]
                              + [(self.who(self.oid[n]), c) for n, c in sorted(EVERYWHERE.items()) if n in self.oid])

    # ---- as handed in
    def who(self, oid):
        return ra.PUBLIC if oid == PUBLIC else "role:" + self.name.get(oid, "#%d" % oid)

    def describe(self, who):
        if who == ra.PUBLIC:
            return {"who": who, "kind": "builtin", "code": "public"}
        name = who[5:]
        login = self.oid.get(name) in self.login
        return {"who": who, "kind": "person" if login else "group", "name": name, "signs_in": login}

    def is_group(self, who):
        """A role whose members are handed in: one that can't sign in, or one that can and has members all the same."""
        oid = self.oid.get(who[5:]) if who != ra.PUBLIC else None
        return oid is not None and (oid not in self.login or oid in self._members)

    def members(self, who):
        return sorted(self.who(m) for m in self._members.get(self.oid.get(who[5:]), ()))

    # ---- what a role has
    def has(self, oid):
        """The roles whose rights this role has without asking: itself, those it inherits, and everyone's."""
        hit = self._has.get(oid)
        if hit is None:
            hit, todo = {PUBLIC, oid}, [oid]
            while todo:
                for r in self._inherits.get(todo.pop(), ()):
                    if r not in hit:
                        hit.add(r)
                        todo.append(r)
            self._has[oid] = hit
        return hit

    def under(self, oid):
        """Everyone in the role, nested."""
        hit = self._under.get(oid)
        if hit is None:
            hit, todo = set(), [oid]
            while todo:
                for m in self._members.get(todo.pop(), ()):
                    if m not in hit:
                        hit.add(m)
                        todo.append(m)
            self._under[oid] = hit
        return hit


def table_access(roles, owner, grants, usage, columns=()):
    """(owner stopped, lines). grants, columns: {grantee oid: rights}; usage: the grantees who may use the schema."""
    usage = set(usage) | {roles.oid[n] for n in EVERYWHERE if n in roles.oid}      # both may use every schema

    def enters(oid):
        return bool(roles.has(oid) & usage)
    columns = dict(columns)
    rows = [(owner, "rwp", None)]
    rows += [(g, c, None) for g, c in sorted(grants.items()) if c and g != owner]
    rows += [(g, c, "columns") for g, c in sorted(columns.items()) if c and g != owner and set(c) - set(grants.get(g, ""))]
    stopped, lines = None, []
    for g, can, part in rows:
        if g == PUBLIC:
            ok = PUBLIC in usage
            others = [] if ok else sorted(usage)
        else:
            ok = enters(g)
            others = [] if ok else sorted(m for m in roles.under(g) if enters(m) and m not in roles.superusers)
        if g == owner:
            stopped = None if ok else "schema"
        else:
            lines.append(ra.line(roles.who(g), can, True, False, None if ok else "schema", part))
        # stopped at the schema, but some who have the grant enter it by another role: they get lines of their own, the
        # topmost alone, as whoever is in them follows
        top = [m for m in others if m != owner and not any(m in roles.under(o) for o in others if o != m)]
        lines += [ra.line(roles.who(m), can, True, False, None, part) for m in top]
    return stopped, tuple(dict.fromkeys(lines))


class Reader(object):
    """query(sql, args=None) -> rows. One for a walk, shared by its threads."""

    def __init__(self, query, version):
        self.query, self.version = query, version
        self._roles = None
        self._usage, self._of, self._lists = {}, {}, {}
        self._lock = threading.RLock()

    @property
    def roles(self):
        with self._lock:
            if self._roles is None:
                self._roles = Roles(self.query, self.version)
            return self._roles

    def page(self, schema_oid, oids):
        """{table oid: (owner who, owner stopped, lines, row-level security on)}"""
        with self._lock:
            roles = self.roles
            if schema_oid not in self._usage:
                self._usage[schema_oid] = frozenset(r[0] for r in self.query(SCHEMA_SQL, (schema_oid,)))
            usage = self._usage[schema_oid]
            tables = self.query(TABLES_SQL, (oids,))
            by_oid = {t: (o, acl) for t, o, acl, _r, _c in tables}
            new = {k for k in by_oid.values() if k not in self._of}
            if new:
                got = {k: {} for k in new}                       # every grant taken back, the owner's included: none
                for t, g, p in self.query(GRANTS_SQL, ([t for t, k in by_oid.items() if k in new],)):
                    got[by_oid[t]][g] = can_of(p)
                self._of.update(got)
            some = {}
            with_columns = [t for t, _o, _a, _r, c in tables if c]
            if with_columns:
                for t, g, p in self.query(COLUMNS_SQL, (with_columns,)):
                    some.setdefault(t, {})[g] = can_of(p)
            out = {}
            for t, owner, acl, row_security, _c in tables:
                k = (owner, acl, usage, frozenset(some.get(t, {}).items()))
                hit = self._lists.get(k)
                if hit is None:
                    if len(self._lists) >= ra.CACHE_MAX:
                        self._lists.clear()
                    hit = self._lists[k] = table_access(roles, owner, self._of[(owner, acl)], usage, some.get(t, {}))
                out[t] = (roles.who(owner), hit[0], hit[1], bool(row_security))
            return out

    def done_with(self, schema_oid):
        with self._lock:
            self._usage.pop(schema_oid, None)
