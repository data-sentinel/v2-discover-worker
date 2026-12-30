# read_access.py - who can open an object: the readers of a file system's lists, and what is handed in
# (architect 2026-49-319, 2026-49-320, 2026-49-331 and 2026-49-399; contracts 2026.48.60.37 and .41)
#
# A reader turns what a source gives for one object into one form: its owner, and a tuple of lines in the order they
# are judged. The owner is not a line of the list: it has everything by owning the object.
#
#   a line  (who, can, allow, inherited, stopped, part, origin)
#     who        "uid:1042", "gid:2001", "user:name@domain", "group:name@domain", "sid:S-1-...", "role:name",
#                "everyone" (a file system's others, EVERYONE@, Windows' Everyone) or "public" (PostgreSQL). Those of
#                Microsoft's cloud: read_access_graph.py
#     can        the rights the line speaks of: r read, w change or delete the object, p change who may open it.
#                All three are full, else w or p is edit, else r is read
#     allow      True, or False for a denied line
#     inherited  True, False, or None where the source doesn't say
#     stopped    None, or what keeps the line from working: "folder" (one above the object is closed to them), "schema"
#     part       None, "columns": some of a table's columns only, or "link": a link gives it
#     origin     None, or the path of the folder an inherited line is set on, where the source has it
#
# Judging a person: go down the lines that are theirs (by name, by a group they are in, everyone's) and aren't stopped.
# For each of r, w and p, the first line that speaks of it decides. An object's owner has all three, unless a folder or a
# schema stops them.
#
# Nothing here writes a log line, opens a file of the data source or asks a directory.
import errno
import hashlib
import json
import os
import re
import struct
import threading

EVERYONE = "everyone"
PUBLIC = "public"
ORDER = "rwpx"
FLAG_OF = {"columns": "some_columns", "link": "by_link"}       # a line's part, as it is handed in
EXPAND_MAX = 200            # a group of which only some pass the folders above is written out person by person up to this
CACHE_MAX = 100000          # distinct (owner, group, mode, list, folders) combinations remembered at once
# what one call may carry, as agreed with the database (its note of 23 December to discovery)
MEMBERS_A_CALL = 20000      # members of groups; a larger group comes over several calls
WHOS_A_CALL = 20000         # people, groups and built-ins described
LINES_A_LIST = 2000
NAME_MAX = 400              # characters of a name, a sign-in name or an address: one longer is refused, and the call with it


class Unreadable(Exception):
    """An object's list couldn't be read. Its text is the reason's few words, never a name."""


def rights(s):
    s = set(s)
    return "".join(c for c in ORDER if c in s)


def level(can):
    return "full" if set("rwp") <= set(can) else "edit" if ("w" in can or "p" in can) else "read" if "r" in can else None


def line(who, can, allow=True, inherited=None, stopped=None, part=None, origin=None):
    return (who, can, allow, inherited, stopped, part, origin)


class Part(list):
    """Some of a group's members: there are others, who aren't known."""


def judge(lines, ids):
    """The rights a list gives someone whose whos (themselves and every group they are in) are ids. For the tests."""
    got = {}
    for who, can, allow, _inherited, stopped, _part, _origin in lines:
        if not stopped and (who in (EVERYONE, PUBLIC) or who in ids):
            for c in can:
                got.setdefault(c, allow)
    return rights(c for c, yes in got.items() if yes)


def line_doc(l):
    """A line as it is handed in: what the source doesn't say is left out."""
    who, can, allow, inherited, stopped, part, origin = l
    d = {"who": who, "can": can, "allow": allow}
    if inherited is not None:
        d["inherited"] = inherited
    if stopped is not None:
        d["stopped"] = stopped
    if part is not None:
        d["flags"] = [FLAG_OF[part]]
    if origin is not None:
        d["from"] = origin
    return d


def key(lines):
    """The list's key: the hash of its lines as they are handed in."""
    text = json.dumps([line_doc(l) for l in lines], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:32]


# ------------------------------------------------------------------------------------------------
# the mode, and a POSIX list
# ------------------------------------------------------------------------------------------------
FILE_BITS = ((4, "r"), (2, "w"))
PASS_BITS = ((1, "x"),)                 # what a folder above decides: who may pass through it


def parse_posix_acl(raw):
    """system.posix_acl_access: {"u", "g", "o": permission bits, "m": the mask or None, "users", "groups": {id: bits}}"""
    out = {"u": 0, "g": 0, "o": 0, "m": None, "users": {}, "groups": {}}
    if len(raw) < 4 or (len(raw) - 4) % 8 or struct.unpack_from("<I", raw)[0] != 2:
        raise ValueError("posix_acl")
    single = {0x01: "u", 0x04: "g", 0x10: "m", 0x20: "o"}
    for off in range(4, len(raw), 8):
        tag, perm, ident = struct.unpack_from("<HHI", raw, off)
        if tag == 0x02:
            out["users"][ident] = perm
        elif tag == 0x08:
            out["groups"][ident] = perm
        elif tag in single:
            out[single[tag]] = perm
        else:
            raise ValueError("posix_acl")
    return out


def mode_as_acl(mode):
    return {"u": mode >> 6 & 7, "g": mode >> 3 & 7, "o": mode & 7, "m": None, "users": {}, "groups": {}}


def posix_lines(uid, gid, acl, bits=FILE_BITS):
    """The kernel judges by the first class a person falls in: the owner, a named user, their groups taken together,
    others. A class that gives less than a later one would is therefore followed by a denied line for the difference."""
    mask = 7 if acl["m"] is None else acl["m"]
    if mask == 0:                       # a mask of nothing: Linux doesn't look at the list at all then, only at the mode
        acl = {"u": acl["u"], "g": 0, "o": acl["o"], "users": {}, "groups": {}}

    def can(perm):
        return rights(c for b, c in bits if perm & b)
    users = [("uid:%d" % u, can(p & mask)) for u, p in sorted(acl["users"].items()) if u != uid]
    by_gid = {gid: acl["g"] & mask}
    for g, p in acl["groups"].items():
        by_gid[g] = by_gid.get(g, 0) | (p & mask)
    groups = [("gid:%d" % g, can(p)) for g, p in sorted(by_gid.items())]
    others = can(acl["o"])
    lines = []
    later = set(others).union(*[set(c) for _g, c in groups])
    for who, c in users:
        if c:
            lines.append(line(who, c))
        less = rights(later - set(c))
        if less:
            lines.append(line(who, less, False))
    lines += [line(who, c) for who, c in groups if c]
    lines += [line(who, rights(set(others) - set(c)), False) for who, c in groups if set(others) - set(c)]
    if others:
        lines.append(line(EVERYONE, others))
    return tuple(lines)


# ------------------------------------------------------------------------------------------------
# an NFS version 4 list, and a Windows one: the same rights, bit for bit
# ------------------------------------------------------------------------------------------------
READ_DATA, WRITE_DATA, APPEND, EXECUTE = 0x1, 0x2, 0x4, 0x20
DELETE, WRITE_ACL, WRITE_OWNER = 0x10000, 0x40000, 0x80000
GENERIC_ALL, GENERIC_EXECUTE, GENERIC_WRITE, GENERIC_READ = 0x10000000, 0x20000000, 0x40000000, 0x80000000
INHERIT_ONLY = 0x08                     # a line that only passes down: it says nothing of the object itself


def mask_rights(mask, allow):
    """An allowed line edits by any right to write, add or delete. A denied line stops editing only when it refuses
    writing itself: to refuse only deleting doesn't."""
    c = ""
    if mask & (READ_DATA | GENERIC_READ | GENERIC_ALL):
        c += "r"
    if mask & (WRITE_DATA | GENERIC_WRITE | GENERIC_ALL) or (allow and mask & (APPEND | DELETE)):
        c += "w"
    if mask & (WRITE_ACL | GENERIC_ALL) or (allow and mask & WRITE_OWNER):
        c += "p"
    return c


def mask_pass(mask, _allow):
    return "x" if mask & (EXECUTE | GENERIC_EXECUTE | GENERIC_ALL) else ""


def parse_nfs4_acl(raw):
    """system.nfs4_acl (the protocol's own encoding): [(type, flags, mask, who as the server writes it)]"""
    n, off, out = struct.unpack_from(">I", raw)[0], 4, []
    for _ in range(n):
        kind, flags, mask, size = struct.unpack_from(">IIII", raw, off)
        off += 16
        who = raw[off:off + size]
        if len(who) != size:
            raise ValueError("nfs4_acl")
        off += size + (-size % 4)
        out.append((kind, flags, mask, who.decode("utf-8", "backslashreplace")))
    return out


def nfs4_lines(uid, gid, aces, resolve=None, bits=mask_rights):
    """resolve(is_group, name): the number of a name the host knows, or None. This attribute doesn't say whether a line
    is inherited (the protocol keeps that for its own attribute, which Linux doesn't show)."""
    owner = "uid:%d" % uid
    lines = []
    for kind, flags, mask, name in aces:
        if kind not in (0, 1) or flags & INHERIT_ONLY:       # an audit or an alarm line; a line that only passes down
            continue
        if name == "OWNER@":
            continue
        is_group = bool(flags & 0x40)
        if name == "GROUP@":
            who = "gid:%d" % gid
        elif name == "EVERYONE@":
            who = EVERYONE
        elif name.isdigit():
            who = ("gid:" if is_group else "uid:") + name
        else:
            num = resolve(is_group, name) if resolve else None
            who = ("group:" if is_group else "user:") + name if num is None else ("gid:%d" if is_group else "uid:%d") % num
        can = bits(mask, kind == 0)
        if can and who != owner:
            lines.append(line(who, can, kind == 0))
    return tuple(lines)


def _sid(raw, off):
    n = raw[off + 1]
    if raw[off] != 1 or n > 15:
        raise ValueError("sid")
    return "S-1-%d" % int.from_bytes(raw[off + 2:off + 8], "big") + "".join(
        "-%d" % s for s in struct.unpack_from("<%dI" % n, raw, off + 8))


def parse_descriptor(raw):
    """system.cifs_acl, a security descriptor: (owner SID, None for no list at all or [(type, flags, mask, SID)])"""
    if len(raw) < 20 or raw[0] != 1:
        raise ValueError("descriptor")
    control, owner, _group, _sacl, dacl = struct.unpack_from("<HIIII", raw, 2)
    aces = None
    if control & 0x0004 and dacl:
        size, count = struct.unpack_from("<HH", raw, dacl + 2)
        off, aces = dacl + 8, []
        for _ in range(count):
            kind, flags, length = struct.unpack_from("<BBH", raw, off)
            if length < 8 or off + length > dacl + size:
                raise ValueError("descriptor")
            known = kind in (0, 1, 9, 10)                    # allowed, denied, and the same with a condition
            aces.append((kind, flags, struct.unpack_from("<I", raw, off + 4)[0], _sid(raw, off + 8)) if known
                        else (kind, flags, 0, None))
            off += length
    return (_sid(raw, owner) if owner else None), aces


# the built-ins and the well-known groups, by the contract's codes. Those a person or a group stands for everyone with
# (Everyone, Authenticated Users, a server's Users) and those that are no one's account are built-ins
WELL_KNOWN = {"S-1-5-11": ("builtin", "authenticated_users"), "S-1-5-18": ("builtin", "system"),
              "S-1-3-0": ("builtin", "creator_owner"), "S-1-5-32-545": ("builtin", "users"),
              "S-1-5-32-544": ("group", "administrators"), "S-1-5-32-546": ("group", "guests")}
BY_LAST_NUMBER = {"512": ("group", None), "513": ("group", "domain_users"), "514": ("group", "guests")}
SID_EVERYONE, SID_CREATOR, SID_OWNER_RIGHTS = "S-1-1-0", "S-1-3-0", "S-1-3-4"


def ntfs_lines(aces):
    """No list at all lets everyone in. An empty one lets in only the owner, who can change it."""
    if aces is None:
        return (line(EVERYONE, "rwp", inherited=False),)
    lines = []
    for kind, flags, mask, sid in aces:
        if sid is None or flags & INHERIT_ONLY or sid == SID_CREATOR:    # Creator Owner on an object is no one
            continue
        if kind in (9, 10):
            raise Unreadable("it depends on a condition")               # on claims the list doesn't hold
        if sid == SID_OWNER_RIGHTS:                                     # what the owner has; the owner is said on the object
            continue
        can = mask_rights(mask, kind == 0)
        if can:
            lines.append(line(EVERYONE if sid == SID_EVERYONE else "sid:" + sid, can, kind == 0, bool(flags & 0x10)))
    return tuple(lines)


# ------------------------------------------------------------------------------------------------
# the folders above an object
# ------------------------------------------------------------------------------------------------
def gate(owner, lines):
    """A folder's pass lines as what they mean for what is under it: None when everyone may pass, else the lines that say
    who may, the owner first."""
    if any(l[0] == EVERYONE and l[2] for l in lines) and all(l[2] for l in lines):
        return None
    return (line(owner, "x"),) + lines


class Passing(object):
    """Who passes the folders above an object. True, False, or None when it turns on who is in a group and that isn't
    known. members(who): a group's whos, or None when they aren't known."""

    def __init__(self, members):
        self.members = members
        self._sets = {}

    def _in_group(self, who, group):
        s = self._sets.get(group, 0)
        if s == 0:
            m = self.members(group)
            s = self._sets[group] = None if m is None else frozenset(m)
        return None if s is None else who in s

    def one(self, who, g):
        """One folder's lines, for one person: the first line that is theirs decides."""
        maybe = set()
        for l in g:
            theirs = True if l[0] in (who, EVERYONE) else \
                self._in_group(who, l[0]) if l[0].startswith(("gid:", "group:")) else False
            if theirs:
                return l[2] if maybe <= {l[2]} else None
            if theirs is None:
                maybe.add(l[2])
        return False if maybe <= {False} else None

    def group(self, who, g):
        """One folder's lines, for a group as a whole."""
        people = self.members(who)
        if people is not None:
            each = {self.one(p, g) for p in people}
            return True if each == {True} else False if each == {False} else None
        maybe = set()
        for l in g:
            if l[0] in (who, EVERYONE):
                return l[2] if maybe <= {l[2]} else None
            if l[0].startswith(("gid:", "group:")) or not l[2]:
                maybe.add(l[2])         # some of them may be in that group, or be the person denied
            # a named person allowed: a few of them at most, and they have the folder's own line, not this group's
        return False if maybe <= {False} else None

    def all(self, who, gates):
        if who == "uid:0":
            return True                 # root on a local disk; whether a server lets it can't be seen from here
        result = True
        person = who.startswith(("uid:", "user:"))
        for g in gates:
            ok = self.one(who, g) if person else self.group(who, g)
            if ok is False:
                return False
            if ok is None:
                result = None
        return result

    def some_of(self, who, gates):
        """The people of a group who pass, when only some do and they are few enough to be written out; else None."""
        people = self.members(who)
        if people is None:
            return None
        passing = [p for p in sorted(people) if self.all(p, gates)]
        return passing if len(passing) <= EXPAND_MAX else None


def narrow(owner, lines, gates, passing):
    """An object's own lines, with those a folder above stops marked "folder". Where everyone is stopped, whoever the
    folders do let pass gets a line of their own at everyone's level. A line that can't be settled is left as it is."""
    if not gates:
        return lines
    out, extra = [], []
    for l in lines:
        who, can, allow, inherited, _stopped, part, _origin = l
        if not allow:
            out.append(l)
            continue
        if who != EVERYONE:
            ok = passing.all(who, gates)
            if ok is None and who.startswith("gid:"):
                some = passing.some_of(who, gates)
                if some is not None:                         # some of the group pass: they get lines of their own
                    out += [line(p, can, True, inherited, None, part) for p in some if p != owner]
                    ok = False
            out.append(line(who, can, True, inherited, "folder", part) if ok is False else l)
            continue
        closed = [g for g in gates if not any(x[0] == EVERYONE and x[2] for x in g)]
        if not closed:                                       # everyone passes but some, denied by name or by group
            denied = []
            for d in sorted({x[0] for g in gates for x in g if not x[2]}):
                people = None if d.startswith("uid:") else passing.members(d)
                if people is None:
                    denied += [d] if passing.all(d, gates) is not True else []
                else:
                    denied += [p for p in sorted(people) if passing.all(p, gates) is False]
            out = [line(d, "rwp", False) for d in dict.fromkeys(denied) if d != owner] + out
            out.append(l)
            continue
        out.append(line(who, can, True, inherited, "folder", part))
        for a in closed[0]:
            if not a[2]:
                continue
            ok = passing.all(a[0], gates)
            some = passing.some_of(a[0], gates) if ok is None and a[0].startswith("gid:") else None
            if some is not None:
                extra += [line(p, can, True, inherited, None, part) for p in some]
            elif ok is not False:
                extra.append(line(a[0], can, True, inherited, None, part))
    for e in extra:
        if e[0] != owner and not any(l[0] == e[0] and l[2] and not l[4] and set(e[1]) <= set(l[1]) for l in out):
            out.append(e)
    return tuple(out)


# ------------------------------------------------------------------------------------------------
# names, and who is in a group, from files in the form of passwd and group
# ------------------------------------------------------------------------------------------------
BY_NUMBER_MARK = "# data-sentinel names-by-number"      # the first line of a passwd file deploy/names_by_number.sh wrote


def read_rows(path, fields):
    """(rows with a number in the third field, how the file was made): (None, None) when it isn't there or can't be read."""
    if not path:
        return None, None
    rows, by_number = [], False
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for text in f:
                if text.startswith("#"):
                    by_number = by_number or text.startswith(BY_NUMBER_MARK)
                    continue
                row = text.rstrip("\n").split(":")
                if len(row) >= fields and row[2].isdigit():
                    rows.append(row)
    except OSError:
        return None, None
    return rows, by_number


class HostNames(object):
    """The host's users and groups. A group's members are the people its own row names and the people whose first group it
    is, so they are known only when both files are there, the group has a row, someone is in it, and everyone its row
    names has a number. An empty group is not known: a directory that keeps its members back prints it the same way.
    A passwd file made by number lists only the people asked for, so a group that is the first group of any of them isn't
    known either: others may have it too."""

    def __init__(self, passwd_path=None, group_path=None):
        users, by_number = read_rows(passwd_path, 4)
        groups, _by = read_rows(group_path, 4)
        self.users, self.groups = users is not None, groups is not None       # which files could be read
        self.uid_name, self.name_uid, self.gid_name, self.name_gid = {}, {}, {}, {}
        for u in users or ():
            self.uid_name.setdefault(int(u[2]), u[0])
            self.name_uid.setdefault(u[0], int(u[2]))
        self._members, self._unknown = {}, set()
        for g in groups or ():
            gid = int(g[2])
            self.gid_name.setdefault(gid, g[0])
            self.name_gid.setdefault(g[0], gid)
            m = self._members.setdefault(gid, set())
            for name in filter(None, (n.strip() for n in g[3].split(","))):
                if name in self.name_uid:
                    m.add(self.name_uid[name])
                else:
                    self._unknown.add(gid)
        for u in users or ():
            if u[3].isdigit() and int(u[3]) in self._members:
                self._members[int(u[3])].add(int(u[2]))
                if by_number:
                    self._unknown.add(int(u[3]))

    def members(self, gid):
        """A group's members' numbers, or None when they aren't known."""
        if not (self.users and self.groups) or gid in self._unknown:
            return None
        return self._members.get(gid) or None

    def resolve(self, is_group, name):
        """The number of a name a version 4 list gives, with or without its domain."""
        return (self.name_gid if is_group else self.name_uid).get(re.sub(r"@.*$", "", name))


class FileWhos(object):
    """A file system's people and groups, as they are handed in. owners: the walk's OwnerResolver."""
    open_all = ()

    def __init__(self, owners):
        self.owners = owners

    def describe(self, who):
        if who == EVERYONE:
            return {"who": who, "kind": "builtin", "code": "everyone"}
        prefix, _colon, ident = who.partition(":")
        name = code = None
        if prefix == "uid":
            kind, name = "person", self.owners.user(int(ident))[0]
        elif prefix == "gid":
            kind, name = "group", self.owners.group(int(ident))[0]
        elif prefix in ("user", "group"):
            kind, name = "person" if prefix == "user" else "group", ident
        else:                           # a SID
            kind, code = WELL_KNOWN.get(ident) or (None, None)
            if kind is None and ident.startswith("S-1-5-21-") and ident.count("-") == 7:
                kind, code = BY_LAST_NUMBER.get(ident.rsplit("-", 1)[1]) or (None, None)
            kind = kind or "unknown"
            name = self.owners.sid(ident)[0]
        d = {"who": who, "kind": kind}
        if name:
            d["name"] = name
        if code:
            d["code"] = code
        return d

    def is_group(self, who):
        return self.describe(who)["kind"] == "group"

    def members(self, who):
        """A group's members as whos, or None when they aren't known."""
        if not who.startswith("gid:"):
            return None
        m = self.owners.host.members(int(who[4:]))
        return None if m is None else ["uid:%d" % u for u in sorted(m)]


# ------------------------------------------------------------------------------------------------
# what is handed in
# ------------------------------------------------------------------------------------------------
class Pages(object):
    """The calls that go before a batch: who opens everything on the server, the members of the groups the batch is the
    first to name, those of the groups inside them, and whoever these name."""

    def __init__(self, book):
        self.book, self.done, self.told = book, [], set()
        self._page, self._members, self._whos = None, 0, 0
        self._given = set()

    def _open(self, whos=1, members=0):
        """The page in hand, or a new one when it hasn't room for so many more."""
        if self._page is None or self._whos + whos > WHOS_A_CALL or self._members + members > MEMBERS_A_CALL:
            self._page, self._members, self._whos = {}, 0, 0
            self.done.append(self._page)
        return self._page

    def _tell(self, whos):
        new = [w for w in dict.fromkeys(whos) if w not in self.book._sent_whos and w not in self.told]
        if new:
            self.told.update(new)
            self._whos += len(new)
            self._page.setdefault("whos", []).extend(self.book.whos.describe(w) for w in new)

    def whos(self, whos):
        self._page = None
        self._open(len(whos))
        self._tell(whos)

    def open_all(self, everywhere):
        self._open(len(everywhere))["open_all"] = [{"who": w, "can": c} for w, c in everywhere]
        self._tell([w for w, _c in everywhere])
        self.groups([w for w, _c in everywhere if self.book.whos.is_group(w)])

    def groups(self, groups):
        source, seen = self.book.whos, set(groups)
        todo = list(dict.fromkeys(groups))
        while todo:
            g = todo.pop(0)
            if g in self._given:
                continue
            self._given.add(g)
            members = source.members(g)
            if members is None:
                self._open(1, 1).setdefault("groups", []).append({"who": g, "known": False})
                self._tell([g])
                self._members += 1
                continue
            at = 0
            while True:
                page = self._open(min(len(members) - at, 1000) + 1, min(len(members) - at, 1000) + 1)
                room = min(MEMBERS_A_CALL - self._members, WHOS_A_CALL - self._whos - 1)
                part = members[at:at + room]
                at += len(part)
                doc = {"who": g, "known": "part" if isinstance(members, Part) else True, "members": part}
                if at < len(members):
                    doc["more"] = True
                page.setdefault("groups", []).append(doc)
                self._tell([g] + part)
                self._members += max(1, len(part))
                for m in part:
                    if m not in seen and m not in self.book._sent_groups and source.is_group(m):
                        seen.add(m)
                        todo.append(m)
                if at >= len(members):
                    break


class AccessBook(object):
    """What one claim has read of who can open what, and what the database already has of it. The walk's threads keep
    lists in it; the hand-in asks it what must go with a batch. A list, a person or a group goes once in a claim.

    whos: describe(who) -> its document; is_group(who): whether it has members to hand in here; members(who) -> [who], a Part of
    them, or None when they aren't known; open_all: [(who, can)]"""

    def __init__(self, whos):
        self.whos = whos
        self._lock = threading.Lock()
        self._lines = {}                # key -> lines, until the database has the list
        self._sent_lists, self._sent_whos, self._sent_groups = set(), set(), set()
        self._open_all_sent = not whos.open_all
        self.read = 0                   # lists read
        self.lines = 0                  # the lines of the distinct lists
        self.unread = {}                # why -> objects whose list couldn't be read
        self.people = self.groups = self.not_known = 0      # handed in

    # ---- the walk's threads
    def keep(self, lines):
        """The list's key; the list is kept until the database has it. Raises Unreadable for one too long to hand in."""
        if len(lines) > LINES_A_LIST:
            raise Unreadable("it has more than %d lines" % LINES_A_LIST)
        k = key(lines)
        with self._lock:
            if k not in self._lines and k not in self._sent_lists:
                self._lines[k] = lines
                self.lines += len(lines)
        return k

    def count(self, n=1):
        with self._lock:
            self.read += n

    def couldnt(self, why):
        with self._lock:
            self.unread[why] = self.unread.get(why, 0) + 1

    # ---- the hand-in
    def for_batch(self, elements):
        """(pages, access): the calls that go before this batch, each a v_access with no objects, and the batch's own
        v_access, or None when it needs none. Whoever is named is described in the same call or an earlier one. Nothing
        is taken as sent until sent() says so."""
        with self._lock:
            keys = [k for k in dict.fromkeys(e.get("access") for e in elements) if k and k not in self._sent_lists]
            lists = [(k, self._lines[k]) for k in keys]
        named = dict.fromkeys(l[0] for _k, lines in lists for l in lines)
        named.update(dict.fromkeys(e["owner_who"] for e in elements if e.get("owner_who")))
        pages = Pages(self)
        if not self._open_all_sent:
            pages.open_all(self.whos.open_all)
        pages.groups([w for w in named if w not in self._sent_groups and self.whos.is_group(w)])
        rest = [w for w in named if w not in self._sent_whos and w not in pages.told]
        while len(rest) > WHOS_A_CALL:                      # never in practice: 10,000 objects of as many owners and more
            pages.whos(rest[:WHOS_A_CALL])
            rest = rest[WHOS_A_CALL:]
        access = {}
        if lists:
            access["lists"] = [{"key": k, "lines": [line_doc(l) for l in lines]} for k, lines in lists]
        if rest:
            access["whos"] = [self.whos.describe(w) for w in rest]
        return pages.done, access or None

    def sent(self, access):
        """The database has this v_access."""
        if not access:
            return
        with self._lock:
            for l in access.get("lists", ()):
                self._sent_lists.add(l["key"])
                self._lines.pop(l["key"], None)
            for w in access.get("whos", ()):
                self._sent_whos.add(w["who"])
                self.people += w["kind"] == "person"
                self.groups += w["kind"] == "group"
            for g in access.get("groups", ()):
                if not g.get("more"):
                    self._sent_groups.add(g["who"])
                    self.not_known += not g["known"]
            if "open_all" in access:
                self._open_all_sent = True

    def has(self, access):
        """The database has these people and groups, and the groups' members, from the directory: a list that names one needs
        no more of it."""
        with self._lock:
            self._sent_whos.update(w["who"] for w in access.get("whos", ()))

    def numbers(self):
        """The user and group numbers handed in: {"u": {...}, "g": {...}}."""
        with self._lock:
            return {"u": {int(w[4:]) for w in self._sent_whos if w.startswith("uid:")},
                    "g": {int(w[4:]) for w in self._sent_whos if w.startswith("gid:")}}

    def counts(self):
        """For the log: counts only."""
        with self._lock:
            out = {"read": self.read, "lists": len(self._sent_lists), "lines": self.lines, "people": self.people,
                   "groups": self.groups, "members_not_known": self.not_known, "unread": sum(self.unread.values())}
            for why, n in sorted(self.unread.items()):
                out["unread_" + re.sub(r"[^a-z0-9]+", "_", why.lower()).strip("_")] = n
            return out


def error_words(name):
    """An error's name (EACCES) as the reason's few words, as the system says it. Never a path."""
    code = getattr(errno, name, None)
    return os.strerror(code).lower() if code else "unknown error"
