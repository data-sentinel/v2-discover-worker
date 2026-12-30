# read_access_graph.py - who can open a file of SharePoint or OneDrive: Graph's permissions as the lines read_access.py hands in
# (architect 2026-49-388 §7, 2026-49-389 §4 and 2026-49-399; contract 2026.48.60.41 §3)
#
# One answer of /permissions is all of who can open one item: what was set on it and what it takes from above. SharePoint only
# ever allows, so the lines' order says nothing: they are put in one order, so that one list has one key.
#
#   who                         is
#   ms:<object ID>              a person, a guest or a group of the directory
#   mail:<address>              a person named on a link, or known to a site, without an ID in the directory
#   site:<site ID>:<number>     a site's own group, or such a person without an address
#   anyone_with_link            anyone with the link
#   organization_with_link      people in the organization with the link
#   everyone_except_external    everyone except external users
#   everyone                    everyone, guests who have signed in among them
#
# An application is on a list too. It isn't a person who can open the file: it is left out, and counted.
#
# A link to named people is a line for each of them. A link's own address and its share ID open the file: they are never
# kept, handed in or logged.
#
# A level a site made itself is "r": that it opens the file is sure, and Graph doesn't say what more it allows.
#
# Where a line comes from: Microsoft's documentation says SharePoint doesn't give inheritedFrom, and answers of real tenants
# show it, often empty. So it is used when it is there; without it, a line that the folder above doesn't have was set here,
# and of any other nothing is said.
#
# A site's own groups: Graph doesn't list who is in one, and SharePoint's own service wants a certificate. The members group of
# a site that belongs to a Microsoft 365 group has that group in it, and its owners group the group's owners: these are handed
# in, as some of the members. Of every other group of a site the members aren't known (Kevin, 29 December 2026).
import re

import read_access as ra

LINK_ANYONE = "anyone_with_link"
LINK_ORGANIZATION = "organization_with_link"
EVERYONE_BUT_GUESTS = "everyone_except_external"
BUILTIN = frozenset((LINK_ANYONE, LINK_ORGANIZATION, EVERYONE_BUT_GUESTS, ra.EVERYONE))
AN_APP = "app"                      # what of() answers for an application
# what may be asked of a permission, and no more: a link's webUrl and shareId come with "link" and are dropped at once
SELECT = "id,roles,link,grantedToV2,grantedToIdentitiesV2,inheritedFrom,expirationDateTime"
CAN = {"read": "r", "write": "rw", "owner": "rwp"}
_MEMBERSHIP = "|membership|"            # before a sign-in name, in how SharePoint writes a person's sign-in
CAN_LEVEL = {"full control": "rwp", "manage hierarchy": "rwp", "design": "rw", "edit": "rw", "contribute": "rw",
             "approve": "rw", "read": "r", "restricted read": "r", "view only": "r", "restricted view": "r"}
NO_LEVEL = frozenset(("limited access", "web-only limited access"))     # a way through to something below, not to this item
GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_GUID = re.compile("^" + GUID + "$")
_NUMBER = re.compile(r"^[0-9]{1,18}$")              # as a who holds them: any other form is refused, and the call with it
_ADDRESS = re.compile(r"^[^\s@]+@[^\s@]+$")
# how SharePoint writes a sign-in: the directory's groups come as claims
_CLAIM_GROUP = re.compile(r"^c:0[a-z0-9.]*\.c\|(?:tenant|federateddirectoryclaimprovider)\|(" + GUID + r")(_o)?$")
_CLAIM_ALL_BUT_GUESTS = "|spo-grid-all-users/"
_CLAIM_EVERYONE = frozenset(("c:0(.s|true", "c:0!.s|windows"))


def can_of(roles):
    """The rights of a permission's roles, or "" for none. A level the site made itself gives what is sure: reading."""
    can = set()
    for role in roles or ():
        r = str(role).strip().lower()
        if r in CAN:
            can.update(CAN[r])
            continue
        r = r[3:] if r.startswith("sp.") else r
        if r not in NO_LEVEL:
            can.update(CAN_LEVEL.get(r, "r"))
    return ra.rights(can)


class CloudWhos(object):
    """The people, groups and links the walk's lists name, as they are handed in. directory_there: the database has the
    tenant's directory from an earlier run. A name that a site remembers can be an old one, so it isn't given over the
    directory's: only who it is."""
    open_all = ()

    def __init__(self, directory_there=False):
        self._docs = {}
        self.directory_there = directory_there
        self.site_names = {}        # site -> its name
        self.in_groups = {}         # a site's group -> some of its members

    def add(self, who, kind, name=None, sign_in_name=None, guest=False):
        d = self._docs.get(who)
        if d is None:
            d = self._docs[who] = {"who": who, "kind": kind}
            if who.startswith("site:"):
                site = who.split(":")[1]
                if self.site_names.get(site):
                    d["site_name"] = str(self.site_names[site])[:ra.NAME_MAX]
                if kind == "group":
                    d["group_kind"] = "site"
        if name and "name" not in d:
            d["name"] = str(name)[:ra.NAME_MAX]
        if guest:
            d["guest"] = True
        if sign_in_name and "sign_in_name" not in d and len(str(sign_in_name)) <= ra.NAME_MAX:
            d["sign_in_name"] = str(sign_in_name)
        return who

    def describe(self, who):
        if who in BUILTIN:
            return {"who": who, "kind": "builtin", "code": who}
        d = self._docs.get(who) or {"who": who, "kind": "unknown"}
        if self.directory_there and who.startswith("ms:"):
            return {"who": who, "kind": d["kind"]}
        return dict(d)

    # who is in a group of the directory is the directory's to say: only a site's own groups have members here
    def is_group(self, who):
        return who.startswith("site:") and self.describe(who)["kind"] == "group"

    def members(self, who):
        some = self.in_groups.get(who)
        return ra.Part(some) if some else None

    # ---- one identity of Graph's
    def of(self, identity, site):
        """The who an identity set names, or None when it names nobody. site: whose own groups its numbers are."""
        identity = identity if isinstance(identity, dict) else {}
        site_group, site_user = identity.get("siteGroup") or {}, identity.get("siteUser") or {}
        group, user, app = identity.get("group") or {}, identity.get("user") or {}, identity.get("application") or {}
        login = str(site_user.get("loginName") or site_group.get("loginName") or "").strip().lower()
        if login in _CLAIM_EVERYONE:
            return ra.EVERYONE
        if _CLAIM_ALL_BUT_GUESTS in login:
            return EVERYONE_BUT_GUESTS
        claim = _CLAIM_GROUP.match(login)
        name = next((x.get("displayName") for x in (group, user, site_group, site_user, app) if x.get("displayName")), None)
        if claim and not claim.group(2):
            return self.add("ms:" + claim.group(1), "group", name)
        number = next((str(x["id"]) for x in (site_group, site_user) if _NUMBER.match(str(x.get("id") or ""))), None)
        if claim and number:                        # a Microsoft 365 group's owners: not the whole group
            return self.add("site:%s:%s" % (site, number), "group", name)
        ident = str(group.get("id") or "").lower()
        if _GUID.match(ident):
            return self.add("ms:" + ident, "group", name)
        guest = "#ext#" in login or "urn%3aspo%3aguest" in login or "urn:spo:guest" in login
        signs_in_as = login.rpartition("|")[2] if _MEMBERSHIP in login and "@" in login and not guest else None
        ident = str(user.get("id") or "").lower()
        if _GUID.match(ident):
            return self.add("ms:" + ident, "person", name, signs_in_as, guest)
        if site_group and number:
            return self.add("site:%s:%s" % (site, number), "group", name)
        address = str(user.get("email") or site_user.get("email") or "").strip().lower()
        if _ADDRESS.match(address) and len(address) <= 320:
            return self.add("mail:" + address, "person", name, signs_in_as, guest)
        if number:
            return self.add("site:%s:%s" % (site, number), "person", name, signs_in_as, guest)
        return AN_APP if app.get("id") else None

    # ---- a team site's own groups
    def team_site(self, site, group, permissions, owners):
        """What a Microsoft 365 group gives its site's own groups. permissions: the list of the site's own library, where the one
        group of the site that may write is its members group, and the one that owns it its owners group; two of either, and
        nothing is said."""
        by_role = {"rw": set(), "rwp": set()}
        for p in permissions or ():
            who = self.of(p.get("grantedToV2"), site)
            can = can_of(p.get("roles"))
            if who and can in by_role and self.is_group(who) and (p.get("grantedToV2") or {}).get("siteGroup"):
                by_role[can].add(who)
        if len(by_role["rw"]) == 1:
            self.in_groups[by_role["rw"].pop()] = ["ms:" + group]
        if len(by_role["rwp"]) == 1 and owners:
            self.in_groups[by_role["rwp"].pop()] = list(owners)


def order(lines):
    return tuple(sorted(lines, key=lambda l: (l[0], l[1], str(l[3]), str(l[5]), str(l[6]))))


def lines_of(permissions, whos, site):
    """The lines of an item's permissions: (lines, how many permissions named nobody, how many an application)."""
    lines, nobody, apps = {}, 0, 0
    says = any(p.get("inheritedFrom") is not None for p in permissions or ())
    for p in permissions or ():
        can = can_of(p.get("roles"))
        if not can:
            continue
        inherited = True if p.get("inheritedFrom") is not None else False if says else None
        part = None
        link = p.get("link") if isinstance(p.get("link"), dict) else None
        named = []
        if link is not None:
            scope = str(link.get("scope") or "").lower()
            part = "link"
            if scope == "anonymous":
                named = [LINK_ANYONE]
            elif scope == "organization":
                named = [LINK_ORGANIZATION]
            elif scope == "existingaccess":
                continue                            # opens nothing to anyone who couldn't
            else:
                named = [whos.of(i, site) for i in p.get("grantedToIdentitiesV2") or ()]    # none: it names nobody yet
        else:
            named = [whos.of(p.get("grantedToV2"), site)]
        for who in named:
            if who is None or who is AN_APP:
                nobody += who is None
                apps += who is AN_APP
                continue
            k = (who, inherited, part)
            lines[k] = ra.rights(lines.get(k, "") + can)
    return order(ra.line(who, can, True, inherited, None, part) for (who, inherited, part), can in lines.items()), nobody, apps


def from_above(lines, above):
    """An item's lines with where each is from, as far as the list of the folder it is in (above) tells. above: None when that
    list isn't known."""
    if above is None:
        return lines
    there, whole = {}, {}
    for l in above:
        there.setdefault((l[0], l[1], l[5]), l[6])
        whole[(l[0], l[5])] = ra.rights(whole.get((l[0], l[5]), "") + l[1])
    out = []
    for who, can, allow, inherited, stopped, part, origin in lines:
        if inherited is None and not set(can) <= set(whole.get((who, part), "")):
            inherited = False                       # more than the folder above gives: set here
        if inherited:
            origin = there.get((who, can, part))
        out.append(ra.line(who, can, allow, inherited, stopped, part, origin))
    return order(out)


def passed_down(lines, path):
    """A folder's lines as what lies under it has them: all inherited, those set on it from its path. path is None when that
    isn't known."""
    merged = {}
    for who, can, allow, inherited, stopped, part, origin in lines:
        k = (who, allow, stopped, part, path if inherited is False else origin)
        merged[k] = ra.rights(merged.get(k, "") + can)
    return order(ra.line(who, can, allow, True, stopped, part, origin)
                 for (who, allow, stopped, part, origin), can in merged.items())
