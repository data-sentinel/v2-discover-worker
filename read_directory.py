# read_directory.py - a tenant's people and groups, and who is in each group: Microsoft Entra ID through Graph
# (architect 2026-49-388 §7, 2026-49-389 §4 and 2026-49-399; contract 2026.48.60.41 §3, the directory)
#
# A run reads it when its claim says so, before its drives. Every person and every group of the tenant is handed in, not only
# those on a list: the lists of all four services name them by the same IDs.
#
# How: Graph's own list of what changed, for people and for groups, since a marker or since ever when there is none. With
# 'members' among a group's properties the list gives who is in it too, so a whole reading asks nothing of each group. A large
# group comes in parts, on several pages and in any order, so the groups are put together here before they are handed in.
#
# Only what changed: the list names a group whose members changed, with those who came and went. The database is given a
# changed group with all of its members, so each is asked for whole. A person who was deleted is named in the people's list
# alone: the database takes them out of every group.
#
# The two markers last 7 days. When Graph refuses one, all of it is read again.
#
#   who          ms:<object ID>, for a person and for a group
#   group_kind   dynamic (its members follow from a rule), microsoft365 or security; left out for a mail distribution list
#   not known    the members of a group that hides them: this registration may not see them, and Graph doesn't say so
#   passed over  a device, an application or a contact in a group: none of them opens a file. Counted
#
# No name, sign-in name or ID goes in a log.
import collections

import ds_discover as dd
import read_access as ra
from read_graph import Refused

PLACE = "entra"
FORM = "1"                          # what is handed in of the directory; another number reads all of it once
PERSON = "id,displayName,userPrincipalName,accountEnabled,userType"
GROUP = "id,displayName,mail,groupTypes,securityEnabled,visibility"
MEMBER = "id,displayName,userPrincipalName"
PEOPLE_CHANGED = "/users/delta?$select=" + PERSON
GROUPS_CHANGED = "/groups/delta?$select=" + GROUP + ",members"
TOO_OLD = (400, 404, 410)           # what Graph answers to a marker it no longer knows
MARKER_MAX = 1000000
KINDS = {"#microsoft.graph.user": "person", "#microsoft.graph.group": "group"}


def who_of(ident):
    return "ms:" + str(ident).lower()


def person_doc(p):
    """A person as handed in. What the answer doesn't have is left out: the database keeps what it had."""
    d = {"who": who_of(p["id"]), "kind": "person"}
    if p.get("displayName"):
        d["name"] = str(p["displayName"])[:ra.NAME_MAX]
    if p.get("userPrincipalName") and len(str(p["userPrincipalName"])) <= ra.NAME_MAX:
        d["sign_in_name"] = str(p["userPrincipalName"])
    if isinstance(p.get("accountEnabled"), bool):
        d["signs_in"] = p["accountEnabled"]
    if p.get("userType"):
        d["guest"] = str(p["userType"]).lower() == "guest"
    return d


def group_doc(g):
    d = {"who": who_of(g["id"]), "kind": "group"}
    if g.get("displayName"):
        d["name"] = str(g["displayName"])[:ra.NAME_MAX]
    if g.get("mail") and len(str(g["mail"])) <= ra.NAME_MAX:
        d["address"] = str(g["mail"])
    types = [str(t).lower() for t in g.get("groupTypes") or ()]
    kind = ("dynamic" if "dynamicmembership" in types else "microsoft365" if "unified" in types
            else "security" if g.get("securityEnabled") else None)
    if kind:
        d["group_kind"] = kind
    return d


def hides_members(g):
    return str(g.get("visibility") or "").lower() == "hiddenmembership"


class Directory(object):

    def __init__(self, graph, places):
        self.graph, self.places = graph, places
        self.n = collections.Counter()
        self.gone = {}              # who is no longer there, in the order said
        self.told = set()           # whoever was described in this reading
        self.one = {}               # each who once: someone in a hundred groups is one text and not a hundred
        self.page = {}
        self.whos = self.members = 0

    # ---- the calls the reading makes to the database, each full
    def _room(self, give, whos=0, members=0):
        if self.page and (self.whos + whos > ra.WHOS_A_CALL or self.members + members > ra.MEMBERS_A_CALL):
            self.flush(give)

    def flush(self, give):
        if self.page:
            give(self.page)
        self.page, self.whos, self.members = {}, 0, 0

    def tell(self, give, doc):
        self._room(give, whos=1)
        self.page.setdefault("whos", []).append(doc)
        self.told.add(doc["who"])
        self.whos += 1

    def tell_members(self, give, group, members):
        """A group's members, None when they aren't known; over several calls when they are many."""
        if members is None:
            self._room(give, members=1)
            self.page.setdefault("groups", []).append({"who": group, "known": False})
            self.members += 1
            self.n["groups_hidden"] += 1
            return
        at = 0
        while True:
            part = members[at:at + 1000]
            self._room(give, members=max(1, len(part)))
            doc = {"who": group, "known": True, "members": part}
            at += len(part)
            if at < len(members):
                doc["more"] = True
            self.page.setdefault("groups", []).append(doc)
            self.members += max(1, len(part))
            if at >= len(members):
                break
        self.n["members"] += len(members)

    # ---- reading
    def read(self, give):
        """(what to tell of the place, counts for the log). give(access) hands in a page of v_access and returns when the
        database has it."""
        marker = self.read_marker(self.places.markers([PLACE]).get(PLACE))
        how = "changes" if marker else "whole"
        try:
            try:
                links = self.changes(give, marker) if marker else self.whole(give)
            except Refused as e:
                if how != "changes" or e.status not in TOO_OLD and e.status != 0:
                    raise
                self.n["markers_too_old"] += 1
                how, self.gone, self.page, self.whos, self.members = "whole", {}, {}, 0, 0
                links = self.whole(give)
        except Refused as e:
            raise dd.DirectoryNotRead(e.words())
        self.page["directory"] = {"people": self.n["people"], "groups": self.n["groups"], "whole": how == "whole"}
        self.flush(give)
        doc = {"place": PLACE, "read": how, "marker": self.marker_of(links), "gone": list(self.gone) if how == "changes" else []}
        return doc, dict({"read": how, "gone": len(doc["gone"])}, **dict(sorted(self.n.items())))

    def marker_of(self, links):
        text = " ".join((FORM,) + links) if all(links) else ""
        return text if 0 < len(text) <= MARKER_MAX else None

    @staticmethod
    def read_marker(text):
        parts = str(text or "").split(" ")
        return tuple(parts[1:]) if len(parts) == 3 and parts[0] == FORM else None

    def feed(self, address, what):
        """([page's rows], ..., the address for the next time) of one of Graph's lists of changes."""
        last = None
        for page in self.graph.pages(address, what):
            last = page
            yield page.get("value") or ()
        self.link = (last or {}).get("@odata.deltaLink")

    def whole(self, give):
        for rows in self.feed(PEOPLE_CHANGED, "people"):
            for p in rows:
                if "@removed" not in p and who_of(p["id"]) not in self.told:
                    self.tell(give, person_doc(p))
                    self.n["people"] += 1
        people_link = self.link
        groups, members = {}, collections.defaultdict(dict)
        for rows in self.feed(GROUPS_CHANGED, "groups"):
            for g in rows:
                if "@removed" in g:
                    groups.pop(who_of(g["id"]), None)
                    continue
                groups.setdefault(who_of(g["id"]), {}).update((k, v) for k, v in g.items() if v is not None and k != "members@delta")
                self.put_together(members[who_of(g["id"])], g.get("members@delta"))
        for g in groups.values():
            self.tell(give, group_doc(g))
            self.n["groups"] += 1
        for who, g in groups.items():
            self.with_members(give, who, None if hides_members(g) else members[who])
        return people_link, self.link

    def put_together(self, members, delta):
        for m in delta or ():
            kind = KINDS.get(str(m.get("@odata.type") or "").lower())
            if kind is None:
                self.n["members_passed_over"] += 1
                continue
            who = who_of(m["id"])
            if "@removed" in m:
                members.pop(who, None)
            else:
                members[self.one.setdefault(who, who)] = kind

    def with_members(self, give, group, members):
        """A group's members, each described before it is named. One that the lists of people and groups don't have yet (Graph's
        lists lag behind each other) is described by what the group says of it."""
        for who, doc in (members or {}).items():
            if who not in self.told:
                self.tell(give, doc if isinstance(doc, dict) else {"who": who, "kind": doc})
        self.tell_members(give, group, None if members is None else list(members))

    def changes(self, give, marker):
        people, groups = {}, {}
        for address, into, what in ((marker[0], people, "people"), (marker[1], groups, "groups")):
            for rows in self.feed(address, what):
                for x in rows:                              # the same one may come more than once: the last word holds
                    who = who_of(x["id"])
                    if "@removed" in x:
                        into.pop(who, None)
                        self.gone[who] = True
                    else:
                        self.gone.pop(who, None)
                        into.setdefault(who, {}).update((k, v) for k, v in x.items() if v is not None)
            if what == "people":
                people_link = self.link
        for p in people.values():
            self.tell(give, person_doc(p))
            self.n["people"] += 1
        # each changed group whole: what it is, and all of its members
        ids = [who[3:] for who in groups]
        for at in range(0, len(ids), 10):
            part = ids[at:at + 10]
            answers = self.graph.batch(["/groups/%s?$select=%s" % (i, GROUP) for i in part]
                                       + ["/groups/%s/members?$select=%s&$top=999" % (i, MEMBER) for i in part], "groups")
            for i, g, first in zip(part, answers, answers[len(part):]):
                if isinstance(g, Refused) or isinstance(first, Refused):
                    e = g if isinstance(g, Refused) else first
                    if e.status != 404:
                        raise e
                    self.gone[who_of(i)] = True             # deleted since
                    continue
                self.tell(give, group_doc(g))
                self.n["groups"] += 1
                self.with_members(give, who_of(i), None if hides_members(g) else self.listed(first))
        return people_link, self.link

    def listed(self, first):
        """The members of an answer of /members and of the pages after it."""
        rows = list(first.get("value") or ())
        if first.get("@odata.nextLink"):
            rows += self.graph.items(first["@odata.nextLink"], "groups")
        out = {}
        for m in rows:
            kind = KINDS.get(str(m.get("@odata.type") or "").lower())
            if kind is None:
                self.n["members_passed_over"] += 1
                continue
            out[who_of(m["id"])] = person_doc(m) if kind == "person" else {k: v for k, v in group_doc(m).items() if k != "group_kind"}
        return out
