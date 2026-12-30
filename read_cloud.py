# read_cloud.py - what the walks of Microsoft's cloud share: the drives' (walk_drives.py) and the mailboxes' (walk_mail.py)
# (architect 2026-49-388, 2026-49-389, 2026-49-399 and 2026-49-416; contract 2026.48.60.41 §3)
#
#   the data estate's filter   its names, folders and days, as a person types them
#   the people it means        by sign-in name, ID, mail address or name, and those of a group
#   the tenant's directory     read before the units, when the claim says so (read_directory.py)
#   the queue's numbers        how often Microsoft asked to slow down, and for how long
#
# No name, address or ID goes in a log.
import collections
import datetime
import hashlib
import re
import threading
import urllib.parse

import ds_connect_lib as dcl
import ds_discover as dd
import read_access as ra
import read_access_graph as rg
import read_directory
import read_graph
from read_graph import Refused

PERSON = "id,displayName,userPrincipalName,mail,userType"
AHEAD = 20                          # questions of the units still to come, asked in one round trip
MARK = 5                            # bytes of a folder's mark for its ID, and as many for its path
IS_GUID = re.compile("^" + rg.GUID + "$", re.I)
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")


def not_found(kind, names):
    """The names of the data estate that aren't in the data source: the run ends before it reads anything."""
    return dd.OutOfReach("name_not_found", {"kind": kind, "name": names[0], "more": len(names) - 1})


def words(value):
    """A name as it can be handed in: the database's JSON holds no half character (a long subject is cut anywhere, an emoji
    in two) and no NUL."""
    return _CONTROL.sub(" ", str(value or "").encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace"))


def q(value):
    return urllib.parse.quote(str(value), safe="")


def literal(value):
    """A text inside an OData filter, as a part of an address."""
    return q("'" + str(value).replace("'", "''") + "'")


def below(path, top):
    """What of path lies below top: "" for top itself, None when it lies elsewhere. Compared as Microsoft compares names."""
    if not top:
        return path
    p, t = path.casefold(), top.casefold()
    if p == t:
        return ""
    return path[len(top) + 1:] if p.startswith(t + "/") else None


def mark(text):
    return hashlib.blake2b(text.encode("utf-8", "surrogateescape"), digest_size=MARK).digest()


class CloudWalker(dd.Walker):
    """A walk of Microsoft's cloud. A subclass finds its units and walks them."""
    default_threads = 1             # a drive or a mailbox is announced and walked alone (architect 2026-49-340 §3). Asking
                                    # ahead, 20 questions a round trip, is what makes many small ones fast
    needs_places = True
    no_host = True                  # contract 2026.48.60.41 §3: the host stays empty
    kind = None                     # what a unit is called in name_not_found
    permission = None               # what Microsoft wants for it, by its own name

    def __init__(self, ctx):
        super().__init__(ctx)
        self.graph = read_graph.Graph(ctx)
        self.whos = rg.CloudWhos(directory_there=bool((ctx.directory or {}).get("read_at")))
        self.book = None
        if ctx.reads_access:
            self.book = ctx.access = ra.AccessBook(self.whos)
        self.start, self.end = self._day("start_date"), self._day("end_date")
        self.lock = threading.RLock()       # one thread asks ahead for all
        self.n = collections.Counter()

    def numbers(self):
        return self.graph.numbers()

    def waiting(self):
        return self.graph.waiting()

    def read_directory(self, give):
        """The tenant's people and groups (read_directory.py): what to tell of the place 'entra', and counts for the log."""
        out = read_directory.Directory(self.graph, self.ctx.places).read(give)
        self.whos.directory_there = False       # whoever a list names and the directory didn't is given with a name
        return out

    # ---- the filter
    def _list(self, key):
        v = self.ctx.scope.get(key)
        if v is None:
            return []
        v = [v] if isinstance(v, str) else v
        if not isinstance(v, list) or any(not isinstance(x, str) for x in v):
            raise dd.FilterInvalid(key)
        return list(dict.fromkeys(x.strip() for x in v if x.strip()))

    def _day(self, key):
        v = self.ctx.scope.get(key)
        if v in (None, ""):
            return None
        try:
            return datetime.date.fromisoformat(str(v)[:10])
        except ValueError:
            raise dd.FilterInvalid(key)

    def in_days(self, when):
        """Whether a time of Graph's lies in the filter's days."""
        if self.start is None and self.end is None:
            return True
        try:
            day = datetime.date.fromisoformat(str(when)[:10])
        except ValueError:
            return False
        return (self.start is None or day >= self.start) and (self.end is None or day <= self.end)

    # ---- the people a data estate means
    def the_people(self, key):
        """(people by ID, {each name of the filter's key: the IDs it means}): those named, those of the filter's groups, or
        everyone when it names nobody. Guests are among them."""
        named, groups = self._list(key), self._list("groups")
        people, theirs = {}, {}
        for v in named:
            found = self.person(v)
            theirs[v] = [p["id"] for p in found]
            people.update((p["id"], p) for p in found)
        lost = [v for v in named if not theirs[v]]
        if lost:
            raise not_found(self.kind, lost)
        in_groups = [self.members(v) for v in groups]
        lost = [v for v, members in zip(groups, in_groups) if members is None]
        if lost:
            raise not_found("group", lost)
        for members in in_groups:
            people.update((p["id"], p) for p in members)
        if not named and not groups:
            people = {p["id"]: p for p in self.graph.items("/users?$select=%s&$top=999" % PERSON, "people")}
        return people, theirs

    def person(self, value):
        """The people a name of the filter means: a sign-in name, an ID, a mail address, or a name as shown. [] for nobody."""
        try:
            return [self.graph.get("/users/%s?$select=%s" % (q(value), PERSON), "people")]
        except Refused as e:
            if e.status not in (400, 404):
                raise dcl.ConnectError("permission_missing", {"permission": "User.Read.All"})
        return list(self.graph.items("/users?$filter=mail%%20eq%%20%s%%20or%%20displayName%%20eq%%20%s&$select=%s"
                                     % (literal(value), literal(value), PERSON), "people"))

    def members(self, value):
        """The people of a group of the filter, and of the groups inside it; None when there is no such group. It needs
        Group.Read.All."""
        try:
            if IS_GUID.match(value):
                ids = [self.graph.get("/groups/%s?$select=id" % value, "groups")["id"]]
            else:
                ids = [g["id"] for g in self.graph.items("/groups?$filter=displayName%%20eq%%20%s%%20or%%20mail%%20eq%%20%s&$select=id"
                                                         % (literal(value), literal(value)), "groups")]
            if not ids:
                return None
            return [m for g in ids for m in self.graph.items("/groups/%s/transitiveMembers?$select=%s&$top=999" % (g, PERSON), "groups")
                    if str(m.get("@odata.type") or "").endswith(".user")]
        except Refused as e:
            if e.status == 403:
                raise dcl.ConnectError("permission_missing", {"permission": "Group.Read.All"})
            if e.status not in (400, 404):
                raise dcl.ConnectError("service_error", {"host": self.graph.host, "status": e.status, "status_text": e.words()})
            return None

    @staticmethod
    def is_guest(person):
        return str(person.get("userType") or "").lower() == "guest"

    def nothing_allowed(self):
        """Every one of them says no: the registration lacks the right, and there is no place to list as refused."""
        return dcl.ConnectError("permission_missing", {"permission": self.permission})

    # ---- the end
    things = "units"                # what the log's second line counts

    def close(self):
        dd.log.info("discover run=" + str(self.ctx.run_id) + " graph " + dd.kv(**self.graph.counts()))
        dd.log.info("discover run=" + str(self.ctx.run_id) + " " + self.things + " " + dd.kv(**dict(sorted(self.n.items()))))
