# walk_drives.py - the 'sharepoint' and 'onedrive' walks: the files of drives in Microsoft's cloud, as one reader
# (architect 2026-49-388, 2026-49-389 and 2026-49-399; contract 2026.48.60.41 §3)
#
# SharePoint's document library and a person's OneDrive are the same thing to Graph: a drive. The two walks differ in how
# they find their drives; everything after that is one.
#
#   units    each drive, by its ID
#   key      <drive ID>:<item ID>. It stays when a file is renamed or moved inside its drive
#   path     the site by its name in the address, the library, the folders:   /hr-shared/Documents/Onboarding
#            the person by their sign-in name, the folders:                   /lena.fischer@example.com/Payroll
#            (two sites can have one title, and two people one name)
#   place    the drive
#   source   what scan opens the file with: drive_id, item_id
#
# How a drive is listed: by asking Graph what changed in it since a marker, or since ever when there is none. That is the
# list with the fewest calls: hundreds of files an answer, whatever their folders. What comes back is each item with its
# folder's ID, not its path, so the walk keeps the drive's folders and works out the paths.
#
# Only what changed: a folder that was renamed, moved, deleted or put back, or whose sharing changed, comes alone, and each
# file in it has another path or another list all the same. Then the drive is listed whole again: that asks less than its
# files one by one. To know such a folder, the marker carries a short mark of every folder's ID and path.
#
# Who can open: with 'hierarchicalsharing' Graph says which items have sharing of their own. Only those are asked about,
# and every other file has its folder's list. In a list of changes each file is asked about, and no folder.
#
# The next run asks only for what changes after this one, so nothing this run leaves wrong may be left behind a marker. A file
# handed in and then gone while the drive was being listed stays with the run: the drive is then told of without a marker,
# and the next run lists it whole. So is one whose folders kept changing, and one where a list couldn't be read because
# Microsoft's service failed.
#
# Nothing is opened and nothing is written. No name, address or marker goes in a log.
import array
import base64
import collections
import re
import urllib.parse

import ds_connect_lib as dcl
import ds_discover as dd
import read_access as ra
import read_access_graph as rg
from read_cloud import AHEAD, IS_GUID, MARK, CloudWalker, below, mark, not_found, q, words
from read_graph import Refused

FORM = "1"                          # what is handed in of a drive's files; another number lists every drive whole once
PAGE = 999                          # items asked for in an answer; Graph may give fewer
HOLD_MAX = 20000                    # items kept back because their folder hasn't come yet
MARKER_MAX = 1000000                # characters of a marker, as the database keeps it: room for 75,000 folders
WHOLE_TRIES = 3                     # times a drive is listed whole in one run: folders can move while it is being listed
ITEM = ("id,name,size,cTag,createdDateTime,lastModifiedDateTime,webUrl,parentReference,createdBy,file,folder,package,remoteItem,"
        "root,shared,deleted")
FOLDER = "id,name,parentReference,folder,root"
DRIVE = "id,name,driveType,webUrl,owner"
SITE = "id,name,displayName,webUrl"
OWNERS = "id,displayName,userPrincipalName,userType"
SHARING = "hierarchicalsharing, deltashowremovedasdeleted, deltatraversepermissiongaps, deltashowsharingchanges"
SHARED_CHANGED = "@microsoft.graph.sharedChanged"
_WEB = re.compile(r"^https://[^\s/?#@]+([/?#]\S*)?$", re.I)      # as the database takes an address: one of another form is left out
_SITE_ID = re.compile(r"^[^,/\s]+," + rg.GUID + "," + rg.GUID + "$", re.I)


def content_tag(item):
    """A text that is another whenever the content is: Graph's cTag, or its size, the time of its last change and Graph's hash,
    all three, since two different files can have one hash. Scan writes it by the same rule. None when it can't be told."""
    if item.get("cTag"):
        return str(item["cTag"])[:200]
    hashes = (item.get("file") or {}).get("hashes") or {}
    parts = (item.get("size"), item.get("lastModifiedDateTime"), hashes.get("quickXorHash"))
    return "s:%s t:%s h:%s" % parts if None not in parts else None


class FolderMarks(object):
    """What a marker remembers of a drive's folders: enough to see that one isn't where it was, and no name."""

    def __init__(self, packed=b""):
        n = 2 * MARK
        self.path_of = {packed[i:i + MARK]: packed[i + MARK:i + n] for i in range(0, len(packed) - n + 1, n)}

    def add(self, ident, rel):
        self.path_of[mark(ident)] = mark(rel)

    def knows(self, ident):
        return mark(ident) in self.path_of

    def elsewhere(self, ident, rel):
        """True when the folder was known, at another path."""
        was = self.path_of.get(mark(ident))
        return was is not None and was != mark(rel)

    def __bool__(self):
        return True

    def pack(self):
        return base64.b64encode(b"".join(k + v for k, v in self.path_of.items())).decode("ascii")


class DriveUnit(dd.Unit):
    """A drive. path: as handed in; at: its address, without the host. folders and omit are below its top, () for all of it;
    refused says why it can't be listed."""
    __slots__ = ("name", "path", "at", "site", "site_id", "site_name", "owner", "group", "folders", "omit", "refused")

    def __init__(self, drive_id, name, path, at, site=None, site_id=None, site_name=None, owner=None, group=None, refused=None):
        super().__init__(drive_id)
        self.name, self.path, self.at = name, path, at
        self.site, self.site_id, self.site_name = site, site_id, site_name      # site: the ID among a who's; site_id: Graph's
        self.owner, self.group = owner, group       # a person's drive: the person; a team site's: its Microsoft 365 group
        self.folders, self.omit = (), ()
        self.refused = refused

    def of_scope(self, rel):
        """"in" what is read, "above" a folder that is, or "out"."""
        if any(below(rel, o) is not None for o in self.omit):
            return "out"
        if not self.folders or any(below(rel, f) is not None for f in self.folders):
            return "in"
        return "above" if any(below(f, rel) is not None for f in self.folders) else "out"


class ListWhole(Exception):
    """What changed can't be handed in alone: the drive has to be listed whole."""


class Folder(object):
    """A folder of the drive in hand. down: what a file with no list of its own has of who can open it."""
    __slots__ = ("id", "rel", "state", "down")

    def __init__(self, ident, rel, state):
        self.id, self.rel, self.state, self.down = ident, rel, state, None


class Down(object):
    """Who can open what lies in a folder: the list as handed in, or why it isn't known."""
    __slots__ = ("lines", "why")

    def __init__(self, lines=None, why=None):
        self.lines, self.why = lines, why


class DrivesWalker(CloudWalker):
    """What the two walks share. A subclass finds the drives."""
    by = "drive_id"
    things = "drives"
    subtype = None

    def __init__(self, ctx):
        super().__init__(ctx)
        self.teams = set()          # the team sites whose own groups were looked into
        self.ahead = {}             # drive -> its first answer, or the Refused it got
        self.tops = {}              # drive -> the permissions of its top, asked for with it
        self.order = []             # the units still to come, for asking ahead

    def numbers(self):
        return dict(super().numbers(), applications=self.n["permissions_to_applications"])

    # ---- the filter
    @staticmethod
    def _path_of(value):
        """A place as someone types it: an address, or a path with or without its slashes."""
        if re.match(r"^https?://", value, re.I):
            return urllib.parse.unquote(urllib.parse.urlsplit(value).path).strip("/")
        return value.replace("\\", "/").strip("/")

    def _inside(self, unit, value):
        """Where a place of the filter lies in this drive: ("", sure) for all of it, None when it is elsewhere. sure is
        False when only asking can tell: a folder at the drive's top."""
        path = self._path_of(value)
        for top in (unit.at, unit.path.strip("/")):             # as its address has it, or as this product shows it
            rel = below(path, top)
            if rel is not None:
                return rel, True
            if below(top, path) is not None:
                return "", True                     # the site, or something above the drive
        first, _slash, rest = path.partition("/")
        if self.subtype == "sharepoint" and first.casefold() in (unit.name.casefold(), unit.at.rpartition("/")[2].casefold()):
            return rest, True                       # the library by its name
        return path, False

    def narrow(self, units):
        """Each drive's folders and omissions. A drive with none of the folders isn't read; a folder that no drive has stops
        the run before it starts, since a run that read nothing would take everything away."""
        folders, omit = self._list("folders"), self._list("omit")
        for u in units:
            u.omit = tuple(dict.fromkeys(self._inside(u, o)[0] for o in omit))
        units = [u for u in units if "" not in u.omit or u.refused]
        if not folders:
            return units
        ask, found = [], collections.Counter()
        named = collections.defaultdict(list)
        for v in folders:
            sure = [(u, self._inside(u, v)[0]) for u in units if self._inside(u, v)[1]]
            for u, rel in sure or [(u, self._inside(u, v)[0]) for u in units]:
                if u.refused:                       # it may be there: nobody can say
                    found[v] += 1
                    continue
                if rel == "":
                    named[u.id].append("")
                    found[v] += 1
                else:
                    ask.append((v, u, rel))
        answers = self.graph.batch(["/drives/%s/root:/%s?$select=id,folder" % (q(u.id), urllib.parse.quote(rel, safe="/"))
                                    for _v, u, rel in ask], "folder")
        for (v, u, rel), a in zip(ask, answers):
            if isinstance(a, Refused):
                if a.status == 404:
                    continue
                u.refused = a
                found[v] += 1
            elif "folder" in a:
                named[u.id].append(rel)
                found[v] += 1
        lost = [v for v in folders if not found[v]]
        if lost:
            raise not_found("folder", lost)
        out = []
        for u in units:
            rels = named.get(u.id)
            if rels or u.refused:
                u.folders = () if not rels or "" in rels else tuple(dict.fromkeys(rels))
                out.append(u)
        self.n["drives_without_the_folders"] += len(units) - len(out)
        return out

    # ---- the drives
    def drives(self):
        raise NotImplementedError

    def units(self):
        units = self.narrow(self.drives())
        self.order = sorted((u for u in units if not u.refused), key=lambda u: u.id)
        return units

    @staticmethod
    def at_of(doc):
        """Where a site or a drive is, from its address: "sites/hr-shared/Shared Documents"."""
        return urllib.parse.unquote(urllib.parse.urlsplit(str(doc.get("webUrl") or "")).path).strip("/")

    # ---- a drive's first answer, asked for with those of the drives after it
    def address(self, unit, marker):
        return marker or "/drives/%s/root/delta?$select=%s&$top=%d" % (q(unit.id), ITEM, PAGE)

    @property
    def prefer(self):
        return SHARING if self.book else "deltashowremovedasdeleted"

    # A marker is kept with how it was taken: this reader's form, and whether who can open was read. One taken otherwise isn't
    # used: what it would leave out was never handed in as it is handed in now.
    @property
    def form(self):
        return FORM + ("a" if self.book else "-")

    def marker_of(self, unit, link, marks):
        """The text the database keeps: how it was taken, where the drive was, its folders' marks, and Graph's own address."""
        if not link:
            return None
        head = [self.form, mark(unit.path).hex()]
        whole = " ".join(head + [marks.pack() or "-", link]) if marks else None
        return whole if whole and len(whole) <= MARKER_MAX else " ".join(head + ["*", link])    # too many folders to remember

    def read_marker(self, unit, text):
        """(Graph's address, the folders' marks or None when they were too many), or None for a marker that isn't used: taken
        another way, or when the drive was shown at another path."""
        parts = str(text or "").split(" ", 3)
        if len(parts) != 4 or parts[0] != self.form or parts[1] != mark(unit.path).hex():
            return None
        try:
            return parts[3], None if parts[2] == "*" else FolderMarks(b"" if parts[2] == "-" else base64.b64decode(parts[2]))
        except ValueError:
            return None

    def first(self, unit):
        """(marker used, its first answer). Raises Refused."""
        with self.lock:
            self.ask_ahead(unit)
            marker, answer = self.ahead.pop(unit.id)
        if isinstance(answer, Refused):
            answer.marker = marker
            raise answer
        return marker, answer

    def ask_ahead(self, unit):
        if unit.id not in self.ahead:
            at = next((i for i, u in enumerate(self.order) if u.id == unit.id), None)
            part = [unit] if at is None else self.order[at:at + AHEAD]
            kept = self.ctx.places.markers([u.id for u in part])
            markers = [self.read_marker(u, kept.get(u.id)) for u in part]
            answers = self.graph.batch([self.graph.inside(self.address(u, m and m[0])) for u, m in zip(part, markers)], "changes",
                                       self.prefer)
            for u, m, a in zip(part, markers, answers):
                self.ahead[u.id] = (m, a)
            whole = [u for u, m, a in zip(part, markers, answers) if self.book and not m and not isinstance(a, Refused)]
            if whole:
                tops = self.graph.batch(["/drives/%s/root/permissions?$select=%s" % (q(u.id), rg.SELECT) for u in whole],
                                        "permissions")
                self.tops.update(zip((u.id for u in whole), tops))
                self.team_sites(whole)
            if at is not None:
                del self.order[:at + len(part)]

    def team_sites(self, units):
        """The Microsoft 365 group of each unit's site, as members of the site's own groups. Two questions a site, once."""
        with self.lock:                             # whoever comes second waits until they are known
            self._team_sites(units)

    def _team_sites(self, units):
        sites = {u.site: u for u in units if u.group and u.site not in self.teams}
        if not sites:
            return
        self.teams.update(sites)
        units = list(sites.values())
        tops = self.graph.batch(["/sites/%s/drive/root/permissions?$select=%s" % (u.site_id, rg.SELECT) for u in units], "permissions")
        owners = self.graph.batch(["/groups/%s/owners?$select=%s&$top=999" % (q(u.group["id"]), OWNERS) for u in units], "groups")
        for u, top, people in zip(units, tops, owners):
            if isinstance(top, Refused):
                self.n["team_sites_not_read"] += 1
                continue
            group = u.group["id"].lower()
            self.whos.add("ms:" + group, "group", u.group.get("displayName"))
            self.n["team_sites"] += 1
            self.whos.team_site(u.site, group, top.get("value"), [] if isinstance(people, Refused) else [
                self.whos.add("ms:" + str(p["id"]).lower(), "person", p.get("displayName"), p.get("userPrincipalName"),
                              str(p.get("userType") or "").lower() == "guest")
                for p in people.get("value") or () if str(p.get("@odata.type") or "").endswith(".user")])

    # ---- one drive
    def walk_unit(self, unit):
        if unit.refused:
            return self.ctx.emit(self.place_element(unit, unit.refused.words()))
        try:
            DriveWalk(self, unit).run()
        except Refused as e:
            if e.status == 404:                     # the drive is gone since it was found
                self.n["drives_gone"] += 1
                return
            self.ctx.emit(self.place_element(unit, e.words()))

    def place(self, unit):
        return self.place_element(unit, "unexpected")

    def place_element(self, unit, why):
        parent, _slash, name = unit.path.rpartition("/")
        return self.ctx.unlisted(key=unit.id, name=unit.name or name, path=parent or "/", under=unit.path, obj_type="document",
                                 obj_subtype="folder", params={"reason": why})


class DriveWalk(object):
    """One drive, from its first answer to its marker."""

    def __init__(self, walker, unit):
        self.w, self.unit, self.ctx = walker, unit, walker.ctx
        self.graph, self.book, self.n = walker.graph, walker.book, walker.n
        self.marks = None           # the marker's, while only what changed is listed
        self.before = set()         # what was handed in when the drive was listed earlier in this run
        self.handed = array.array("q")      # what was handed in in this listing, as eight bytes each
        self.reset()

    def reset(self):
        self.before.update(self.handed)
        self.handed = array.array("q")
        self.left = array.array("q")        # ... and what is no longer there, or left what this run reads
        self.unsure = 0             # lists not read because Microsoft's service failed: another run may read them
        self.folders = {}           # item ID -> Folder
        self.seen = collections.defaultdict(set)    # folder -> what came of what is in it, while only what changed is listed
        self.new = {}               # folders the marker didn't know -> how many things are in each
        self.gone = []              # keys that are no longer there, or left what this run reads
        self.held = []              # items whose folder hasn't come yet
        self.each = False           # each file is asked who can open it, and its folder isn't
        self.moved = False          # a folder's path or list changed while the drive was being listed

    def key(self, ident):
        return self.unit.id + ":" + ident

    # ---- the feed
    def run(self):
        try:
            marker, page = self.w.first(self.unit)
        except Refused as e:
            if not getattr(e, "marker", None) or e.status not in (400, 404, 410):
                raise
            marker, page = None, self.anew(e)       # the marker is too old, or Graph no longer knows it: the whole drive
        whole = 0
        while True:
            self.marks = marker[1] if marker else None
            how = "changes" if marker else "whole"
            whole += how == "whole"
            try:
                link = self.feed(page, how)
                if not self.moved or whole >= WHOLE_TRIES:
                    break
                self.n["listed_again"] += 1         # a folder changed while its files were being handed in
                marker, page = None, self.anew()
            except ListWhole:
                self.n["changes_listed_whole"] += 1
                marker, page = None, self.anew()
            except Refused as e:
                if e.status != 410 or whole >= WHOLE_TRIES:
                    raise
                marker, page = None, self.anew(e)
            self.reset()
        marks = self.marks if how == "changes" else FolderMarks()
        for f in self.folders.values() if marks else ():
            marks.add(f.id, f.rel)
        self.n["drives_" + how] += 1
        marker = None if self.left_wrong() else self.w.marker_of(self.unit, link, marks)
        self.ctx.places.read(self.unit.id, how, marker, dict.fromkeys(self.gone) if how == "changes" else ())

    def left_wrong(self):
        """Whether something handed in of this drive isn't as it is: the next run has to list it whole, so it gets no marker."""
        left = set(self.left)
        wrong = (self.moved or self.unsure or any(h in left for h in self.handed)
                 or bool(self.before) and not self.before <= set(self.handed))
        self.n["without_marker"] += bool(wrong)
        return wrong

    def is_gone(self, ident):
        """A file that isn't there any more, or isn't in what this run reads."""
        self.left.append(hash(ident))
        if self.each:
            self.gone.append(self.key(ident))       # it may have been read before

    def anew(self, refused=None):
        if refused is not None:
            self.n["markers_too_old"] += 1
        return self.graph.get(getattr(refused, "where", None) or self.w.address(self.unit, None), "changes", self.w.prefer)

    def feed(self, page, how):
        """Every answer of the feed, handed in as it comes. Graph's address for the next time."""
        self.each = how == "changes"
        while True:
            self.ctx.stop_point()
            self.take(page.get("value") or (), how)
            following = page.get("@odata.nextLink")
            if not following:
                break
            page = self.graph.get(following, "changes", self.w.prefer)
        if self.held:
            self.find_folders(how)
        if any(inside > len(self.seen[ident]) for ident, inside in self.new.items()):
            raise ListWhole()                       # a folder put back, or let in: what is in it didn't come with it
        return page.get("@odata.deltaLink")

    def folder_changed(self, item, folder):
        """In a list of changes: whether this folder's files have another path, or another list, that Graph doesn't say."""
        if str(item.get(SHARED_CHANGED)).lower() == "true":
            return True
        if "root" in item:
            return False
        if self.marks is None:                      # too many folders to remember: it may have been anywhere
            return True
        if not self.marks.knows(folder.id):
            self.new[folder.id] = int((item.get("folder") or {}).get("childCount") or 0)
        return self.marks.elsewhere(folder.id, folder.rel)

    # ---- a page
    def take(self, items, how, last=False):
        latest = {}
        for it in items:                            # the same item may come more than once: the last one holds
            latest[it.get("id")] = it
        items, self.held = self.held + list(latest.values()), []
        folders, files = {}, []
        if how == "changes":
            for it in latest.values():
                if "deleted" not in it:
                    self.seen[self.parent(it)].add(it.get("id"))
        for it in items:
            if "deleted" in it:
                if self.each and (self.marks is None or self.marks.knows(it["id"])):
                    raise ListWhole()               # a folder: what was in it isn't named
                self.n["gone"] += 1
                self.is_gone(it["id"])
                self.folders.pop(it["id"], None)
            elif "remoteItem" in it:
                self.n["shortcuts"] += 1            # to a file or a folder of another drive, which is read there
            elif "root" in it or "folder" in it:
                folders[it["id"]] = it
            elif "file" in it:
                files.append(it)
            else:
                self.n["packages"] += 1             # a OneNote notebook: neither a file nor a folder to Graph
        placed = self.place_folders(folders)
        self.n["folders"] += len(placed)
        if how == "changes" and any([self.folder_changed(it, f) for it, f in placed]):
            raise ListWhole()
        ready = []
        for it in files:
            above = self.folders.get(self.parent(it))
            if above is None:
                self.held.append(it)
            elif above.state != "in" or not self.w.in_days(it.get("createdDateTime")):
                self.is_gone(it["id"])
            elif dd.left_out(str(it.get("name") or ""), False):
                self.ctx.pass_over()
                self.is_gone(it["id"])              # it may have been renamed to one an operating system leaves behind
            else:
                ready.append((it, above))
        if self.book:
            self.lists(placed, ready, how)
            if ready and self.unit.group:
                self.w.team_sites([self.unit])
        for it, above in ready:
            self.ctx.emit(self.element(it, above))
            self.handed.append(hash(it["id"]))
        if len(self.held) > HOLD_MAX and not last:
            self.find_folders(how)

    @staticmethod
    def parent(item):
        return (item.get("parentReference") or {}).get("id")

    def path(self, rel):
        return self.unit.path + "/" + rel if rel else self.unit.path

    def place_folders(self, items):
        """[(item, Folder)], each after the folder it is in. One whose own folder isn't known yet is held."""
        placed, todo = [], items
        while todo:
            rest = {}
            for ident, it in todo.items():
                up = None if "root" in it else self.folders.get(self.parent(it))
                if up is None and "root" not in it:
                    rest[ident] = it
                    continue
                name = words(it.get("name"))
                rel = "" if up is None else up.rel + "/" + name if up.rel else name
                state = self.unit.of_scope(rel)
                if up is not None and (up.state == "left" or dd.left_out(name, True)):
                    if up.state != "left":
                        self.ctx.pass_over()
                    state = "left"
                known = self.folders.get(ident)
                if known is not None and known.rel != rel:
                    self.moved = True               # what was handed in from it has the old path
                f = Folder(ident, rel, state)
                f.down = known.down if known is not None else None
                self.folders[ident] = f
                placed.append((it, f))
            if len(rest) == len(todo):
                self.held.extend(rest.values())
                break
            todo = rest
        return placed

    def find_folders(self, how):
        """The folders of what is held, asked for up to one that is known or the drive's top."""
        waiting, self.held = self.held, []
        chain = {}
        ask = {i for i in (self.parent(it) for it in waiting) if i and i not in self.folders}
        while ask:
            ids = sorted(ask)
            answers = self.graph.batch(["/drives/%s/items/%s?$select=%s" % (q(self.unit.id), q(i), FOLDER) for i in ids], "folder")
            ask = set()
            for i, a in zip(ids, answers):
                if isinstance(a, Refused):
                    self.n["folders_not_found"] += 1        # deleted since: what was in it is going too
                    continue
                chain[i] = a
                up = self.parent(a)
                if "root" not in a and up and up not in self.folders and up not in chain:
                    ask.add(up)
        if chain:
            self.take(list(chain.values()), "found", last=True)
        self.take(waiting, how, last=True)
        self.n["not_placed"] += len(self.held)
        self.held = []

    # ---- who can open
    def lists(self, placed, ready, how):
        """The list of every folder just placed and of every file about to be handed in, with as few questions as give
        each its own."""
        ask = [] if self.each else [(it, f) for it, f in placed if f.state in ("in", "above")
                                    and ("root" in it or how == "found" or "shared" in it)]
        own = [it for it, _f in ready if self.each or "shared" in it]
        got = {}
        for it, _f in ask:
            top = self.w.tops.pop(self.unit.id, None) if "root" in it else None
            if top is not None:
                got[it["id"]] = self.down_of(top)
        ids = [i for i in [it["id"] for it, _f in ask] + [it["id"] for it in own] if i not in got]
        got.update(zip(ids, self.ask(ids)))
        for it, f in placed:                        # each after the folder it is in
            a, up, was = got.get(it["id"]), self.folders.get(self.parent(it)), f.down
            up = up.down if up is not None else None
            if a is None:
                f.down = up
            elif a.why is not None:
                f.down = a
            else:                                   # the drive's top: nothing above it is shown, so its lines are from it
                lines = ([l[:3] + (False,) + l[4:] for l in a.lines] if "root" in it
                         else rg.from_above(a.lines, up.lines if up is not None else None))
                f.down = Down(rg.passed_down(lines, self.path(f.rel)))
            if was is not None and f.down is not None and was.lines != f.down.lines:
                self.moved = True                   # shared otherwise since its files were handed in: they have the old list
        for it in own:
            it["_list"] = got[it["id"]]

    def ask(self, ids):
        """[Down] for each item: who can open it, of its own and from above."""
        return [self.down_of(a) for a in self.graph.batch(["/drives/%s/items/%s/permissions?$select=%s"
                                                           % (q(self.unit.id), q(i), rg.SELECT) for i in ids], "permissions")]

    def down_of(self, answer):
        try:
            if isinstance(answer, Refused):
                raise answer
            permissions = list(answer.get("value") or ())
            if answer.get("@odata.nextLink"):
                permissions += self.graph.items(answer["@odata.nextLink"], "permissions")
            lines, nobody, apps = rg.lines_of(permissions, self.w.whos, self.unit.site or self.unit.id)
            self.n["permissions_to_nobody"] += nobody
            self.n["permissions_to_applications"] += apps
            return Down(lines)
        except Refused as e:
            self.unsure += e.status >= 500
            return Down(why=e.words())

    def tell(self, el, item, above):
        d = item.pop("_list", None)
        lines = d.lines if d is not None else None
        if lines is not None:
            lines = rg.from_above(lines, above.down.lines if above.down is not None else None)
        elif d is None:
            d = above.down or Down(why="its folder's list isn't known")
            lines = d.lines
        if self.unit.owner:
            el["owner_who"] = self.w.whos.add("ms:" + self.unit.owner["id"].lower(), "person", self.unit.owner.get("displayName"),
                                              self.unit.owner.get("userPrincipalName"))
        why = d.why
        if why is None:
            try:
                el["access"] = self.book.keep(lines)
                return self.book.count()
            except ra.Unreadable as e:
                why = str(e)
        self.book.couldnt(why)
        el["access_unread"] = dd.reason("access_not_readable", {"reason": why})

    # ---- a file
    def element(self, item, above):
        u = self.unit
        by = (item.get("createdBy") or {}).get("user") or {}
        owners = []
        for person, where in ((by, "file.createdBy"), (u.owner or {}, "drive.owner")):
            if person.get("displayName") or person.get("email"):
                o = {"type": "user", "id": person.get("id"), "name": person.get("displayName"), "email": person.get("email"),
                     "source": where}
                if not any((x["id"], x["name"], x["email"]) == (o["id"], o["name"], o["email"]) for x in owners):
                    owners.append(o)
        metadata = {"library": u.name, "site": u.site_name, "mimeType": (item.get("file") or {}).get("mimeType")}
        web = str(item.get("webUrl") or "")
        el = {"key": self.key(item["id"]), "parent_key": None, "host": None, "path": self.path(above.rel),
              "name": words(item.get("name")) or item["id"], "obj_type": "document", "obj_subtype": self.w.subtype,
              "bytes": item["size"] if isinstance(item.get("size"), int) and item["size"] >= 0 else None, "rows": None, "created_at": item.get("createdDateTime"),
              "modified_at": item.get("lastModifiedDateTime"), "accessed_at": None, "owners": owners, "to_scan": True,
              "source": {"drive_id": u.id, "item_id": item["id"]}, "schema": None,
              "metadata": {k: v for k, v in metadata.items() if v}, "place": u.id,
              "web_address": web if len(web) <= 4000 and _WEB.match(web) else None,
              "content_tag": content_tag(item)}
        if self.book:
            self.tell(el, item, above)
        return el


# ------------------------------------------------------------------------------------------------
# SharePoint: the sites, and their libraries
# ------------------------------------------------------------------------------------------------
@dd.register
class SharePointWalker(DrivesWalker):
    source_type = "sharepoint"
    subtype = "sharepoint"

    def drives(self):
        named = self._list("sites")
        found = [self.named(v) for v in named] if named else self.all_sites()
        lost = [v for v, s in zip(named, found) if s is None]
        if lost:
            raise not_found("site", lost)
        seen, units = {}, []
        for v, s in zip(named or found, found):
            if isinstance(s, Refused):              # it is there, and the registration may not read it
                self.n["sites_refused"] += 1
                path = self.shown({"webUrl": v if re.match(r"^https?://", v, re.I) else "https://site/" + self._path_of(v)})
                units.append(DriveUnit("site:" + v, path.strip("/"), path, self._path_of(v), refused=s))
            else:
                seen.setdefault(s["id"], s)
        self.with_subsites(seen)
        sites = list(seen.values())
        self.n["sites"] += len(sites)
        for s, a in zip(sites, self.graph.batch(["/sites/%s/drives?$select=%s" % (s["id"], DRIVE) for s in sites], "libraries")):
            title = s.get("displayName") or s.get("name")
            if isinstance(a, Refused):
                units.append(DriveUnit("site:" + s["id"], str(title or "Site"), self.shown(s), self.at_of(s), site_name=title, refused=a))
                continue
            drives = list(a.get("value") or ())
            if a.get("@odata.nextLink"):
                drives += self.graph.items(a["@odata.nextLink"], "libraries")
            site = (s["id"].split(",")[1] if s["id"].count(",") == 2 else s["id"]).lower()
            self.whos.site_names[site] = title
            for d in drives:
                if d.get("driveType") in (None, "documentLibrary"):
                    name = str(d.get("name") or "Documents")
                    group = (d.get("owner") or {}).get("group") or {}
                    units.append(DriveUnit(str(d["id"]), name, self.shown(s) + "/" + name, self.at_of(d), site=site, site_id=s["id"],
                                           site_name=title, group=group if IS_GUID.match(str(group.get("id") or "")) else None))
        return units

    def shown(self, site):
        """A site as a path begins: its name in the address, with those of the sites it is in. The first site: its host."""
        parts = [p for p in self.at_of(site).split("/") if p]
        if len(parts) > 1 and parts[0].lower() in ("sites", "teams"):
            parts = parts[1:]
        return "/" + ("/".join(parts) or str(urllib.parse.urlsplit(str(site.get("webUrl") or "")).hostname or "SharePoint"))

    def all_sites(self):
        """Every site the registration can list, people's own OneDrives left out."""
        found = []
        for address in ("/sites/getAllSites?$select=%s,isPersonalSite&$top=999" % SITE, "/sites?search=*&$select=%s&$top=999" % SITE):
            try:
                found = [s for s in self.graph.items(address, "sites") if s.get("id") and not self.personal(s)]
            except Refused as e:
                if e.status not in (400, 403, 404):
                    raise dcl.ConnectError("service_error", {"host": self.graph.host, "status": e.status, "status_text": e.words()})
            if found:
                return found
        # with Sites.Selected alone a list of sites is empty or refused: what was given can only be asked for by name
        raise dd.OutOfReach("sites_not_named")

    @staticmethod
    def personal(site):
        return bool(site.get("isPersonalSite")) or "/personal/" in str(site.get("webUrl") or "").lower()

    def named(self, value):
        """A site of the filter, by its address, its path, its ID, or its name in the address. The Refused it got when it is there
        and the registration may not read it; None when it isn't there."""
        refused = None
        for address in self.addresses(value):
            try:
                return self.graph.get(address + "?$select=" + SITE, "sites")
            except Refused as e:
                if e.status not in (400, 403, 404):
                    raise dcl.ConnectError("service_error", {"host": self.graph.host, "status": e.status, "status_text": e.words()})
                refused = e if e.status == 403 else refused
        return refused

    def addresses(self, value):
        if _SITE_ID.match(value):
            return ["/sites/" + value]
        at = re.match(r"^https?://([^/]+)(/.*)?$", value, re.I)
        host = at.group(1).lower() if at else self.site_host()
        path = self._path_of(value)
        parts = [p for p in path.split("/") if p]
        if not parts:
            return ["/sites/" + host]
        if parts[0].lower() in ("sites", "teams") and len(parts) > 1:
            whole, site = (urllib.parse.quote("/".join(x), safe="/") for x in (parts, parts[:2]))
            return ["/sites/%s:/%s" % (host, x) for x in dict.fromkeys((whole, site))]      # a site inside a site has more parts
        if at:
            return ["/sites/" + host]
        return ["/sites/%s:/%s/%s" % (host, kind, q(path)) for kind in ("sites", "teams")]

    def site_host(self):
        """The tenant's SharePoint host: the connection's, or its root site's."""
        host = getattr(self.ctx.handle, "site_host", None)
        if not host:
            try:
                root = self.graph.get("/sites/root?$select=webUrl", "sites")
            except Refused:                         # Sites.Selected can't read it: a site is then named by its whole address
                raise dd.OutOfReach("sites_not_named")
            host = urllib.parse.urlsplit(str(root.get("webUrl") or "")).hostname
        return host

    def with_subsites(self, seen):
        """The sites inside each site, to the bottom."""
        todo = list(seen.values())
        while todo:
            found = []
            for a in self.graph.batch(["/sites/%s/sites?$select=%s" % (s["id"], SITE) for s in todo], "sites"):
                if isinstance(a, Refused):
                    continue                        # what can't be listed shows when its libraries are asked for
                inner = list(a.get("value") or ())
                if a.get("@odata.nextLink"):
                    inner += self.graph.items(a["@odata.nextLink"], "sites")
                found += [s for s in inner if s.get("id") and s["id"] not in seen]
            todo = []
            for s in found:
                if s["id"] not in seen:
                    seen[s["id"]] = s
                    todo.append(s)


# ------------------------------------------------------------------------------------------------
# OneDrive: the people, and each one's drive
# ------------------------------------------------------------------------------------------------
@dd.register
class OneDriveWalker(DrivesWalker):
    source_type = "onedrive"
    subtype = "onedrive"
    kind = "drive"
    permission = "Files.Read.All"

    def drives(self):
        people, theirs = self.the_people("drives")
        none = {i for i, p in people.items() if self.is_guest(p)}       # a guest's own drive is in another tenant
        people = [p for i, p in people.items() if i not in none]
        self.n["people"] += len(people)
        units = []
        for p, a in zip(people, self.graph.batch(["/users/%s/drive?$select=%s" % (p["id"], DRIVE) for p in people], "drives")):
            if isinstance(a, Refused):
                if a.status == 404:
                    self.n["people_without_a_drive"] += 1       # no licence, or never opened
                    none.add(p["id"])
                    continue
                a_drive, at = "person:" + p["id"], ""
            else:
                a_drive, at = str(a["id"]), self.at_of(a)
            u = DriveUnit(a_drive, str(p.get("displayName") or "OneDrive"), "/" + str(p.get("userPrincipalName") or p["id"]).replace("/", "_"),
                          at, site_name=p.get("displayName"), refused=a if isinstance(a, Refused) else None)
            u.owner = {"id": p["id"], "displayName": p.get("displayName"), "email": p.get("mail") or p.get("userPrincipalName"),
                       "userPrincipalName": p.get("userPrincipalName")}
            units.append(u)
        lost = [v for v, ids in theirs.items() if set(ids) <= none]
        if lost:
            raise not_found(self.kind, lost)        # named, and without a drive: nobody else's is what was asked for
        if units and all(u.refused and u.refused.status == 403 for u in units):
            raise self.nothing_allowed()
        return units
