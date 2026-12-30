# walk_mail.py - the 'msoutlook' walk: the messages of mailboxes in Exchange Online
# (architect 2026-49-388, 2026-49-389, 2026-49-399 and 2026-49-416; contract 2026.48.60.41 §3)
#
#   units    each mailbox, by the ID of its person. A shared mailbox is a person's to Graph too
#   place    each mail folder, <person's ID>:<folder's ID>
#   key      <person's ID>:<message's immutable ID>. It stays when a message is moved inside its mailbox
#   path     the mailbox by its address, the mail folders:   /lena.fischer@example.com/Inbox/Projects
#   name     the subject, or (no subject)
#   source   what scan asks for the message with: user_id, folder_id, message_id, received, has_attachments
#
# How a mail folder is listed: by asking Graph what changed in it since a marker, or since ever when there is none, newest
# first. The first reading thus goes by date, and its last answer brings the marker for the next.
#
# The data estate's start date is given to Graph as a filter, so only that much is listed. Graph then gives at most 5,000
# messages of a folder and doesn't say that it stopped. So a list that comes near it isn't used: the folder is listed again
# without the filter, and what is older is dropped here. Its marker then has no filter either. The end date is always judged
# here: Graph has no filter for it.
#
# A mailbox that is over its quota has no list of changes: Graph says ErrorQuotaExceeded. Its folders are then listed plainly, by
# date too, and whole on every run.
#
# Only what changed: a message that is new, changed or moved in is handed in, one deleted or moved out is named. Graph names a
# message again when someone read it; what it then says holds nothing but that, and it isn't handed in: scan would read it again.
#
# Listed whole all the same: a folder shown at another path since its marker was taken; a marker too old for Graph.
#
# Up to HOLD messages of a folder are kept here before they are handed in, so what Graph says of one last is what is handed in.
# In a larger folder a message can be handed in and then go while the rest is listed: the folder is told of without a marker,
# and the next run lists it whole.
#
# Microsoft's limits for mail are a mailbox's: 4 questions at a time, 10,000 in ten minutes. So LANES round trips go out at once,
# and no mailbox is in two of them. Graph itself asks a mailbox 4 of a round trip's 20 at a time.
#
# Who can open: the mailbox's owner alone, in the first release. Graph doesn't give an application a mailbox's delegates.
#
# Not here: a search folder (its messages are in other folders), hidden folders, calendars, contacts, and an in-place archive,
# which Graph doesn't give. An attachment is scan's, as a contained object.
#
# Nothing is opened, no text of a message is asked for, and nothing is written. No name, address, subject or marker goes in a log.
import array
import collections
import concurrent.futures
import threading

import ds_connect_lib as dcl
import ds_discover as dd
from read_cloud import AHEAD, CloudWalker, below, mark, not_found, q, words
from read_graph import Refused

FORM = "1"                          # what is handed in of a mail folder; another number lists every folder whole once
IMMUTABLE = 'IdType="ImmutableId"'  # the IDs that stay when a message is moved: scan asks with the same
LANES = 4                           # round trips at once for what is asked ahead, each of other mailboxes
FIRST_PAGE = 250                    # messages asked for in a folder's first answer, which comes with those of 19 others
PAGES = (1000, 100)                 # ... and in each one after it; fewer where Graph can't make so many in time
DAY, ALL, PLAIN = "day", "all", "plain"     # how a folder is listed: its changes since the start date, all its changes, or no changes
FILTERED_MAX = 4500                 # with a filter Graph stops at 5,000 and doesn't say so: from here on it isn't trusted
HOLD = 5000                         # messages kept before they are handed in
WHOLE_TRIES = 3                     # times a folder is listed whole in one run, when Graph lets go of its list
FOLDERS_A_PAGE = 250
TREES_KEPT = 1000                   # mailboxes whose folders are kept from the look before the walk
NO_SUBJECT = "(no subject)"
FOLDER = "id,displayName,childFolderCount,totalItemCount"
MESSAGE = "id,subject,receivedDateTime,sentDateTime,createdDateTime,lastModifiedDateTime,hasAttachments,isDraft,isRead"
ONLY_READ = frozenset(("id", "isRead"))
NO_MAILBOX = frozenset(("mailboxnotenabledforrestapi", "mailboxnothostedinexchangeonline"))
OVER_QUOTA = "errorquotaexceeded"
TOO_OLD = frozenset(("syncstatenotfound", "syncstateinvalid", "resyncrequired"))
# the folders every mailbox has, as a data estate names them, and Graph's word for each: in a French mailbox the Inbox is
# "Boîte de réception", and it is meant all the same
WELL_KNOWN = {"inbox": "inbox", "sent items": "sentitems", "drafts": "drafts", "deleted items": "deleteditems", "archive": "archive",
              "junk email": "junkemail", "outbox": "outbox", "conversation history": "conversationhistory"}


def without_a_mailbox(refused):
    """Whether it says that this person has no mailbox here: none was ever made, or it is on a server of their own."""
    return refused.status in (404, 410) or refused.code.lower() in NO_MAILBOX


def too_old(refused):
    """Whether it says that a list can't go on from where it was."""
    return refused.status in (400, 404, 410) or refused.code.lower() in TOO_OLD


def prefer(size):
    return "%s, odata.maxpagesize=%d" % (IMMUTABLE, size)


class Mailbox(dd.Unit):
    """A mailbox. folders and omit are below its top; "" is all of it."""
    __slots__ = ("person", "path", "names", "folders", "omit")

    def __init__(self, person):
        super().__init__(person["id"])
        self.person = person
        self.path = "/" + words(person.get("mail") or person.get("userPrincipalName") or person["id"]).replace("/", "_")
        self.names = frozenset(str(v).casefold() for v in (person.get("mail"), person.get("userPrincipalName"), person["id"]) if v)
        self.folders = self.omit = ()


class Folder(object):
    """A mail folder. rel: its path below the mailbox; also: the same path by the English name of the folder it is in, where
    that has another name; items: how many Graph says it holds, or None."""
    __slots__ = ("id", "rel", "also", "items")

    def __init__(self, ident, rel, also, items):
        self.id, self.rel, self.also, self.items = ident, rel, also, items

    def below(self, top):
        at = below(self.rel, top)
        return at if at is not None or self.also is None else below(self.also, top)


@dd.register
class MailWalker(CloudWalker):
    source_type = "msoutlook"
    by = "user_id"
    things = "mailboxes"
    kind = "mailbox"
    permission = "Mail.Read"

    def __init__(self, ctx):
        super().__init__(ctx)
        self.order = []             # the mailboxes still to come, for asking ahead
        self.trees = {}             # mailbox -> all of its folders, or the Refused it got
        self.ready = {}             # mailbox -> the folders to read, or the Refused
        self.line = collections.deque()     # (mailbox, folder) whose first answer hasn't been asked for
        self.ahead = {}             # place -> (its marker used, its first answer, or the Refused it got)
        self.turn = threading.Lock()        # one folder's messages are handed in one after another
        self.pool = concurrent.futures.ThreadPoolExecutor(LANES)

    def close(self):
        self.pool.shutdown()
        super().close()

    def ask_at_once(self, jobs, what, asked):
        """[answer or Refused] for each (mailbox, address), in the order given. A mailbox's own go one round trip after another."""
        of, lanes = {}, [[] for _ in range(LANES)]
        for i, (unit, _address) in enumerate(jobs):
            of.setdefault(unit.id, []).append(i)
        for some in of.values():
            min(lanes, key=len).extend(some)
        lanes = [lane for lane in lanes if lane]
        out = [None] * len(jobs)
        for lane, got in zip(lanes, [self.pool.submit(self.graph.batch, [jobs[i][1] for i in lane], what, asked) for lane in lanes]):
            for i, a in zip(lane, got.result()):
                out[i] = a
        return out

    # ---- the mailboxes
    def units(self):
        people, theirs = self.the_people("mailboxes")
        guests = {i for i, p in people.items() if self.is_guest(p)}     # a guest's mailbox is in another tenant
        units = sorted((Mailbox(p) for i, p in people.items() if i not in guests), key=lambda u: u.id)
        self.n["people"] += len(units)
        self.addresses = {n for u in units for n in u.names}
        folders, omit = self._list("folders"), self._list("omit")
        for u in units:
            u.folders, u.omit = ([rel for rel in (self.inside(u, v) for v in values) if rel is not None] for values in (folders, omit))
        units = [u for u in units if "" not in u.omit and (u.folders or not folders)]
        self.look(units, theirs, guests, folders)
        self.order = list(units)
        return units

    def inside(self, unit, value):
        """Where a place of the filter lies in this mailbox: "" for all of it, None when it is in another. A value that begins
        with a mailbox's address is of that mailbox; any other is of every one."""
        path = value.replace("\\", "/").strip("/")
        first, _slash, rest = path.partition("/")
        if first.casefold() in unit.names:
            return rest
        return None if first.casefold() in self.addresses else path

    def look(self, units, theirs, guests, folders):
        """Before anything is handed in: every mailbox the data estate names is there, every folder is in one of them, and not
        every one refuses. No more are looked at than that takes. A run that read nothing would take everything away."""
        named = {i for ids in theirs.values() for i in ids}
        bound = {u.id for u in units for v in folders if v.replace("\\", "/").strip("/").partition("/")[0].casefold() in u.names}
        lost, none, closed, opened = dict.fromkeys(folders), set(guests), [], 0
        line = sorted(units, key=lambda u: u.id not in named and u.id not in bound)
        while line:
            if opened and not lost and line[0].id not in named:
                break
            size = AHEAD if not opened and not closed else AHEAD * LANES
            part, line = line[:size], line[size:]
            self.plant(part)
            for u in part:
                tree = self.trees[u.id]
                if isinstance(tree, Refused):
                    none.add(u.id) if without_a_mailbox(tree) else closed.append(tree)
                    continue
                opened += 1
                for v in [v for v in lost if self.has(u, tree, v)]:
                    del lost[v]
                if len(self.trees) > TREES_KEPT:
                    del self.trees[u.id]
        missing = [v for v, ids in theirs.items() if set(ids) <= none]
        if missing:
            raise not_found(self.kind, missing)     # nobody else's is what was asked for
        if closed and not opened and all(r.status == 403 for r in closed):
            raise self.nothing_allowed()
        if lost and not closed:                     # it may be in one that refuses: nobody can say
            raise not_found("folder", list(lost))

    def has(self, unit, tree, value):
        rel = self.inside(unit, value)
        return rel is not None and (not rel or any(f.below(rel) == "" for f in tree))

    # ---- a mailbox's folders, asked for with those of the mailboxes after it
    def plant(self, units):
        """Every folder of these mailboxes, to the bottom: those at the top, then what is in each that has any."""
        trees = {u.id: [] for u in units}
        todo = [(u, None, "/users/%s/mailFolders?$select=%s&$top=%d" % (q(u.id), FOLDER, FOLDERS_A_PAGE)) for u in units]
        while todo:
            answers = self.ask_at_once([(u, address) for u, _up, address in todo], "folders", IMMUTABLE)
            asked, todo = todo, []
            for (u, up, _address), doc in zip(asked, answers):
                if isinstance(trees[u.id], Refused):
                    continue
                if isinstance(doc, Refused):
                    if up is None or doc.status != 404:         # a folder deleted since it was named has nothing in it
                        trees[u.id] = doc
                    continue
                for x in doc.get("value") or ():
                    if str(x.get("@odata.type") or "").lower().endswith("mailsearchfolder"):
                        self.n["search_folders"] += 1
                        continue
                    name = words(x.get("displayName")).strip().replace("/", "_") or "Folder"
                    f = Folder(str(x["id"]), up.rel + "/" + name if up is not None else name, None, x.get("totalItemCount"))
                    trees[u.id].append(f)
                    if x.get("childFolderCount"):
                        todo.append((u, f, "/users/%s/mailFolders/%s/childFolders?$select=%s&$top=%d" % (
                            q(u.id), q(f.id), FOLDER, FOLDERS_A_PAGE)))
                if doc.get("@odata.nextLink"):
                    todo.append((u, up, self.graph.inside(doc["@odata.nextLink"])))
        self.english(units, trees)
        self.trees.update(trees)

    def english(self, units, trees):
        """The folders every mailbox has, by the names the data estate uses for them, where a mailbox has them in another
        language: asked for by Graph's own word."""
        wanted = {v.partition("/")[0].casefold() for u in units for v in list(u.folders) + list(u.omit)} & set(WELL_KNOWN)
        ask = [(trees[u.id], w, (u, "/users/%s/mailFolders/%s?$select=id" % (q(u.id), WELL_KNOWN[w]))) for u in units
               if not isinstance(trees[u.id], Refused) for w in sorted(wanted) if not any(f.rel.casefold() == w for f in trees[u.id])]
        for (tree, w, _job), doc in zip(ask, self.ask_at_once([job for _t, _w, job in ask], "folders", IMMUTABLE)):
            top = None if isinstance(doc, Refused) else next((f for f in tree if f.id == doc.get("id")), None)
            for f in tree if top is not None else ():
                rest = below(f.rel, top.rel)
                if rest is not None:
                    f.also = w + "/" + rest if rest else w

    @staticmethod
    def wanted(unit, folder):
        return (not any(folder.below(o) is not None for o in unit.omit)
                and (not unit.folders or any(folder.below(v) is not None for v in unit.folders)))

    def folders_of(self, unit):
        with self.lock:
            if unit.id not in self.ready:
                at = next((i for i, u in enumerate(self.order) if u.id == unit.id), None)
                part = [unit] if at is None else self.order[at:at + AHEAD * LANES]
                if at is not None:
                    del self.order[:at + len(part)]
                self.plant([u for u in part if u.id not in self.trees])
                for u in part:
                    tree = self.trees.pop(u.id)
                    if not isinstance(tree, Refused):
                        tree = [f for f in tree if self.wanted(u, f)]
                        self.line.extend((u, f) for f in tree)
                    self.ready[u.id] = tree
            return self.ready.pop(unit.id)

    # ---- a folder's first answer, asked for with those of the folders after it
    @staticmethod
    def place_of(unit, folder):
        return unit.id + ":" + folder.id

    @property
    def best(self):
        return ALL if self.start is None else DAY

    def address(self, unit, folder, mode):
        since = "" if self.start is None or mode == ALL else "&$filter=receivedDateTime%%20ge%%20%sT00:00:00Z" % self.start.isoformat()
        return "/users/%s/mailFolders/%s/messages%s?$select=%s%s&$orderby=receivedDateTime%%20desc%s" % (
            q(unit.id), q(folder.id), "" if mode == PLAIN else "/delta", MESSAGE, since, "&$top=%d" % FIRST_PAGE if mode == PLAIN else "")

    # A marker is kept with how it was taken, as a drive's: this reader's form, whether who can open was read, where the folder
    # was, and how it was listed.
    @property
    def form(self):
        return FORM + ("a" if self.book else "-")

    def shown_at(self, unit, folder):
        return unit.path + "/" + folder.rel

    def marker_of(self, unit, folder, mode, link):
        return " ".join((self.form, mark(self.shown_at(unit, folder)).hex(), mode, link)) if link else None

    def read_marker(self, unit, folder, text):
        """(Graph's address, how the folder was listed), or None for a marker that isn't used."""
        parts = str(text or "").split(" ", 3)
        if len(parts) != 4 or parts[:2] != [self.form, mark(self.shown_at(unit, folder)).hex()]:
            return None
        return parts[3], parts[2]

    def first(self, unit, folder):
        """(the marker used or None, the first answer or the Refused it got; None for a folder with nothing in it)."""
        place = self.place_of(unit, folder)
        with self.lock:
            while place not in self.ahead:
                self.ask_ahead(unit, folder)
            return self.ahead.pop(place)

    def ask_ahead(self, unit, folder):
        """The first answers of the folders next in line, as many as LANES round trips hold with each mailbox in one of them."""
        part, room, lane_of = [], [AHEAD] * LANES, {}
        while self.line:
            u, f = self.line[0]
            if f.items == 0:                        # nothing to ask, of Graph or of the database: what was in it is gone
                self.ahead[self.place_of(u, f)] = None, None
            else:
                lane = lane_of.setdefault(u.id, max(range(LANES), key=room.__getitem__))
                if not room[lane]:
                    break
                room[lane] -= 1
                part.append((u, f))
            self.line.popleft()
        if not part:
            if self.place_of(unit, folder) in self.ahead:
                return
            part = [(unit, folder)]
        kept = self.ctx.places.markers([self.place_of(u, f) for u, f in part])
        markers = [self.read_marker(u, f, kept.get(self.place_of(u, f))) for u, f in part]
        answers = self.ask_at_once([(u, self.graph.inside(m[0] if m else self.address(u, f, self.best))) for (u, f), m in zip(part, markers)],
                                   "messages", prefer(FIRST_PAGE))
        for (u, f), m, a in zip(part, markers, answers):
            self.ahead[self.place_of(u, f)] = m, a

    # ---- one mailbox
    def walk_unit(self, unit):
        folders = self.folders_of(unit)
        if isinstance(folders, Refused):
            if without_a_mailbox(folders):
                self.n["people_without_a_mailbox"] += 1
                return
            self.n["mailboxes_refused"] += 1
            self.ctx.emit(self.place_element(unit, None, folders.words()))
            return
        self.n["mailboxes"] += 1
        for f in folders:
            try:
                FolderWalk(self, unit, f).run()
            except Refused as e:
                if e.status == 404:                 # the folder is gone since it was found: the next run says so
                    self.n["folders_gone"] += 1
                    continue
                self.n["folders_refused"] += 1
                self.ctx.emit(self.place_element(unit, f, e.words()))

    def place(self, unit):
        return self.place_element(unit, None, "unexpected")

    def place_element(self, unit, folder, why):
        under = self.shown_at(unit, folder) if folder is not None else unit.path
        parent, _slash, name = under.rpartition("/")
        return self.ctx.unlisted(key=self.place_of(unit, folder) if folder is not None else unit.id, name=name, path=parent or "/",
                                 under=under, obj_type="message", obj_subtype="folder", params={"reason": why})


class Cut(Exception):
    """With the start date as a filter Graph stopped, or may have: the folder has to be listed without it."""


class FolderWalk(object):
    """One mail folder, from its first answer to its marker."""

    def __init__(self, walker, unit, folder):
        self.w, self.unit, self.folder, self.ctx = walker, unit, folder, walker.ctx
        self.graph, self.book, self.n = walker.graph, walker.book, walker.n
        self.path, self.placed = walker.shown_at(unit, folder), walker.place_of(unit, folder)
        self.before = set()                 # what was handed in when the folder was listed earlier in this run
        self.handed = array.array("q")      # what was handed in in this listing, as eight bytes each
        self.reset()

    def reset(self):
        self.before.update(self.handed)
        self.handed = array.array("q")
        self.left = array.array("q")        # ... and what is no longer there, or left what this run reads
        self.rows = {}                      # message ID -> what Graph says of it, not handed in yet
        self.ask = {}                       # messages of which it said a part: to be asked for whole
        self.gone = []                      # keys that are no longer there, or left what this run reads
        self.unsure = 0                     # messages that couldn't be asked for: another run may
        self.changes = False

    def run(self):
        marker, answer = self.w.first(self.unit, self.folder)
        if answer is None:
            self.n["folders_empty"] += 1
            return
        mode, whole = marker[1] if marker else self.w.best, 0
        while True:
            self.changes = marker is not None
            whole += not self.changes
            try:
                if answer is None:
                    answer = self.page(self.w.address(self.unit, self.folder, mode))
                if isinstance(answer, Refused):
                    raise answer
                link = self.listed(answer, mode)
                break
            except Cut:
                self.n["listed_without_the_day"] += 1
                mode = ALL
            except Refused as e:
                mode = self.another_way(e, mode, whole)
            self.reset()
            marker = answer = None
        how = "changes" if self.changes else "whole"
        self.n["folders_" + how] += 1
        self.ctx.places.read(self.placed, how, None if self.left_wrong() else self.w.marker_of(self.unit, self.folder, mode, link),
                             dict.fromkeys(self.gone))

    def another_way(self, refused, mode, whole):
        """How to list the folder, whole, after Graph refused. Raises the refusal when there is no other way."""
        if self.changes and too_old(refused):
            self.n["markers_too_old"] += 1
            return mode
        if mode != PLAIN and refused.code.lower() == OVER_QUOTA:
            self.n["over_quota"] += 1
            return PLAIN
        if refused.status == 400 and mode in (DAY, ALL):        # it won't take the day, or the order: a plain list has both
            self.n["listed_without_the_day" if mode == DAY else "listed_plainly"] += 1
            return ALL if mode == DAY else PLAIN
        if refused.status != 404 and too_old(refused) and whole < WHOLE_TRIES:
            self.n["markers_too_old"] += 1
            return mode                             # it let go of the list half way
        raise refused

    def left_wrong(self):
        """Whether something handed in of this folder isn't as it is: the next run has to list it whole, so it gets no marker."""
        left = set(self.left)
        wrong = (self.unsure or any(h in left for h in self.handed) or bool(self.before) and not self.before <= set(self.handed))
        self.n["without_marker"] += bool(wrong)
        return wrong

    # ---- the list
    def page(self, address):
        """One answer; with fewer messages in it when Graph can't make so many in time."""
        for size in PAGES:
            try:
                return self.graph.get(address, "messages", prefer(size))
            except dcl.ConnectError as e:
                if e.code != "service_error":
                    raise
                status = int(e.params.get("status") or 500)
        raise Refused(status)                       # this folder alone: the others may be read

    def listed(self, page, mode):
        """Every answer of the list, handed in as it comes. Graph's address for the next time."""
        came = 0
        while True:
            self.ctx.stop_point()
            value = page.get("value") or ()
            came += len(value)
            if mode == DAY and came >= FILTERED_MAX:   # nothing of it was handed in yet
                raise Cut()
            for it in value:
                self.take(it)
            following = page.get("@odata.nextLink")
            if not following:
                break
            if len(self.rows) + len(self.ask) >= HOLD:
                self.hand_in()
            page = self.page(following)
        self.hand_in()
        return page.get("@odata.deltaLink")

    def key(self, ident):
        return self.unit.id + ":" + ident

    def take(self, it):
        """One line of the list. A message may come more than once: the last one holds."""
        ident = it.get("id")
        if not ident:
            return
        if "@removed" in it:
            self.n["gone"] += 1
            return self.is_gone(ident)
        if "receivedDateTime" not in it:            # Graph says what changed of it, and may leave out the rest
            if ident in self.rows:
                self.rows[ident].update(it)
            elif {k for k in it if "@" not in k} <= ONLY_READ:
                self.n["only_read_or_unread"] += 1
            else:
                self.ask[ident] = None
            return
        self.ask.pop(ident, None)
        if self.w.in_days(it["receivedDateTime"] or it.get("createdDateTime")):
            self.rows[ident] = it
        else:
            self.n["outside_the_days"] += 1
            self.is_gone(ident)                     # a draft's day is that of its last change: it may have been inside

    def is_gone(self, ident):
        """A message that isn't in this folder any more, or isn't in what this run reads."""
        self.rows.pop(ident, None)
        self.ask.pop(ident, None)
        self.left.append(hash(ident))
        if self.changes:
            self.gone.append(self.key(ident))       # it may have been read before

    def ask_whole(self):
        idents = list(self.ask)
        for ident, a in zip(idents, self.graph.batch(["/users/%s/mailFolders/%s/messages/%s?$select=%s" % (
                q(self.unit.id), q(self.folder.id), q(i), MESSAGE) for i in idents], "message", IMMUTABLE)):
            if not isinstance(a, Refused):
                self.take(dict(a, id=ident, receivedDateTime=a.get("receivedDateTime")))
            elif a.status == 404:                   # it went since
                self.is_gone(ident)
            else:
                self.unsure += 1
        self.ask = {}

    def hand_in(self):
        """What is kept, newest first."""
        if self.ask:
            self.ask_whole()
        rows, self.rows = self.rows, {}
        rows = sorted(rows.values(), key=self.received, reverse=True)
        with self.w.turn:
            for it in rows:
                self.ctx.emit(self.element(it))
                self.handed.append(hash(it["id"]))
        self.n["messages"] += len(rows)

    @staticmethod
    def received(it):
        return str(it.get("receivedDateTime") or it.get("createdDateTime") or "")

    # ---- a message
    def element(self, it):
        p = self.unit.person
        metadata = {"mailbox": words(p.get("displayName")), "draft": it.get("isDraft") is True}
        el = {"key": self.key(it["id"]), "parent_key": None, "host": None, "path": self.path, "name": words(it.get("subject")).strip() or NO_SUBJECT,
              "obj_type": "message", "obj_subtype": None, "bytes": None, "rows": None, "created_at": self.received(it) or None,
              "modified_at": it.get("lastModifiedDateTime"), "accessed_at": None,
              "owners": [{"type": "user", "id": p["id"], "name": words(p.get("displayName")) or None, "email": p.get("mail") or p.get("userPrincipalName"),
                          "source": "mailbox.owner"}],
              "to_scan": True, "source": {"user_id": self.unit.id, "folder_id": self.folder.id, "message_id": it["id"],
                                          "received": it.get("receivedDateTime"), "has_attachments": it.get("hasAttachments") is True},
              "schema": None, "metadata": {k: v for k, v in metadata.items() if v}, "place": self.placed,
              "web_address": None, "content_tag": None}
        if self.book:
            el["owner_who"] = self.w.whos.add("ms:" + self.unit.id.lower(), "person", words(p.get("displayName")), p.get("userPrincipalName"))
            el["access"] = self.book.keep([])
            self.book.count()
        return el
