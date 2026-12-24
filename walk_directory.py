# walk_directory.py - the 'directory' walk: the files on a share mounted for the workers
#
# Port of V1's file_system_generator, file_filter and OwnerResolver (ds_discover_worker.py), to the
# discovery specification and the architect's rulings (2026-46-80, 2026-47-01):
#   key      the path below root_path with the name, no leading slash      hr/onboarding/2026/offer.docx
#   path     '/' and the folder below root_path                            /hr/onboarding/2026   (root: /)
#   source   empty: scan rebuilds the full path from root_path and key. Only a name that isn't UTF-8
#            carries 'path_b64', the raw bytes of the path below root_path, because its key is escaped
#   units    each include path's own files, and each top folder under it, by path
#   owners   the file's owner and group and its folder's owner, as V1 resolves them, LDAP left out
#   access   who can open it (read_access.py; DS_DISCOVER_ACCESS off leaves it out): the key of its list, its owner as a
#            who, and what a closed folder above stops. The list is an extended attribute: the file isn't opened. One
#            more call to the share for each file and folder, except on a Windows share, whose owner comes with it
#
# Nothing is opened: folders are listed and entries stat'ed, so no file's access time moves. Links,
# devices, sockets and pipes are not handed in, nor the files an operating system leaves behind, whose folders
# aren't walked either (ds_discover.left_out, architect 2026-49-106 §7: counted, never named). A folder the account may not enter is handed in as unlisted
# at once; one that timed out or lost its connection is tried twice more first. Calls that touch the share run on a helper thread with a time limit, so a
# share that stops answering can't hold the walk past a stop or past DS_DISCOVER_STATEMENT_SEC.
import base64
import ctypes
import errno
import grp
import os
import pwd
import re
import statistics
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime, timezone

import ds_connect_lib as dcl
import ds_discover as dd
import read_access as ra

PAGE = 500                          # entries read between two stop points
FACTS_AT_ONCE = 16                  # a page's files have their facts read this many at a time: a share over a network
                                    # answers each read in about a millisecond, and answers several at once as fast
FACTS_SLICE_MIN = 2                 # a slice holds at least this many files, so a page of 4 or more is read in slices
FACTS_SLOW_SEC = 0.0002             # when a file's facts usually take longer than this, they are read FACTS_AT_ONCE at a
                                    # time; faster (a local disk: a few microseconds) they are read one by one, as a
                                    # thread's hand-off would cost more than the read and take a processor from the database
SMB_FSTYPES = {"cifs", "smb3", "smbfs"}
SMB_LIST = "system.cifs_acl"        # where a mount keeps an object's list, by its file system's type
LIST_OF = dict({t: SMB_LIST for t in SMB_FSTYPES}, nfs4="system.nfs4_acl")
OTHER_LIST = "system.posix_acl_access"      # every other type's, a local disk's and NFS version 3's among them
SHARE_NOTE = "mounted share: os owner is the mount mapping, not the NTFS owner"
# what another try can pass: a dropped connection, a busy share. A timeout too (ShareTimeout). Not a
# permission denied, which is an unlisted place at once (architect 2026-47-01, 3.4)
RETRY_ERRNOS = {errno.EIO, errno.ENOTCONN, errno.ESTALE, errno.ETIMEDOUT, errno.EHOSTDOWN, errno.EHOSTUNREACH,
                errno.ENODEV, errno.ECONNRESET, errno.ECONNABORTED, errno.ENETUNREACH, errno.ENETDOWN,
                errno.EBUSY, errno.EAGAIN, errno.EINTR}


def retryable(exc):
    return isinstance(exc, ShareTimeout) or getattr(exc, "errno", None) in RETRY_ERRNOS


# ------------------------------------------------------------------------------------------------
# owners: V1's OwnerResolver without LDAP
# ------------------------------------------------------------------------------------------------
def sid_from_security_descriptor(sd):
    """The owner SID string from a self-relative NT security descriptor (system.cifs_acl), or None."""
    try:
        owner_off = struct.unpack_from("<I", sd, 4)[0]
        if owner_off == 0:
            return None
        rev, n_sub = sd[owner_off], sd[owner_off + 1]
        authority = int.from_bytes(sd[owner_off + 2:owner_off + 8], "big")
        subs = struct.unpack_from("<%dI" % n_sub, sd, owner_off + 8)
    except (struct.error, IndexError, TypeError):
        return None
    return "S-%d-%d" % (rev, authority) + "".join("-%d" % s for s in subs)


def ntfs_owner_sid(path):
    """The NTFS owner of a file or folder on a CIFS mount, read from its security descriptor (an
    extended attribute: the file's content is not opened). None when the mount doesn't give it."""
    try:
        sd = os.getxattr(path, "system.cifs_acl", follow_symlinks=False)
    except (OSError, AttributeError):
        return None
    return sid_from_security_descriptor(sd)


def mount_table():
    """(mount point, file system type), longest point first."""
    mounts = []
    try:
        with open("/proc/self/mounts", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                fields = line.split()
                if len(fields) >= 3:
                    point = _unescape_mount(fields[1])
                    mounts.append((point, fields[2]))
    except OSError:
        pass
    return sorted(mounts, key=lambda m: len(m[0]), reverse=True)


def _unescape_mount(s):
    # /proc/mounts writes a space as \040, a tab as \011 ...
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


class OwnerResolver(object):
    """Names for the numeric owners a mounted share reports: the owner map file, then the host's passwd and group files,
    then the container's own users and groups (architect 2026-49-331, ruling 4). A SID is named from the map file only.
    What can't be named is handed in by its raw id (ruling 7). own_numbers: the data source has a set of user and group
    numbers of its own (its numbers_of), which the installation's files know nothing of: its numbers get no name."""

    def __init__(self, owner_map, host_passwd, host_group, own_numbers=False):
        self._map = {}
        for section in ("users", "groups", "sids"):
            v = (owner_map or {}).get(section)
            self._map[section] = v if isinstance(v, dict) else {}
        self.own_numbers = own_numbers
        self.host = ra.HostNames() if own_numbers else ra.HostNames(host_passwd, host_group)
        self._names = {}
        self._entries = {}
        self._lock = threading.Lock()

    def _from_map(self, section, key):
        hit = self._map[section].get(str(key))
        if isinstance(hit, str):
            return {"name": hit}
        return hit if isinstance(hit, dict) else None

    def _resolve(self, cache_key, sources):
        if cache_key in self._names:
            return self._names[cache_key]
        name = email = None
        for source in sources:
            try:
                hit = source()
            except Exception:
                hit = None
            if hit:
                name = name or (hit.get("name") or None)
                email = email or (hit.get("email") or None)
                if name and email:
                    break
        with self._lock:
            self._names[cache_key] = (name, email)
        return name, email

    def user(self, uid):
        return self._resolve(("uid", uid), () if self.own_numbers else (
            lambda: self._from_map("users", uid),
            lambda: {"name": self.host.uid_name.get(uid)},
            lambda: {"name": pwd.getpwuid(uid).pw_name}))

    def group(self, gid):
        return self._resolve(("gid", gid), () if self.own_numbers else (
            lambda: self._from_map("groups", gid),
            lambda: {"name": self.host.gid_name.get(gid)},
            lambda: {"name": grp.getgrgid(gid).gr_name}))

    def sid(self, sid):
        return self._resolve(("sid", sid), (lambda: self._from_map("sids", sid),))

    def owner(self, uid, sid, on_share, source):
        """V1's owner_entry: on an SMB mount, the real NTFS owner when the mount gives it."""
        cache_key = ("owner", uid, sid, on_share, source)
        hit = self._entries.get(cache_key)
        if hit is not None:
            return hit
        if sid:
            name, email = self.sid(sid)
            entry = {"type": "os_user", "id": sid, "name": name, "email": email, "source": source}
        else:
            name, email = self.user(uid)
            entry = {"type": "os_user", "id": str(uid), "name": name, "email": email, "source": source}
            if on_share:
                entry["note"] = SHARE_NOTE
        with self._lock:
            self._entries[cache_key] = entry
        return entry

    def group_entry(self, gid, on_share, source):
        cache_key = ("group", gid, on_share, source)
        hit = self._entries.get(cache_key)
        if hit is not None:
            return hit
        name, email = self.group(gid)
        entry = {"type": "os_group", "id": str(gid), "name": name, "email": email, "source": source}
        if on_share:
            entry["note"] = SHARE_NOTE
        with self._lock:
            self._entries[cache_key] = entry
        return entry


def merge_owners(*entries):
    """V1's add_owner: one entry per owner, the first source seen kept. Deduplicated on type and id, so a
    user and a group with the same number are both kept."""
    seen, out = set(), []
    for e in entries:
        if e is None:
            continue
        k = (e["type"], e["id"])
        if k in seen:
            continue
        seen.add(k)
        out.append(e)
    return out


# ------------------------------------------------------------------------------------------------
# names that aren't UTF-8
# ------------------------------------------------------------------------------------------------
def shown(s):
    """A name as it can be handed in. Bytes that aren't UTF-8 (Python keeps them as surrogates) become
    \\xNN, because a JSON document can't carry them."""
    try:
        s.encode("utf-8")
        return s
    except UnicodeEncodeError:
        return s.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def is_odd(s):
    try:
        s.encode("utf-8")
        return False
    except UnicodeEncodeError:
        return True


def utc(ts):
    """V1's safe_datetime, as a timestamp with a zone."""
    try:
        if ts and ts > 0:
            return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")
    except (ValueError, OSError, OverflowError):
        pass
    return None


# ------------------------------------------------------------------------------------------------
# a file's stat, with its birth time: statx(2) through the C library, no compiled extension
# ------------------------------------------------------------------------------------------------
class _StatxTimestamp(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_int64), ("tv_nsec", ctypes.c_uint32), ("_reserved", ctypes.c_int32)]


class _Statx(ctypes.Structure):
    # struct statx as the kernel defines it (include/uapi/linux/stat.h): 256 bytes
    _fields_ = [("stx_mask", ctypes.c_uint32), ("stx_blksize", ctypes.c_uint32), ("stx_attributes", ctypes.c_uint64),
                ("stx_nlink", ctypes.c_uint32), ("stx_uid", ctypes.c_uint32), ("stx_gid", ctypes.c_uint32),
                ("stx_mode", ctypes.c_uint16), ("_spare0", ctypes.c_uint16), ("stx_ino", ctypes.c_uint64),
                ("stx_size", ctypes.c_uint64), ("stx_blocks", ctypes.c_uint64), ("stx_attributes_mask", ctypes.c_uint64),
                ("stx_atime", _StatxTimestamp), ("stx_btime", _StatxTimestamp), ("stx_ctime", _StatxTimestamp),
                ("stx_mtime", _StatxTimestamp), ("stx_rdev_major", ctypes.c_uint32), ("stx_rdev_minor", ctypes.c_uint32),
                ("stx_dev_major", ctypes.c_uint32), ("stx_dev_minor", ctypes.c_uint32), ("_spare", ctypes.c_uint64 * 14)]


AT_FDCWD = -100
AT_SYMLINK_NOFOLLOW = 0x100
AT_NO_AUTOMOUNT = 0x800
STATX_BASIC_STATS = 0x7FF
STATX_BTIME = 0x800


def _load_statx():
    try:
        fn = ctypes.CDLL(None, use_errno=True).statx
    except (OSError, AttributeError):
        return None                     # a C library without statx (glibc before 2.28): lstat, no birth time
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.POINTER(_Statx)]
    fn.restype = ctypes.c_int
    return fn


_statx = _load_statx()


class FileStat(object):
    """What the walk keeps of a file's stat. birth is None where the file system reports no birth time."""
    __slots__ = ("size", "uid", "gid", "atime", "mtime", "birth", "mode")

    def __init__(self, size, uid, gid, atime, mtime, birth, mode):
        self.size, self.uid, self.gid, self.atime, self.mtime, self.birth = size, uid, gid, atime, mtime, birth
        self.mode = mode


def _ts(t):
    return t.tv_sec + t.tv_nsec / 1e9


def file_stat(path):
    """statx with the birth time asked for, not following a link; os.lstat (and no birth time) where the C
    library or the kernel has no statx. Raises OSError as lstat would."""
    global _statx
    if _statx is not None:
        buf = _Statx()
        if _statx(AT_FDCWD, os.fsencode(path), AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT,
                  STATX_BASIC_STATS | STATX_BTIME, ctypes.byref(buf)) == 0:
            birth = _ts(buf.stx_btime) if buf.stx_mask & STATX_BTIME else None
            return FileStat(buf.stx_size, buf.stx_uid, buf.stx_gid, _ts(buf.stx_atime), _ts(buf.stx_mtime), birth,
                            buf.stx_mode)
        err = ctypes.get_errno()
        if err != errno.ENOSYS:
            raise OSError(err, os.strerror(err))
        _statx = None                   # a kernel (or a seccomp profile) without statx: lstat from here on
    st = os.lstat(path)
    return FileStat(st.st_size, st.st_uid, st.st_gid, st.st_atime, st.st_mtime, None, st.st_mode)


# ------------------------------------------------------------------------------------------------
# calls that touch the share, on a helper thread with a limit
# ------------------------------------------------------------------------------------------------
class ShareTimeout(Exception):
    """A call on the share didn't come back within the limit."""


class ShareCalls(object):
    """One helper thread per walk thread. A call that hangs (a share that stopped answering) is left
    behind on its thread, a new thread takes over, and the walk goes on or stops: it never waits on it."""

    def __init__(self, ctx, limit):
        self.ctx = ctx
        self.limit = limit
        self.pool = None
        self.abandoned = 0          # helpers left behind on a call that didn't come back

    def run(self, fn, *args):
        if self.pool is None:
            self.pool = ThreadPoolExecutor(1, thread_name_prefix="ds-share")
        fut = self.pool.submit(fn, *args)
        t_end = time.monotonic() + self.limit
        while True:
            try:
                return fut.result(timeout=0.5)
            except FutureTimeout:
                stopping = self.ctx.stopping()
                if not stopping and time.monotonic() < t_end:
                    continue
                self.pool.shutdown(wait=False, cancel_futures=True)
                self.pool = None
                self.abandoned += 1
                if stopping:
                    raise dd.WalkStopped()
                raise ShareTimeout()


class Mount(object):
    """A mounted file system, as the walk needs it. lists: the attribute its objects' lists are in, or None when it said
    that it keeps none (asked once)."""
    __slots__ = ("point", "smb", "lists")

    def __init__(self, point, fstype):
        self.point = point
        self.smb = fstype in SMB_FSTYPES
        self.lists = LIST_OF.get(fstype, OTHER_LIST)


def raw_list(path, mount):
    """An object's list as the mount gives it. b"": it has none of its own, or the mount keeps none, and the mode is all.
    A string: the name of the error, when it couldn't be read."""
    if mount.lists is None:
        return b""
    try:
        return os.getxattr(path, mount.lists, follow_symlinks=False)
    except OSError as e:
        if e.errno == errno.EOPNOTSUPP and not mount.smb:
            mount.lists = None
            return b""
        if e.errno == errno.ENODATA and not mount.smb:
            return b""
        return errno.errorcode.get(e.errno, "EIO")


def _sid_and_list(path, mount, read_lists):
    """(the NTFS owner's SID or None, the list or None when lists aren't read). On a Windows share one read gives both."""
    if not mount.smb:
        return None, (raw_list(path, mount) if read_lists else None)
    if not read_lists:
        return ntfs_owner_sid(path), None
    raw = raw_list(path, mount)
    return (sid_from_security_descriptor(raw) if isinstance(raw, bytes) else None), raw


def _open_folder(real, mount, read_lists):
    it = os.scandir(real)
    try:
        st = os.lstat(real)
    except OSError:
        st = None
    return (it, st) + _sid_and_list(real, mount, read_lists)


def _folder_facts(real, mount):
    return os.lstat(real), raw_list(real, mount)


_facts_pool = None
_facts_pool_lock = threading.Lock()


def _facts_executor():
    global _facts_pool
    with _facts_pool_lock:
        if _facts_pool is None:
            _facts_pool = ThreadPoolExecutor(FACTS_AT_ONCE, thread_name_prefix="ds-facts")
        return _facts_pool


def _facts(rows, mount, read_lists):
    """The facts of some of a page's files, in place: rows are [name, kind, st, err, sid, raw, path] lists. Returns how
    long each file's took."""
    took = []
    for row in rows:
        t0 = time.perf_counter()
        try:
            row[2] = file_stat(row[6])
        except FileNotFoundError:
            row[1] = "gone"
        except OSError as e:
            row[3] = e
        if row[2] is not None and (read_lists or mount.smb):
            row[4], row[5] = _sid_and_list(row[6], mount, read_lists)
        took.append(time.perf_counter() - t0)
    return took


class Pace(object):
    """How long the share usually takes over a file's facts: the middle one of the last page's reads. One per walk thread.
    Not the page's time over its files: read several at a time, that counts the wait for Python's own lock."""
    __slots__ = ("per_file",)

    def __init__(self):
        self.per_file = 0.0

    @property
    def slow(self):
        return self.per_file >= FACTS_SLOW_SEC


def _read_page(it, mount, read_lists, pace=None):
    """Up to PAGE entries: (name, kind, FileStat or None, error or None, owner SID or None, list or None). The entries are
    listed first; then the files' facts are read, FACTS_AT_ONCE at a time when the share answers slowly (pace), and
    the page keeps the listing's order."""
    rows = []
    for entry in it:
        err = None
        try:
            if entry.is_symlink():
                kind = "link"
            elif entry.is_dir(follow_symlinks=False):
                kind = "dir"
            elif entry.is_file(follow_symlinks=False):
                kind = "file"
            else:
                kind = "other"
        except FileNotFoundError:
            kind = "gone"
        except OSError as e:
            kind, err = "file", e
        rows.append([entry.name, kind, None, err, None, None, entry.path])
        if len(rows) >= PAGE:
            break
    todo = [r for r in rows if r[1] == "file" and r[3] is None]
    if len(todo) < 2 * FACTS_SLICE_MIN or pace is None or not pace.slow:
        took = _facts(todo, mount, read_lists)
    else:
        n = min(FACTS_AT_ONCE, len(todo) // FACTS_SLICE_MIN)
        size = -(-len(todo) // n)
        pool = _facts_executor()
        took = []
        for f in [pool.submit(_facts, todo[i:i + size], mount, read_lists) for i in range(0, len(todo), size)]:
            took += f.result()
    if pace is not None and took:
        pace.per_file = statistics.median(took)
    return [tuple(r[:6]) for r in rows]


def _close(it):
    try:
        it.close()
    except Exception:
        pass


def why_text(exc):
    """A folder's failure as the reason's few words. Never the path."""
    if isinstance(exc, ShareTimeout):
        return "timed out"
    if isinstance(exc, PermissionError):
        return "permission denied"
    if isinstance(exc, OSError) and exc.errno:
        return os.strerror(exc.errno).lower()
    return type(exc).__name__


NO_MOUNT = Mount("", "")           # a path no mount is known for: read as a local disk


class FolderAccess(object):
    """Who can open each file of the walk: its own list, and what the folders above it stop. One for a walk, shared by its
    threads: a folder's lines are asked for by the thread that walks it."""

    def __init__(self, owners, ctx):
        self.ctx = ctx
        self.owners = owners
        self.book = ctx.access = ra.AccessBook(ra.FileWhos(owners))
        self.passing = ra.Passing(self.book.whos.members)
        self._above = {}            # folder waiting to be walked, or in hand -> what the folders above it say
        self._known = {}            # folder above a unit -> what it and those above it say
        self._of = {}               # (owner, group, mode, list, folders) -> what is handed in

    # ---- the folders above
    def start(self, rel, facts):
        """Before a unit is walked: what the folders above it say, the data source's own folder first. On a claim taken up
        again they weren't walked by this one. facts(rel) reads one."""
        above, at = (), ""
        parts = rel.split("/") if rel else []
        for i in range(len(parts)):
            at = "/".join(parts[:i])
            if at not in self._known:
                try:
                    st, raw = facts(at)
                    self._known[at] = above + self._gate(st, raw)
                except (OSError, ShareTimeout):
                    self._known[at] = above             # it can't be asked: the unit's own walk will say what is wrong
                self.book.count()
            above = self._known[at]
        self._above[rel] = above

    def _gate(self, st, raw, smb=False):
        """What a folder says of who may pass it: () when everyone may. Windows lets people through a folder closed to them
        to a file they may open (its default), so a Windows folder says nothing."""
        if smb or st is None:
            return ()
        uid, gid = st.st_uid, st.st_gid
        k = ("folder", uid, gid, st.st_mode & 0o777, raw)
        hit = self._of.get(k, 0)
        if hit == 0:
            try:
                lines = self._lines(uid, gid, st.st_mode, raw if isinstance(raw, bytes) else b"", True)
            except (ValueError, struct.error, IndexError):
                lines = ra.posix_lines(uid, gid, ra.mode_as_acl(st.st_mode), ra.PASS_BITS)
            g = ra.gate("uid:%d" % uid, lines)
            hit = self._remember(k, () if g is None else (g,))
        return hit

    def enter(self, rel, dst, raw, mount):
        """What the folder and those above it say of its files. Asked again when its listing is tried again."""
        self.book.count()
        return self._above.get(rel, ()) + self._gate(dst, raw, mount.smb)

    def leave(self, rel, subfolders=(), gates=()):
        """The folder is done with; its subfolders wait with what stands above them."""
        self._above.pop(rel, None)
        for child in subfolders:
            self._above[child] = gates

    # ---- a file
    def _lines(self, uid, gid, mode, raw, folder):
        if not raw:
            return ra.posix_lines(uid, gid, ra.mode_as_acl(mode), ra.PASS_BITS if folder else ra.FILE_BITS)
        if raw[:4] == b"\x02\0\0\0":                       # a POSIX list's version; a version 4 list begins with its
            return ra.posix_lines(uid, gid, ra.parse_posix_acl(raw), ra.PASS_BITS if folder else ra.FILE_BITS)   # count
        return ra.nfs4_lines(uid, gid, ra.parse_nfs4_acl(raw), self.owners.host.resolve,
                             ra.mask_pass if folder else ra.mask_rights)

    def _remember(self, k, v):
        if len(self._of) >= ra.CACHE_MAX:
            self._of.clear()
        self._of[k] = v
        return v

    def tell(self, el, st, err, raw, mount, gates):
        """Put who can open the file on its element, or why that isn't known."""
        if st is None:
            return self._unread(el, why_text(err) if err is not None else "its facts couldn't be read")
        if isinstance(raw, str):
            if not mount.smb:
                el["owner_who"] = "uid:%d" % st.uid
            return self._unread(el, ra.error_words(raw))
        k = (raw,) if mount.smb else (st.uid, st.gid, st.mode & 0o777, raw, gates)
        hit = self._of.get(k)
        if hit is None:
            try:
                if mount.smb:
                    owner, stopped = None, None
                    sid, aces = ra.parse_descriptor(raw)
                    owner = "sid:" + sid if sid else None
                    lines = ra.ntfs_lines(aces)
                else:
                    owner = "uid:%d" % st.uid
                    lines = ra.narrow(owner, self._lines(st.uid, st.gid, st.mode, raw, False), gates, self.passing)
                    stopped = "folder" if gates and self.passing.all(owner, gates) is False else None
                hit = (owner, stopped, self.book.keep(lines), None)
            except ra.Unreadable as e:
                hit = (owner, None, None, str(e))
            except (ValueError, struct.error, IndexError):
                hit = (None if mount.smb else owner, None, None, "it isn't in a form this worker knows")
            self._remember(k, hit)
        owner, stopped, key, why = hit
        if owner:
            el["owner_who"] = owner
        if stopped:
            el["owner_stopped"] = stopped
        if why:
            return self._unread(el, why)
        self.book.count()
        el["access"] = key

    def _unread(self, el, why):
        self.book.couldnt(why)
        el["access_unread"] = dd.reason("access_not_readable", {"reason": why})


class FolderUnit(dd.Unit):
    """A top folder of an include path (walked to the bottom), or an include path's own files."""
    __slots__ = ("rel", "deep")

    def __init__(self, rel, deep):
        super().__init__("/" + shown(rel) if rel else "/")
        self.rel = rel
        self.deep = deep


@dd.register
class DirectoryWalker(dd.Walker):
    source_type = "directory"
    by = "path"
    default_threads = 1             # V1 walks one folder at a time; DS_DISCOVER_THREADS raises it

    def __init__(self, ctx):
        super().__init__(ctx)
        s = ctx.settings
        self.owners = OwnerResolver(getattr(s, "owner_map", {}), getattr(s, "host_passwd", None),
                                    getattr(s, "host_group", None),
                                    own_numbers=bool(str(ctx.connection.get("numbers_of") or "").strip()))
        self.mounts = [Mount(point, fstype) for point, fstype in mount_table()]
        self.real_root = ctx.handle.client        # the library resolved it; built on the event loop, so no I/O on the share
        self.stored_root = str(getattr(ctx.handle, "root_path", None) or ctx.connection.get("root_path") or "")
        self.root_dev = None
        self.exclude = []
        self.types = ()
        self._local = threading.local()
        self._mount_of = {}
        self.access = FolderAccess(self.owners, ctx) if ctx.reads_access else None

    # ---- helpers
    @property
    def pace(self):
        p = getattr(self._local, "pace", None)
        if p is None:
            p = self._local.pace = Pace()
        return p

    @property
    def share(self):
        calls = getattr(self._local, "calls", None)
        if calls is None:
            calls = self._local.calls = ShareCalls(self.ctx, self.ctx.statement_sec)
        return calls

    def _connection(self, root_path=None):
        c = dict(self.ctx.connection)
        if root_path is not None:
            c["root_path"] = root_path
        return c

    def _check(self, root_path=None):
        """The library's check of the source, or of one path in its filter: raise its code when it fails."""
        res = dcl.check("directory", self._connection(root_path), timeout=dcl.DEFAULT_TIMEOUT_SEC,
                        file_roots=self.ctx.file_roots)
        if res.status != "reachable":
            raise dcl.ConnectError(res.code, res.params)

    def _file_root(self):
        best = None
        for r in self.ctx.file_roots:
            real = os.path.realpath(r)
            if self.real_root == real or self.real_root.startswith(real.rstrip(os.sep) + os.sep):
                if best is None or len(real) > len(best[1]):
                    best = (r, real)
        return best[0] if best else self.stored_root

    def check_source(self):
        """Mid-walk: is the whole source still there? The library's check, and the same mount under the
        root as at the start (a share that came unmounted leaves an empty folder that lists fine)."""
        self._check()
        try:
            dev = self.share.run(os.stat, self.real_root).st_dev
        except ShareTimeout:
            raise dcl.ConnectError("check_timeout", {"s": self.ctx.statement_sec})
        except OSError:
            raise dcl.ConnectError("path_not_found", {"root_path": self.stored_root})
        if self.root_dev is not None and dev != self.root_dev:
            raise dcl.ConnectError("root_not_mounted", {"root": self._file_root()})

    def mount_of(self, real_dir):
        hit = self._mount_of.get(real_dir)
        if hit is None:
            hit = next((m for m in self.mounts if real_dir == m.point or real_dir.startswith(m.point.rstrip("/") + "/")),
                       None) or NO_MOUNT
            if len(self._mount_of) < 100000:
                self._mount_of[real_dir] = hit
        return hit

    def real(self, rel):
        return os.path.join(self.real_root, rel) if rel else self.real_root

    def excluded(self, rel):
        for e in self.exclude:
            if e == "" or rel == e or rel.startswith(e + "/"):
                return True
        return False

    def type_ok(self, name):
        if not self.types:
            return True
        n = name.lower()
        return any(n.endswith("." + t) for t in self.types)

    # ---- the filter
    @staticmethod
    def _list_value(scope, key):
        """A list field of the filter. A single string is taken as a list of one (a path may hold a comma);
        file types alone may also come as "docx, pdf"."""
        v = scope.get(key)
        if v is None:
            return []
        if isinstance(v, str):
            v = v.split(",") if key == "file_types" else [v]
        if not isinstance(v, list) or any(not isinstance(x, str) for x in v):
            raise dd.FilterInvalid(key)
        return [x.strip() for x in v if x.strip()]

    def _below(self, cand, base):
        base = base.rstrip(os.sep) or os.sep
        if cand == base:
            return ""
        if cand.startswith(base.rstrip(os.sep) + os.sep):
            return cand[len(base.rstrip(os.sep)) + 1:]
        return None

    def _absolute(self, p):
        return os.path.normpath(p if os.path.isabs(p) else os.path.join(self.stored_root, p))

    def include_rel(self, p):
        """An include path, checked as the conductor checks a root_path (same roots, same real-path rule,
        same codes), then placed below root_path."""
        ab = self._absolute(p)
        self._check(ab)
        real = os.path.realpath(ab)
        rel = self._below(real, self.real_root)
        if rel is None:
            raise dd.OutOfReach("path_outside_root_path", {"path": p, "root_path": self.stored_root})
        return rel

    def exclude_rel(self, p):
        ab = self._absolute(p)
        for base in (os.path.normpath(self.stored_root), self.real_root):
            rel = self._below(ab, base)
            if rel is not None:
                return rel
        try:
            real = self.share.run(os.path.realpath, ab)
        except ShareTimeout:
            return None
        return self._below(real, self.real_root)       # outside the source: it excludes nothing

    # ---- units
    def units(self):
        self._check()
        try:
            self.root_dev = self.share.run(os.stat, self.real_root).st_dev
        except ShareTimeout:
            raise dcl.ConnectError("check_timeout", {"s": self.ctx.statement_sec})
        scope = self.ctx.scope
        self.types = tuple(sorted({t.lower().lstrip("*").lstrip(".") for t in self._list_value(scope, "file_types")}
                                  - {""}))
        self.exclude = sorted({r for r in (self.exclude_rel(p) for p in self._list_value(scope, "exclude_paths"))
                               if r is not None})
        includes = sorted({self.include_rel(p) for p in self._list_value(scope, "include_paths")}) or [""]
        inside = [rel for rel in includes if any(dd.left_out(part, True) for part in rel.split("/") if part)]
        if inside:                                          # an include path in a folder that is never walked
            self.ctx.pass_over(len(inside))
            includes = [rel for rel in includes if rel not in inside]
        # an include path inside another is walked with it
        kept = []
        for rel in includes:
            if not any(k == "" or rel == k or rel.startswith(k + "/") for k in kept):
                kept.append(rel)
        units = []
        for rel in kept:
            self.ctx.stop_point()
            if self.excluded(rel):
                continue
            units.append(FolderUnit(rel, deep=False))
            for name in self._subfolders_of_include(rel):
                child = rel + "/" + name if rel else name
                if dd.left_out(name, True):
                    self.ctx.pass_over()
                elif not self.excluded(child):
                    units.append(FolderUnit(child, deep=True))
        return units

    def _subfolders_of_include(self, rel):
        real = self.real(rel)
        share = self.share
        try:
            it, _st, _sid, _raw = share.run(_open_folder, real, NO_MOUNT, False)
        except (OSError, ShareTimeout) as e:
            self._refuse_include(rel, e)
        held = share.abandoned
        names = []
        try:
            while True:
                page = self.share.run(_read_page, it, NO_MOUNT, False)
                if not page:
                    break
                names += [row[0] for row in page if row[1] == "dir"]
                self.ctx.stop_point()
        except (OSError, ShareTimeout) as e:
            self._refuse_include(rel, e)
        finally:
            if share.abandoned == held:
                _close(it)
        return sorted(names)

    def _refuse_include(self, rel, exc):
        """An include path that passed its check and can't be listed a moment later: check again, and say
        what the check says; when it passes, the library's code for what the listing met."""
        ab = self.real(rel)
        self.check_source()
        self._check(ab)
        if isinstance(exc, PermissionError):
            raise dcl.ConnectError("path_not_readable", {"root_path": ab})
        if isinstance(exc, ShareTimeout):
            raise dcl.ConnectError("check_timeout", {"s": self.ctx.statement_sec})
        raise dcl.ConnectError("path_not_found", {"root_path": ab})

    # ---- one unit
    def walk_unit(self, unit):
        if self.access:
            self.access.start(unit.rel, self._above)
        tries = {}
        todo = [unit.rel]
        failed = []
        rounds = 0
        while todo or failed:
            if not todo:
                # a retry round: the source first (a share that went away is a release, not unlisted places),
                # then the folders that failed, after a pause
                self.check_source()
                delay = dd.PLACE_RETRY_DELAYS[min(rounds, len(dd.PLACE_RETRY_DELAYS) - 1)]
                rounds += 1
                dd.log.info(dd.kv(discover="place_retry", run=self.ctx.run_id, places=len(failed), round=rounds))
                self.ctx.sleep(delay)
                todo, failed = sorted(failed, reverse=True), []
            rel = todo.pop()
            try:
                subfolders = self.list_folder(rel, deep=unit.deep)
            except dd.WalkStopped:
                raise
            except (OSError, ShareTimeout) as e:
                # the source first: a share that went away, or a root that can't be listed any more, is a
                # release with the check's code, never a run of unlisted places
                self.check_source()
                if isinstance(e, (FileNotFoundError, NotADirectoryError)):
                    if self.access:
                        self.access.leave(rel)
                    continue                # the source is there and this folder isn't: it was removed
                if not retryable(e):
                    self.unlisted_folder(rel, e)        # permission denied: another try can't pass
                    continue
                n = tries.get(rel, 0) + 1
                tries[rel] = n
                if n < dd.PLACE_TRIES:
                    failed.append(rel)
                    continue
                self.unlisted_folder(rel, e)
                continue
            for child in reversed(subfolders):
                todo.append(child)
        try:
            dev = self.share.run(os.stat, self.real_root).st_dev
        except (OSError, ShareTimeout):
            dev = None
        if dev != self.root_dev:
            self.check_source()

    def _above(self, rel):
        """A folder above a unit: its facts and its list, on the share's helper thread."""
        real = self.real(rel)
        return self.share.run(_folder_facts, real, self.mount_of(real))

    def place(self, unit):
        """The unit as the element it would be handed in as if it couldn't be walked (a place), or None for the root's own
        files: a place it stops in is skipped with everything under it, and that would be the whole data source."""
        return self.place_element(unit.rel, "unexpected") if unit.rel else None

    def place_element(self, rel, why):
        parent, _sep, name = rel.rpartition("/")
        el = self.ctx.unlisted(key=shown(rel), name=shown(name), path="/" + shown(parent) if parent else "/",
                               under="/" + shown(rel), obj_type="document", obj_subtype="folder",
                               params={"reason": why}, host="directory")
        if is_odd(rel):
            el["source"] = {"path_b64": base64.b64encode(rel.encode("utf-8", "surrogateescape")).decode("ascii")}
        return el

    def unlisted_folder(self, rel, exc):
        if self.access:
            self.access.leave(rel)
        if rel == "":
            # the root itself: that is the whole source out of reach, never an unlisted place
            raise dcl.ConnectError("path_not_readable", {"root_path": self.stored_root})
        self.ctx.emit(self.place_element(rel, why_text(exc)))

    def list_folder(self, rel, deep):
        """Hand in the folder's files; return its subfolders (below root_path) when deep."""
        real = self.real(rel)
        mount = self.mount_of(real)
        reads = self.access is not None
        share = self.share
        it, dst, dsid, draw = share.run(_open_folder, real, mount, reads)
        held = share.abandoned
        subfolders = []
        try:
            if reads:
                gates = self.access.enter(rel, dst, draw, mount)
            dir_owner = self.owners.owner(dst.st_uid, dsid, mount.smb, "directory.owner") if dst is not None else None
            folder_odd = is_odd(rel)
            path = "/" + shown(rel) if rel else "/"
            while True:
                page = share.run(_read_page, it, mount, reads, self.pace)
                if not page:
                    break
                for name, kind, st, err, sid, raw in page:
                    child = rel + "/" + name if rel else name
                    if kind == "dir":
                        if deep:                # a shallow unit's subfolders are units of their own
                            if dd.left_out(name, True):
                                self.ctx.pass_over()
                            elif not self.excluded(child):
                                subfolders.append(child)
                    elif kind == "file":
                        if dd.left_out(name, False):
                            self.ctx.pass_over()
                        elif self.type_ok(name) and not self.excluded(child):
                            el = self.element(child, name, path, st, sid, mount.smb, dir_owner, folder_odd or is_odd(name))
                            if reads:
                                self.access.tell(el, st, err, raw, mount, gates)
                            self.ctx.emit(el)
                self.ctx.stop_point()
        finally:
            if share.abandoned == held:     # else a helper that never came back may still be inside it
                _close(it)
        subfolders.sort()
        if reads:
            self.access.leave(rel, subfolders, gates)
        return subfolders

    def element(self, rel, name, path, st, sid, on_share, dir_owner, odd):
        if st is not None:
            owners = merge_owners(self.owners.owner(st.uid, sid, on_share, "file.owner"),
                                  self.owners.group_entry(st.gid, on_share, "file.group"), dir_owner)
            # created_at is the birth time, or null: never the inode's change time (architect 2026-47-01, 3.2)
            size, born, mtime, atime = st.size, utc(st.birth), utc(st.mtime), utc(st.atime)
        else:
            owners = merge_owners(dir_owner)
            size = born = mtime = atime = None              # listed, and the source wouldn't say more
        el = {"key": shown(rel) if odd else rel, "parent_key": None, "host": "directory", "path": path,
              "name": shown(name) if odd else name, "obj_type": "document", "obj_subtype": "filesystem",
              "bytes": size, "rows": None, "created_at": born, "modified_at": mtime, "accessed_at": atime,
              "owners": owners, "to_scan": True, "source": {}, "schema": None, "metadata": {}}
        if odd:
            el["source"] = {"path_b64": base64.b64encode(rel.encode("utf-8", "surrogateescape")).decode("ascii")}
        return el

