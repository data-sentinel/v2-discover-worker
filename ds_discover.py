# ds_discover.py - Data Sentinel discovery worker, Vantage (V2)
#
# Walks a data source and hands in what it finds, for one run's discovery queue at a time.
# Built to the worker core standard 2026-48-37 with its changes 2026-49-105, 2026-49-187, 2026-49-222 and 2026-49-342, on
# contract 2026.48.60.41 (db 2026-48-42) and connection library 2026.53.4. The worker takes its work: an idle worker asks the database
# for a queue of its type; nothing calls it. Signs in only through ds_connect_lib.
#
# Layout of this file
#   1  settings            one Settings class, read once; a value that can't be used exits 2; the worker's report
#   2  logs                one format; ids, codes and counts only; a queue's lines in its run's file
#   3  reasons and health  code + params + one English sentence
#   4  the database        two links, named-parameter calls, refusals matched on the HINT
#   5  the contract        the functions this worker calls, checked at start and after a break
#   6  walkers             the interface each source type's walk implements, and the registry
#   7  the hand-in buffer  batches, parents first, and the low-water checkpoint
#   8  the claim           one queue: renew, walk, hand in, then complete or release
#   9  the service         check-in, heartbeat, contract checks, reconnects, resume, the idle loop
#  10  endpoints           /health /ready /status
#  11  main                uvicorn, SIGTERM
#      the walks           walk_directory.py, walk_postgres.py, ... (one module a family)
#      who can open it     read_access.py (a file system's lists, and the hand-in's bookkeeping), read_access_pg.py
#      Microsoft's cloud   walk_drives.py (SharePoint and OneDrive), walk_mail.py (Exchange), read_cloud.py (what the two share),
#                          read_graph.py (asking Microsoft), read_access_graph.py (who can open a file there),
#                          read_directory.py (a tenant's people and groups)
#      release_notes.json  what each version changed, for the people who use the product
#
#__version__ = '2026.47.1'   # first hand-off: the service, the queue half, the hand-in, directory and postgres (steps 2-7)
#__version__ = '2026.47.2'   # architect 2026-47-01 (unlisted schemas, birth times, no retry on permission denied, the run's count); settings read as the conductor reads them
#__version__ = '2026.47.3'   # architect 2026-47-29: the worker takes its work (sys_post_partition_claim_next); no /run, no /stop
#__version__ = '2026.47.4'   # architect 2026-47-34: DS_POLL_SEC to 20, ask at once when a queue ends, asks on /status
#__version__ = '2026.50.1'   # architect 2026-49-106: measured and cleaned; the standard 2026-48-37 + 2026-49-105 (the report, the heartbeat constant, a folder it can't use, a queue set aside); the files an operating system leaves behind
#__version__ = '2026.52.1'   # architect 2026-49-331: who can open each object; the standard's changes 2026-49-187 and 2026-49-222 (release notes, a log for each run, stopped, a place it stops in three times)
#__version__ = '2026.53.1'   # architect 2026-49-399: SharePoint and OneDrive, and the tenant's people and groups; worker groups (the standard 2026-49-342)
#__version__ = '2026.53.2'   # architect 2026-49-416: the messages of Exchange Online's mailboxes; another sentence for sites_not_named
__version__ = '2026.53.2'

import asyncio
import contextvars
import hashlib
import json
import logging
import os
import platform
import random
import re
import ssl
import sys
import tempfile
import threading
import time
from collections import deque
from datetime import datetime, timezone

import asyncpg
from quart import Quart, jsonify

import ds_connect_lib as dcl
import read_access as ra

WORKER_TYPE = "discover"
STAGE = "discover"

STANDARD = "2026-49-342"     # the edition of the worker core standard this build follows (2026-48-37 and its changes)
ACCESS_CONTRACT = (2026, 48, 60, 37)     # who can open an object is handed in from this edition of the contract on
PLACES_CONTRACT = (2026, 48, 60, 41)     # Microsoft's cloud: places, their markers, a tenant's directory, a run that ends at once
RENEW_SEC = 30               # the contract: renew every 30 seconds
HEARTBEAT_SEC = 30           # the standard 2026-49-105 §2: a constant, not a setting
FOLDER_RECHECK = (5, 15, 30) # a folder it can't use: checked again after these seconds, then every CONTRACT_SEC
SET_ASIDE_AFTER = 3          # a complete or a release refused, or not answered, this many times: the queue is set aside
PLACE_DEATHS = 3             # the contract: a place a worker died in this many times is skipped (the database lists it)
CONTRACT_SEC = 60            # the standard: contract checked every 60 seconds
CONTRACT_AFTER_BREAK = (5, 15, 30)
RECONNECT_MAX_SEC = 30
PING_SEC = 5
CLAIM_CALL_SEC = 10.0        # one ask for work (sys_post_partition_claim_next)
POLL_JITTER = 0.2            # each wait between asks varies by up to a fifth either way (architect 2026-47-29)
SIGTERM_GRACE_SEC = 30       # the standard: running work gets up to 30 seconds
HANDIN_CALL_SEC = 180
HANDIN_REFUSALS_MAX = 3      # an unknown refusal of a hand-in, three times running, is the worker's fault
REPORT_MAX_CHARS = 64000     # the standard §18.2
CHECKPOINT_MAX_CHARS = 8000
# what one call may carry of places (contract 2026.48.60.41 §3): below the database's 16,000,000 characters, so the rest of the
# call has room
PLACES_A_CALL = 1000
GONE_A_CALL = 10000
PLACES_CHARS = 15000000
PLACES_REFUSED_MAX = 3

log = logging.getLogger("ds_discover")


# =====================================================================================
# 1. Settings
# =====================================================================================
GROUP_FORM = re.compile(r"[a-z][a-z0-9_-]{0,39}")      # a worker group's key (the standard 2026-49-342 §1.1)


class SettingsError(Exception):
    def __init__(self, variable, why, path=None):
        super().__init__(variable + ": " + why)
        self.variable = variable
        self.why = why
        self.path = path            # the file or folder looked at, when the problem is one


def _secret_text(path, name=None):
    """A secret file's value, as the conductor reads it: the platform's files hold {"<name>": "<value>"};
    a file that isn't that is taken as it is, with the line end removed."""
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read()
    key = name or os.path.basename(path)
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict) and key in obj:
            return str(obj[key])
    except ValueError:
        pass
    return raw.strip("\r\n")


def read_database_password(path):
    """The database password: a Docker secret mounted as a file and read as it is. Read at every connect,
    so a rotated secret is picked up by the next one."""
    return _secret_text(path)


class Settings(object):
    """Every setting, read once at start from the environment."""

    def __init__(self, env=None):
        e = os.environ if env is None else env

        def text(name, default=None, required=False):
            v = e.get(name)
            v = v.strip() if isinstance(v, str) else v
            if not v:
                if required:
                    raise SettingsError(name, "is required")
                return default
            return v

        def integer(name, default, lo=None, hi=None):
            raw = text(name)
            if raw is None:
                return default
            try:
                v = int(raw)
            except ValueError:
                raise SettingsError(name, "must be a whole number")
            if (lo is not None and v < lo) or (hi is not None and v > hi):
                raise SettingsError(name, "must be from " + str(lo) + " to " + str(hi))
            return v

        # Who it is, and the repository database: the same names, defaults, secret files and checks as the
        # conductor (the standard §4; the conductor's Settings). An environment variable wins over
        # the secret file; the files are looked for in DS_SECRETS_DIR.
        self.service = text("DS_SERVICE", "ds_discover")
        self.address = text("DS_SERVICE_EXTERNAL_HOST", self.service)
        self.port = integer("DS_SERVICE_EXTERNAL_PORT", 5600, 1, 65535)
        # the worker group of its machine: left out, it names none and the database gives it the first one
        self.worker_group = text("DS_WORKER_GROUP")
        if self.worker_group is not None:
            self.worker_group = self.worker_group.lower()
            if not GROUP_FORM.fullmatch(self.worker_group):
                raise SettingsError("DS_WORKER_GROUP", "must be 1 to 40 characters: a to z, 0 to 9, - and _, a letter first")
        self.secrets_dir = text("DS_SECRETS_DIR", "/run/secrets")

        def repository(env_name, secret_name, default=None):
            v = text(env_name)
            if v is not None:
                return v
            path = os.path.join(self.secrets_dir, secret_name)
            if os.path.isfile(path):
                try:
                    v = _secret_text(path, secret_name).strip()
                except OSError as exc:
                    raise SettingsError(secret_name, "the secret file " + path + " can't be read ("
                                        + type(exc).__name__ + ")", path)
                if v:
                    return v
            if default is None:
                raise SettingsError(env_name, "not set, and there is no secret file " + path, path)
            return default

        self.db_host = repository("DS_DB_HOST", "repository_host")
        port = repository("DS_DB_PORT", "repository_port", "5432")
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise SettingsError("DS_DB_PORT", "'" + port + "' (or the repository_port secret) is not a port number")
        self.db_port = int(port)
        self.db_name = repository("DS_DB_NAME", "repository_name", "data_sentinel")
        self.db_user = repository("DS_DB_USER", "repository_username", "sentinel_worker")
        self.db_password_file = text("DS_DB_PASSWORD_FILE", os.path.join(self.secrets_dir, "sentinel_worker_password"))
        if not os.path.isfile(self.db_password_file):
            raise SettingsError("DS_DB_PASSWORD_FILE", "there is no file " + self.db_password_file, self.db_password_file)
        try:
            read_database_password(self.db_password_file)
        except OSError as exc:
            raise SettingsError("DS_DB_PASSWORD_FILE", self.db_password_file + " can't be read ("
                                + type(exc).__name__ + ")", self.db_password_file)
        # an idle worker asks for its queue this often: 1 to 20 (the standard §4)
        self.poll_sec = integer("DS_POLL_SEC", 5, 1, 20)

        self.log_dir = text("DS_LOG_DIR", "/mnt/logs")
        self.log_level = (text("DS_LOG_LEVEL", "info") or "info").lower()
        if self.log_level not in ("debug", "info", "warning", "error"):
            raise SettingsError("DS_LOG_LEVEL", "must be debug, info, warning or error")
        self.log_run_days = integer("DS_LOG_RUN_DAYS", 30, 0, 3650)

        # Connecting to data sources: as the conductor reads them
        self.file_roots = [r for r in (p.strip() for p in (text("DS_FILE_ROOTS", "") or "").split(":")) if r]
        for r in self.file_roots:
            if not os.path.isabs(r):
                raise SettingsError("DS_FILE_ROOTS", "'" + r + "' is not an absolute path")
        self.ca_bundle = text("DS_CA_BUNDLE")
        if self.ca_bundle and not os.path.isfile(self.ca_bundle):
            raise SettingsError("DS_CA_BUNDLE", "there is no file " + self.ca_bundle, self.ca_bundle)
        self.https_proxy = text("HTTPS_PROXY") or text("https_proxy")
        if self.https_proxy and "://" not in self.https_proxy:
            raise SettingsError("HTTPS_PROXY", "'" + self.https_proxy + "' is not a URL")
        self.no_proxy = text("NO_PROXY") or text("no_proxy") or ""

        self.batch = integer("DS_DISCOVER_BATCH", 10000, 1, 10000)
        self.flush_sec = integer("DS_DISCOVER_FLUSH_SEC", 300, 1, 3600)
        self.threads = integer("DS_DISCOVER_THREADS", None, 1, 64)
        self.statement_sec = integer("DS_DISCOVER_STATEMENT_SEC", 60, 1, 3600)
        self.buffer_max = integer("DS_DISCOVER_BUFFER_MAX", 50000, 1, 10000000)
        if self.buffer_max < self.batch:
            raise SettingsError("DS_DISCOVER_BUFFER_MAX", "must be at least DS_DISCOVER_BATCH")

        # who can open each object (architect 2026-49-319 §2): a site that doesn't want it turns it off
        access = (text("DS_DISCOVER_ACCESS", "on") or "on").lower()
        if access not in ("on", "off"):
            raise SettingsError("DS_DISCOVER_ACCESS", "must be on or off")
        self.access = access == "on"
        self.numbers_file = text("DS_DISCOVER_NUMBERS_FILE")
        if self.numbers_file and not os.path.isabs(self.numbers_file):
            raise SettingsError("DS_DISCOVER_NUMBERS_FILE", "must be an absolute path")

        # 'directory' owners, with V1's names (ruling 7: the map file and the host's files; no LDAP)
        self.owner_map_file = text("OWNER_MAP_FILE")
        self.owner_map = {}
        if self.owner_map_file:
            try:
                with open(self.owner_map_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
            except (OSError, ValueError):
                raise SettingsError("OWNER_MAP_FILE", "can't be read as JSON", self.owner_map_file)
            if not isinstance(loaded, dict) or any(not isinstance(loaded.get(k, {}), dict)
                                                   for k in ("users", "groups", "sids")):
                raise SettingsError("OWNER_MAP_FILE", "must be an object with users, groups and sids objects")
            self.owner_map = loaded
        self.host_passwd = text("HOST_PASSWD", "/host/etc/passwd")
        self.host_group = text("HOST_GROUP", "/host/etc/group")

    def describe(self):
        """The settings for the start line: of the database, the host only (architect 2026-49-106, ruling on item 2);
        the report says whether each of the others is set."""
        return ("service=" + self.service + " address=" + str(self.address) + " port=" + str(self.port)
                + " db=" + str(self.db_host) + " file_roots=" + str(len(self.file_roots))
                + " batch=" + str(self.batch) + " flush_sec=" + str(self.flush_sec)
                + " threads=" + str(self.threads or "per_type") + " statement_sec=" + str(self.statement_sec)
                + " buffer_max=" + str(self.buffer_max) + " ca_bundle=" + ("yes" if self.ca_bundle else "no")
                + " proxy=" + ("yes" if self.https_proxy else "no")
                + " owner_map=" + ("yes" if self.owner_map_file else "no") + " poll_sec=" + str(self.poll_sec)
                + " access=" + ("on" if self.access else "off"))

    def proxy(self):
        if not self.https_proxy:
            return None
        return {"https": self.https_proxy, "no_proxy": self.no_proxy or ""}


_CA_FILE = {"path": None}


def ca_file_for(settings):
    """None when no extra authorities are set; otherwise one file with the system's and DS_CA_BUNDLE's,
    written once (the conductor does the same) and passed to connect() as ca_file."""
    if not settings.ca_bundle:
        return None
    if _CA_FILE["path"]:
        return _CA_FILE["path"]
    system = None
    for p in (ssl.get_default_verify_paths().cafile, "/etc/ssl/certs/ca-certificates.crt",
              "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"):
        if p and os.path.isfile(p):
            system = p
            break
    fd, path = tempfile.mkstemp(prefix="ds_discover_ca_", suffix=".pem")
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        if system:
            with open(system, "r", encoding="utf-8") as f:
                out.write(f.read().rstrip("\n") + "\n")
        with open(settings.ca_bundle, "r", encoding="utf-8") as f:
            out.write(f.read())
    _CA_FILE["path"] = path
    return path


# -------------------------------------------------------------------------------------
# The worker's report (the standard §18): what it was given and what it can do. One function builds it, from the
# environment and the image alone, so it can be written before the settings are checked; the log's lines and the
# check-in's document come from the same facts. Never a password, a key, a connection value or a customer's data.
# -------------------------------------------------------------------------------------
# Every setting this worker knows, in the report's fixed order: (name, kind, default). Kinds: value, path,
# connection (shown as set or not, never its value), dir_write (a folder it writes to), dirs_read (file roots),
# file_write (a file it writes: its folder is listed), names (a file it reads names from: path, and listed in loaded),
# group (the worker group: when it isn't set, the key the check-in answered).
SETTINGS_SPEC = (
    ("DS_SERVICE", "value", "ds_discover"),
    ("DS_SERVICE_EXTERNAL_HOST", "value", lambda env: (env.get("DS_SERVICE") or "").strip() or "ds_discover"),
    ("DS_SERVICE_EXTERNAL_PORT", "value", "5600"),
    ("DS_WORKER_GROUP", "group", None),
    ("DS_SECRETS_DIR", "path", "/run/secrets"),
    ("DS_DB_HOST", "connection", "the secret file repository_host"),
    ("DS_DB_PORT", "connection", "the secret file repository_port, else 5432"),
    ("DS_DB_NAME", "connection", "the secret file repository_name, else data_sentinel"),
    ("DS_DB_USER", "connection", "the secret file repository_username, else sentinel_worker"),
    ("DS_DB_PASSWORD_FILE", "path", lambda env: os.path.join((env.get("DS_SECRETS_DIR") or "").strip() or "/run/secrets",
                                                             "sentinel_worker_password")),
    ("DS_POLL_SEC", "value", "5"),
    ("DS_LOG_DIR", "dir_write", "/mnt/logs"),
    ("DS_LOG_LEVEL", "value", "info"),
    ("DS_LOG_RUN_DAYS", "value", "30"),
    ("DS_FILE_ROOTS", "dirs_read", None),
    ("DS_CA_BUNDLE", "path", None),
    ("HTTPS_PROXY", "connection", None, ("https_proxy",)),
    ("NO_PROXY", "connection", None, ("no_proxy",)),
    ("DS_DISCOVER_BATCH", "value", "10000"),
    ("DS_DISCOVER_FLUSH_SEC", "value", "300"),
    ("DS_DISCOVER_THREADS", "value", "1 (each walk's own)"),
    ("DS_DISCOVER_STATEMENT_SEC", "value", "60"),
    ("DS_DISCOVER_BUFFER_MAX", "value", "50000"),
    ("DS_DISCOVER_ACCESS", "value", "on"),
    ("DS_DISCOVER_NUMBERS_FILE", "file_write", None),
    ("OWNER_MAP_FILE", "names", None),
    ("HOST_PASSWD", "names", "/host/etc/passwd"),
    ("HOST_GROUP", "names", "/host/etc/group"),
)
SECRET_FILES = ("repository_host", "repository_port", "repository_name", "repository_username")
_DB_SECRET_FOR = {"DS_DB_HOST": "repository_host", "DS_DB_PORT": "repository_port", "DS_DB_NAME": "repository_name",
                  "DS_DB_USER": "repository_username"}
# why a type the code can walk isn't offered: ds_connect_lib's precheck code -> the report's code
_WHY_NOT_OFFERED = {"roots_not_mounted": "no_file_roots", "checker_missing": "driver_missing"}


def offered_types(file_roots, places=None):
    """[{type, offered, why}] for every type this image has a walk for, in order. A type is offered when the library
    can sign in to it here: its driver is in the image and, for a file share, DS_FILE_ROOTS is set (the standard §4).
    The capabilities sent at check-in are the offered ones, from this same list (the standard §18.2).
    places: whether the database takes places (contract 2026.48.60.41), which some walks need; None before it was asked."""
    out = []
    for t in sorted(WALKERS):
        try:
            pre = dcl.precheck(t, file_roots=file_roots)
        except Exception:
            pre = None
            why = "driver_missing"
        else:
            why = None if pre is None else _WHY_NOT_OFFERED.get(pre.code, pre.code)
        if why is None and WALKERS[t].needs_places and places is False:
            why = "contract_too_old"
        out.append({"type": t, "offered": why is None, "why": why})
    return out


def walkable_types(file_roots, places=None):
    return [r["type"] for r in offered_types(file_roots, places) if r["offered"]]


def loaded_walks(file_roots):
    """The report's 'loaded': each walk the image carries, of kind 'walk', and whether it can be used here."""
    return [{"kind": "walk", "name": r["type"], "version": __version__, "count": None, "origin": "build",
             "ok": r["why"] != "driver_missing", "why": "driver_missing" if r["why"] == "driver_missing" else None}
            for r in offered_types(file_roots)]


def loaded_names(paths):
    """The report's 'loaded': the site's files of names, of kind 'names': how many users or groups each gives. Read again
    at every walk, so what is here is as it was at the check-in. paths: [(setting, path or None)]."""
    out = []
    for name, path in paths:
        if not path:
            continue
        n = None
        state = _file_state(path)
        if state == "found":
            try:
                if name == "OWNER_MAP_FILE":
                    with open(path, "r", encoding="utf-8") as f:
                        n = sum(len(v) for v in json.load(f).values() if isinstance(v, dict))
                else:
                    rows, _by = ra.read_rows(path, 4)
                    n = len(rows) if rows is not None else None
            except (OSError, ValueError, AttributeError):
                n = None
            state = "found" if n is not None else "unreadable"
        out.append({"kind": "names", "name": name, "version": None, "count": n, "origin": "site", "ok": n is not None,
                    "why": None if n is not None else state})
    return out


def _file_state(path):
    """found, not_found or unreadable: never the content, never its length."""
    try:
        with open(path, "rb"):
            return "found"
    except FileNotFoundError:
        return "not_found"
    except IsADirectoryError:
        return "not_found"
    except OSError:
        return "unreadable" if os.path.exists(path) else "not_found"


def _folder_state(path, needs):
    """(exists, usable): usable is writable for a folder it writes to, readable for a file root."""
    if not path or not os.path.isdir(path):
        return False, False
    mode = (os.W_OK | os.X_OK) if needs == "write" else (os.R_OK | os.X_OK)
    return True, os.access(path, mode)


def worker_report(env=None, places=None, group=None):
    """(document, lines): the check-in's v_report, and the log's report lines (level, text), from the same facts. places:
    as in offered_types(). group: the key of the worker group the check-in answered, when there was one."""
    env = os.environ if env is None else env

    def raw(name, aliases=()):
        for n in (name,) + tuple(aliases):
            v = env.get(n)
            if v is not None and str(v).strip():
                return str(v).strip()
        return None

    def q(v):
        text = str(v)
        return json.dumps(text) if (not text or any(c in text for c in ' \t|="\\') or not text.isprintable()) else text

    def line(level, event, **fields):
        lines.append((level, event + "".join(" %s=%s" % (k, q(v)) for k, v in fields.items())))

    machine = platform.machine().lower()
    secrets_dir = raw("DS_SECRETS_DIR") or "/run/secrets"
    roots = [r for r in (p.strip() for p in (raw("DS_FILE_ROOTS") or "").split(":")) if r]
    doc = {"standard": STANDARD,
           "build": {"worker": __version__, "connect": dcl.__version__, "python": platform.python_version(),
                     "platform": "linux/" + {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine),
                     "uid": os.getuid(), "gid": os.getgid()},
           "mode": None, "settings": [], "secrets": [], "folders": [], "reads": offered_types(roots, places),
           "loaded": loaded_walks(roots), "unknown_settings": []}
    lines = []
    line("INFO", "startup_report", worker="discover", version=__version__, connect=dcl.__version__,
         python=platform.python_version(), standard=STANDARD)
    line("INFO", "startup_user", uid=os.getuid(), gid=os.getgid())                                     # 1
    known, folders, names = set(), [], []
    for item in SETTINGS_SPEC:                                                                         # 2
        name, kind, default = item[0], item[1], item[2]
        aliases = tuple(item[3]) if len(item) > 3 else ()
        known.add(name)
        value = raw(name, aliases)
        if callable(default):
            default = default(env)
        if kind == "group":
            value, default = value.lower() if value is not None else None, group
        if kind == "connection":
            secret = _DB_SECRET_FOR.get(name)
            if value is not None:
                source = "set"
            elif secret == "repository_host" and _file_state(os.path.join(secrets_dir, secret)) != "found":
                source = "missing"
            else:
                source = "default"
            doc["settings"].append({"name": name, "value": None, "from": source, "hidden": True})
            line("INFO", "startup_setting", name=name, state="set" if value is not None else "not_set")
            continue
        doc["settings"].append({"name": name, "value": value if value is not None else default,
                                "from": "set" if value is not None else "default"})
        line("INFO", "startup_setting", name=name, state="set" if value is not None else "not_set",
             value=value if value is not None else (default if default is not None else "none"))
        if kind == "dir_write":
            folders.append((name, value or default, "write"))
        elif kind == "dirs_read":
            for r in roots:
                folders.append((name, r, "read"))
        elif kind == "file_write" and value:
            folders.append((name, os.path.dirname(value) or "/", "write"))
        elif kind == "names":
            names.append((name, value or default))
    exists, usable = _folder_state(secrets_dir, "read")                                                # 3
    line("INFO", "startup_secrets_folder", path=secrets_dir, exists="yes" if exists else "no",
         can_look_in="yes" if usable else "no")
    for name in SECRET_FILES:                                                                          # 4
        st = _file_state(os.path.join(secrets_dir, name))
        doc["secrets"].append({"name": name, "state": st})
        line("INFO", "startup_secret_file", name=name, state=st)
    pw = raw("DS_DB_PASSWORD_FILE") or os.path.join(secrets_dir, "sentinel_worker_password")           # 5
    st = _file_state(pw)
    doc["secrets"].append({"name": os.path.basename(pw), "state": st})
    line("INFO" if st == "found" else "WARNING", "startup_password_file", path=pw, state=st)
    for name, path, needs in folders:                                                                  # 6
        exists, usable = _folder_state(path, needs)
        doc["folders"].append({"setting": name, "path": path, "needs": needs, "exists": exists, "usable": usable})
        fields = {"setting": name, "path": path, "exists": "yes" if exists else "no"}
        fields["writable" if needs == "write" else "readable"] = "yes" if usable else "no"
        line("INFO" if usable or (needs == "write" and not exists) else "WARNING", "startup_folder", **fields)
    doc["loaded"] += loaded_names(names)
    for r in doc["reads"]:
        fields = {"type": r["type"], "offered": "yes" if r["offered"] else "no"}
        if r["why"]:
            fields["why"] = r["why"]
        elif places is None and WALKERS[r["type"]].needs_places:
            fields["needs"] = "contract_" + ".".join(map(str, PLACES_CONTRACT))     # looked for when the database is there
        line("INFO", "startup_reads", **fields)
    for item in doc["loaded"]:
        fields = {"kind": item["kind"], "name": item["name"], "version": item["version"] or "-", "origin": item["origin"],
                  "ok": "yes" if item["ok"] else "no"}
        if item["count"] is not None:
            fields["count"] = item["count"]
        if item["why"]:
            fields["why"] = item["why"]
        line("INFO", "startup_loaded", **fields)
    for name in sorted(k for k in env if k.startswith("DS_") and k not in known):                     # 7
        doc["unknown_settings"].append(name)
        line("WARNING", "startup_unknown_variable", name=name)
    if len(json.dumps(doc)) > REPORT_MAX_CHARS:            # never in practice: the lists are this worker's own
        doc["unknown_settings"] = doc["unknown_settings"][:20]
    return doc, lines


def release_notes_file(path=None):
    """release_notes.json beside the code (the standard 2026-49-187 §1): (the document, the SHA-256 of the file's bytes),
    or (None, None) when it can't be read."""
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "release_notes.json")
    try:
        with open(path, "rb") as f:
            data = f.read()
        return json.loads(data.decode("utf-8")), hashlib.sha256(data).hexdigest()
    except (OSError, ValueError):
        return None, None


def edition(text):
    """A contract's edition as its four numbers, so editions compare; None when it isn't one."""
    parts = str(text or "").split(".")
    return tuple(int(x) for x in parts) if len(parts) == 4 and all(x.isdigit() for x in parts) else None


# =====================================================================================
# 2. Logs
# =====================================================================================
class _NoTraceback(logging.Formatter):
    """The standard's format. A record carrying an exception (ours never do; a library's may) gets the
    exception's class instead of its traceback and its text."""

    def format(self, record):
        exc = record.exc_info
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        line = super().format(record)
        if exc and exc[0] is not None:
            line += " (" + exc[0].__name__ + ")"
        return line.splitlines()[0] if line else line


LOG_FORMAT = "%(asctime)s|%(levelname)s|%(message)s"

# A worker's log is broken by run (the standard 2026-49-222): the lines about a queue go to its run's file, those about no
# run to the worker's own, and one about a queue at WARNING or above to both. Stdout gets every line. A line belongs to
# the queue whose context it is written in: the claim's task, the tasks it starts, and its walk threads.
_QUEUE_LOG = contextvars.ContextVar("ds_discover_queue_log", default=None)


class QueueLog(object):
    """One queue's file, run_<run_id>/<service>_queue_<partition_id>.log under DS_LOG_DIR. A later attempt adds to it."""

    def __init__(self, settings, run_id, partition_id):
        self.rel = "run_%d/%s_queue_%d.log" % (run_id, settings.service, partition_id)
        self.path = os.path.join(settings.log_dir, self.rel)
        self._lock = threading.Lock()
        self._f = None

    def open(self):
        """None, or the problem {setting, step, path} of a run's folder or file that can't be made."""
        folder = os.path.dirname(self.path)
        try:
            if not os.path.isdir(folder):
                os.makedirs(folder, exist_ok=True)
                try:                    # every worker of the run writes here: open to whom the log folder is
                    os.chmod(folder, os.stat(os.path.dirname(folder)).st_mode & 0o7777)
                except OSError:
                    pass
        except OSError:
            return {"setting": "DS_LOG_DIR", "step": "create", "path": folder}
        try:
            self._f = open(self.path, "a", encoding="utf-8")
        except OSError:
            return {"setting": "DS_LOG_DIR", "step": "write", "path": folder}
        return None

    def write(self, text):
        with self._lock:
            if self._f is not None:
                self._f.write(text + "\n")
                self._f.flush()

    def close(self):
        with self._lock:
            f, self._f = self._f, None
            if f is not None:
                f.close()


class _QueueLogHandler(logging.Handler):
    def emit(self, record):
        q = _QUEUE_LOG.get()
        if q is not None:
            try:
                q.write(self.format(record))
            except (OSError, ValueError):
                pass                    # a full disk doesn't stop a walk: stdout has the line


def _own_log(record):
    """The worker's own file: what is about no queue, and anything at WARNING or above."""
    return _QUEUE_LOG.get() is None or record.levelno >= logging.WARNING


def remove_old_run_logs(settings, now=None):
    """This worker's own run files older than DS_LOG_RUN_DAYS, and a run's folder it leaves empty (the standard
    2026-49-222 §1.5). Never a file it didn't write. How many files went."""
    if not settings.log_run_days or not settings.log_dir:
        return 0
    limit = (time.time() if now is None else now) - settings.log_run_days * 86400
    mine = re.compile(r"^%s_queue_[0-9]+\.log$" % re.escape(settings.service))
    removed = 0
    try:
        folders = [e.path for e in os.scandir(settings.log_dir)
                   if re.match(r"^run_[0-9]+$", e.name) and e.is_dir(follow_symlinks=False)]
    except OSError:
        return 0
    for folder in folders:
        try:
            for e in list(os.scandir(folder)):
                if mine.match(e.name) and e.is_file(follow_symlinks=False) and e.stat().st_mtime < limit:
                    os.remove(e.path)
                    removed += 1
            if not os.listdir(folder):
                os.rmdir(folder)
        except OSError:
            continue
    return removed


def attach_log_file(settings):
    """The log file in DS_LOG_DIR, when the folder is there. None when it is attached or the folder isn't there (the
    log goes to stdout alone); {setting, step, path} when the folder is there and the file can't be written."""
    root = logging.getLogger()
    if any(isinstance(h, logging.FileHandler) for h in root.handlers):
        return None
    if not settings.log_dir or not os.path.isdir(settings.log_dir):
        return None
    try:
        fh = logging.FileHandler(os.path.join(settings.log_dir, settings.service + ".log"), encoding="utf-8")
    except OSError:
        return {"setting": "DS_LOG_DIR", "step": "write", "path": settings.log_dir}
    fh.setFormatter(_NoTraceback(LOG_FORMAT))
    fh.addFilter(_own_log)
    root.addHandler(fh)
    return None


def setup_logging(settings):
    """stdout always, and the log file when the folder can be used. Returns attach_log_file()'s problem."""
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
        h.close()
    out = logging.StreamHandler(sys.stdout)
    out.setFormatter(_NoTraceback(LOG_FORMAT))
    root.addHandler(out)
    queue_file = _QueueLogHandler()
    queue_file.setFormatter(_NoTraceback(LOG_FORMAT))
    root.addHandler(queue_file)
    problem = attach_log_file(settings)
    root.setLevel(logging.WARNING)
    log.setLevel(getattr(logging, settings.log_level.upper()))
    logging.getLogger("ds_connect_lib").setLevel(logging.WARNING)
    for name in ("quart", "uvicorn", "uvicorn.error", "uvicorn.access", "asyncpg", "hypercorn"):
        logging.getLogger(name).setLevel(logging.WARNING)
    return problem


def write_report_lines(lines, env=None):
    """The report, before the settings are checked (the standard §18.1): to stdout, and to the log file when
    DS_LOG_DIR can be used. A logger of its own, so nothing else is set up yet."""
    env = os.environ if env is None else env
    rlog = logging.getLogger("ds_discover.report")
    rlog.propagate = False
    rlog.setLevel(logging.INFO)
    handlers = [logging.StreamHandler(sys.stdout)]
    service = (env.get("DS_SERVICE") or "").strip() or "ds_discover"
    log_dir = (env.get("DS_LOG_DIR") or "").strip() or "/mnt/logs"
    if re.match(r"^[A-Za-z0-9_.-]{1,60}$", service) and os.path.isdir(log_dir):
        try:
            handlers.append(logging.FileHandler(os.path.join(log_dir, service + ".log"), encoding="utf-8"))
        except OSError:
            pass
    for h in handlers:
        h.setFormatter(_NoTraceback(LOG_FORMAT))
        rlog.addHandler(h)
    levels = {"INFO": logging.INFO, "WARNING": logging.WARNING, "ERROR": logging.ERROR}
    for level, text in lines:
        rlog.log(levels[level], text)
    return rlog, handlers


def kv(**items):
    """One key=value line: values are ids, codes and counts, never a name or a path."""
    return " ".join(k + "=" + str(v) for k, v in items.items())


def where(exc):
    """An exception as its class and where it happened, never its text or a traceback."""
    tb = exc.__traceback__
    last = None
    while tb is not None:
        last = tb
        tb = tb.tb_next
    place = (last.tb_frame.f_code.co_name + ":" + str(last.tb_lineno)) if last else "?"
    return type(exc).__name__ + "@" + place


# =====================================================================================
# 3. Reasons and the health summary
# =====================================================================================
# Each code is one English sentence, no full stop, 200 characters at most.
REASONS = {
    # the shared ones (the standard §13, and the hand-in's unlisted places)
    "unexpected": ("The worker failed unexpectedly: {reason}", ("reason",)),
    "place_unlisted": ("This place couldn't be listed: {reason}", ("reason",)),
    # this worker's own
    "data_source_inactive": ("The data source is inactive", ()),
    "type_not_walked": ("This worker can't walk data sources of type {source_type}", ("source_type",)),
    "path_outside_root_path": ("The path {path} isn't under the data source's folder {root_path}", ("path", "root_path")),
    "access_not_readable": ("Who can open it couldn't be read: {reason}", ("reason",)),
    "name_not_found": ("The {kind} {name}, named on the data estate, wasn't found", ("kind", "name", "more")),
    "sites_not_named": ("This tenant may read only the sites it was given. Give each site's full address on the data estate", ()),
}
# another try can't change these: the queue is released as failed, which ends the run at once (contract 2026.48.60.41 §3)
FINAL_REASONS = frozenset(("name_not_found", "sites_not_named"))
CUT_IN_TEXT = {"name_not_found": "name"}        # what is cut when the sentence is too long; params has it whole

HEALTH = {
    "idle": ("work", "Idle", ()),
    "working": ("work", "Working on the {stage} stage of run {run_id}", ("stage", "run_id")),
    "winding_down": ("work", "Finishing up on run {run_id}", ("run_id",)),
    "waiting_for_source": ("work", "Waiting as long as the data source asked, on run {run_id}", ("run_id",)),
    "contract_missing": ("problem", "The database is missing functions this worker needs", ("missing",)),
    "starting": ("problem", "The worker is still starting", ()),
    "reconnecting": ("problem", "The worker is reconnecting to the database", ()),
    "stopping": ("problem", "The worker is stopping", ()),
    "folder_unusable": ("problem", "The worker can't use the folder set by {setting}: the {step} step failed",
                        ("setting", "step")),
    "queue_set_aside": ("problem", "A queue of run {run_id} was set aside after the database refused it or didn't "
                        "answer three times", ("run_id",)),
    "worker_group_not_taken": ("problem", "This database can't take a worker group yet, so the worker takes no work", ()),
}
# the codes whose sentence is the standard's, word for word (2026-48-37 §7; queue_set_aside 2026-49-187 §8;
# folder_unusable architect 2026-49-113, ruling 3; worker_group_not_taken 2026-49-342 §1.2)
HEALTH_FROM_STANDARD = {"idle", "working", "winding_down", "contract_missing", "starting", "reconnecting", "stopping",
                        "queue_set_aside", "folder_unusable", "worker_group_not_taken"}


# When each is used: for the JSON this worker keeps current and sends with each hand-off (codes_documents()).
REASONS_WHEN = {
    "unexpected": "a release as retry for the worker's own fault: an exception inside a walk (its class is the "
                  "reason, never its text), or a fault it found, such as run_block_without_filter, "
                  "connection_v1_shaped, walk_incomplete, secret_in_checkpoint, objects_invalid",
    "place_unlisted": "on an element handed in with unlisted: a folder or a schema it found and couldn't list. At "
                      "once for a permission denied; after three tries for a timeout or a lost connection. reason "
                      "is a few words (permission denied, timed out), never a path",
    "data_source_inactive": "a release as retry: sys_get_data_source_connection answered data_source_inactive",
    "type_not_walked": "a release as retry: a queue held from before (a resume) whose data source is of a type "
                       "this image has no walk for. sys_post_partition_claim_next never offers one",
    "path_outside_root_path": "a release as retry: a directory filter's include path is inside the file roots "
                              "but not under the data source's root_path",
    "access_not_readable": "on an element handed in with access_unread: who can open it couldn't be read, and it is handed "
                           "in all the same. reason is a few words (permission denied, timed out), never a name or a path",
    "name_not_found": "a release as failed, before anything is read: a name on the data estate isn't in the data source. kind is "
                      "site, folder, drive, mailbox or group; name is the first one not found, whole; more is how many others weren't. "
                      "The name is in the reason only, never in the log",
    "sites_not_named": "a release as failed, before anything is read: the data estate names no site, and the tenant's "
                       "registration may read only the sites it was given (Sites.Selected), which it can't list",
}
HEALTH_WHEN = {
    "idle": "holds no queue",
    "working": "holds a queue and is walking it",
    "winding_down": "told to stop, pause or cancel, or SIGTERM: handing in the buffer before letting go",
    "waiting_for_source": "holds a queue, and the data source asked the walk to slow down: it waits as long as the source said. "
                          "How often and for how long is in the queue's numbers, throttled and throttled_seconds",
    "contract_missing": "the contract check found functions missing or not executable. The names are in "
                        "params.missing, not in the text. Not ready",
    "starting": "checked in, and not yet ready: before the first contract check and the first read of what it holds",
    "reconnecting": "the link to the database broke after check-in. Walks go on into the buffer, up to "
                    "DS_DISCOVER_BUFFER_MAX",
    "stopping": "SIGTERM: the status is stopping",
    "folder_unusable": "DS_LOG_DIR is there and the worker can't write its log file in it, or a run's folder in it can't be "
                       "made or written (params: setting, step). A queue in hand goes on, in the worker's own log. No new "
                       "work is taken; checked again after 5, 15 and 30 seconds, then every 60, and ready again "
                       "without a restart once it can be used. A log folder that isn't there is no problem: the log "
                       "then goes to stdout alone",
    "queue_set_aside": "a complete or a release refused the same way three times, or timing out three times with the "
                       "database still there: the queue is let go of in the worker "
                       "and not renewed. Not ready while the database still lists the queue as this worker's; read "
                       "again every 60 seconds",
    "worker_group_not_taken": "DS_WORKER_GROUP is set and the database's check-in has no argument for it: the worker checks in "
                              "and sends its heartbeat, and takes no work. Looked at again at every contract check, and it "
                              "starts work without a restart once the database can take the group",
}


def codes_documents():
    """(health codes, reasons): this worker's own, as the JSON it sends with each hand-off."""
    health = {"version": "discover " + __version__, "worker_type": WORKER_TYPE, "standard": STANDARD, "codes": [
        {"key": k, "code": code, "text": t, "params": list(p), "when": HEALTH_WHEN[code],
         "from": "standard" if code in HEALTH_FROM_STANDARD else "discover"}
        for code, (k, t, p) in HEALTH.items()]}
    reasons = {"version": "discover " + __version__,
               "note": "The reasons this worker sends: its own, below, and every code of ds_connect_lib's catalogue "
                       "(" + dcl.__version__ + ") for a release because the data source, or one place in it, can't "
                       "be reached. One code for one sentence, no full stop, 200 characters at most.",
               "reasons": [{"code": code, "params": list(p), "text": t, "where": REASONS_WHEN[code],
                            "sent_by": "discover"} for code, (t, p) in REASONS.items()]}
    return health, reasons


def _sentence(template, params):
    text = template.format(**{k: ("?" if v is None else v) for k, v in params.items()})
    text = " ".join(text.split()).rstrip(" .")
    return text if len(text) <= 200 else text[:199].rstrip() + "…"


def reason(code, params=None):
    """{"code", "params", "text"} for one of this worker's codes, or one of the library's."""
    params = dict(params or {})
    if code in REASONS:
        template, keys = REASONS[code]
        params = {k: params.get(k) for k in keys}
        shown, cut = dict(params), CUT_IN_TEXT.get(code)
        if cut:
            over = len(template.format(**shown)) - 200
            if over > 0:
                shown[cut] = str(shown[cut])[:-(over + 1)].rstrip() + "…"
        return {"code": code, "params": params, "text": _sentence(template, shown)}
    return {"code": code, "params": params, "text": dcl.message(code, params)}


def health_item(code, params=None):
    _key, template, keys = HEALTH[code]
    params = dict(params or {})
    shown = {k: params.get(k) for k in keys if k != "missing"}
    if "missing" in keys:
        shown_params = {"missing": list(params.get("missing") or [])}
    else:
        shown_params = shown
    return {"code": code, "params": shown_params, "text": _sentence(template, shown)}


def unexpected(exc_or_class):
    name = exc_or_class if isinstance(exc_or_class, str) else type(exc_or_class).__name__
    return reason("unexpected", {"reason": name})


# =====================================================================================
# 4. The database
# =====================================================================================
class DbGone(Exception):
    """The call didn't get an answer: no link, a dropped link, or a time limit. Its outcome is unknown."""


class ContractBroken(DbGone):
    """The function or a parameter is gone or changed (42883, 3F000, 42501, 42P01): back to the contract check."""


class DbRefusal(Exception):
    """The database answered with an error. Matched on its HINT, never on the message."""

    def __init__(self, sqlstate, hint, detail=None):
        super().__init__(str(sqlstate) + " " + str(hint))
        self.sqlstate = sqlstate
        self.hint = hint
        self.detail = detail


class NotService(Exception):
    """The login isn't the workers' login: log it and exit 1."""


CONTRACT_STATES = {"42883", "3F000", "42501", "42P01"}


def _is_link_error(exc):
    if isinstance(exc, (OSError, ConnectionError, asyncpg.exceptions.InterfaceError)):
        return True
    if isinstance(exc, asyncpg.exceptions.PostgresConnectionError):
        return True
    st = getattr(exc, "sqlstate", None) or ""
    return st.startswith("08") or st in ("57P01", "57P02", "57P03")


def _set_keepalive(con):
    """TCP keepalives on the long-lived link: idle 30 s, interval 10 s, 3 probes."""
    try:
        import socket
        sock = getattr(con, "_transport", None)
        sock = sock.get_extra_info("socket") if sock is not None else None
        if sock is None:
            return
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for opt, val in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
            if hasattr(socket, opt):
                sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)
    except Exception:
        pass


class Database(object):
    """Two links: one long-lived connection of the worker's own, and a small pool for the calls."""

    def __init__(self, settings):
        self.s = settings
        self.link = None
        self.pool = None
        self.connected = False
        self.on_contract_broken = None
        self.generation = 0             # goes up by one at every successful connect

    def _kwargs(self):
        return dict(host=self.s.db_host, port=self.s.db_port, database=self.s.db_name, user=self.s.db_user,
                    password=lambda: read_database_password(self.s.db_password_file),
                    statement_cache_size=0,
                    server_settings={"application_name": self.s.service},
                    timeout=10)

    async def connect(self):
        await self.close()
        try:
            self.link = await asyncpg.connect(**self._kwargs())
            _set_keepalive(self.link)
            self.pool = await asyncpg.create_pool(min_size=1, max_size=4, **self._kwargs())
        except asyncpg.PostgresError as e:
            await self.close()
            if getattr(e, "hint", None) == "not_service":
                raise NotService()
            raise DbGone(type(e).__name__)
        except Exception as e:
            await self.close()
            raise DbGone(type(e).__name__)
        self.connected = True
        self.generation += 1

    async def close(self):
        self.connected = False
        link, pool = self.link, self.pool
        self.link = self.pool = None
        if link is not None:
            try:
                await asyncio.wait_for(link.close(), 2)
            except Exception:
                link.terminate()
        if pool is not None:
            try:
                await asyncio.wait_for(pool.close(), 2)
            except Exception:
                pool.terminate()

    def mark_gone(self):
        if self.connected:
            log.warning("database link lost")
        self.connected = False

    async def ping(self):
        if not self.connected or self.link is None:
            raise DbGone("not_connected")
        try:
            await self.link.fetchval("select 1", timeout=PING_SEC)
        except Exception as e:
            self.mark_gone()
            raise DbGone(type(e).__name__)

    async def fetch_catalog(self, sql, *args):
        """A read of pg_catalog for the contract check (not a table of the product)."""
        if not self.connected or self.pool is None:
            raise DbGone("not_connected")
        try:
            async with self.pool.acquire(timeout=10) as con:
                return await con.fetch(sql, *args, timeout=10)
        except asyncpg.PostgresError as e:
            if _is_link_error(e):
                self.mark_gone()
                raise DbGone(type(e).__name__)
            raise DbRefusal(e.sqlstate, getattr(e, "hint", None))
        except Exception as e:
            if _is_link_error(e):
                self.mark_gone()
            raise DbGone(type(e).__name__)

    async def call(self, fn, timeout=10.0, **params):
        """select sentinel.<fn>(name => value, ...): the answer as Python. jsonb values go as JSON text."""
        if not self.connected or self.pool is None:
            raise DbGone("not_connected")
        names = list(params)
        sql = "select sentinel." + fn + "(" + ", ".join(n + " => $" + str(i + 1) for i, n in enumerate(names)) + ")"
        args = [json.dumps(v) if isinstance(v, (dict, list)) else v for v in params.values()]
        try:
            async with self.pool.acquire(timeout=timeout) as con:
                value = await con.fetchval(sql, *args, timeout=timeout)
        except asyncpg.PostgresError as e:
            hint = getattr(e, "hint", None)
            if hint == "not_service":
                raise NotService()
            if _is_link_error(e):
                self.mark_gone()
                raise DbGone(type(e).__name__)
            if e.sqlstate in CONTRACT_STATES:
                if self.on_contract_broken:
                    self.on_contract_broken()
                raise ContractBroken(e.sqlstate)
            raise DbRefusal(e.sqlstate, hint, getattr(e, "detail", None))
        except (asyncio.TimeoutError, TimeoutError):
            raise DbGone("timeout")
        except Exception as e:
            if _is_link_error(e):
                self.mark_gone()
            raise DbGone(type(e).__name__)
        if isinstance(value, str):
            try:
                return json.loads(value)
            except ValueError:
                return value
        return value


# =====================================================================================
# 5. The contract
# =====================================================================================
# The functions this worker calls and the named parameters it sends. Optional ones are looked
# for and used when they're there; never a broken contract when they aren't.
CONTRACT_BASE = {
    "sys_post_worker_checkin": ("v_worker_type", "v_worker_name", "v_worker_version", "v_address", "v_port",
                                "v_capabilities"),
    "sys_post_worker_heartbeat": ("v_worker_id", "v_status"),
}
CONTRACT_JOB = {
    "sys_get_data_source_connection": ("v_data_source_id",),
    "sys_post_partition_claim_next": ("v_worker_id",),
    "sys_post_partition_renew": ("v_run_id", "v_stage", "v_partition_id", "v_worker_id", "v_attempt",
                                 "v_progress", "v_checkpoint"),
    "sys_post_partition_complete": ("v_run_id", "v_stage", "v_partition_id", "v_worker_id", "v_attempt",
                                    "v_summary"),
    "sys_post_partition_release": ("v_run_id", "v_stage", "v_partition_id", "v_worker_id", "v_attempt",
                                   "v_outcome", "v_code", "v_params", "v_text"),
    "sys_get_partitions_held": ("v_worker_id",),
    "sys_post_discovered_objects": ("v_run_id", "v_partition_id", "v_worker_id", "v_attempt", "v_objects"),
}
CONTRACT_OPTIONAL = {"sys_post_worker_heartbeat": ("v_health",),
                     # db 2026-48-22: the worker's report; db 2026-48-39: its group
                     "sys_post_worker_checkin": ("v_report", "v_worker_group"),
                     "sys_post_partition_claim_next": ("v_worker_group",),
                     "sys_post_worker_report": ("v_worker_id", "v_report"),      # ... sent again when it changes
                     "sys_post_object_start": ("v_unit",),                       # db 2026-48-23: the place being walked
                     "sys_post_release_notes": ("v_worker_id", "v_hash", "v_notes"),     # db 2026-48-28
                     "sys_post_discovered_objects": ("v_access",),               # db 2026-48-38: who can open what
                     # db 2026-48-42: drives and mail folders, each with its marker
                     "sys_get_discovery_places": ("v_run_id", "v_partition_id", "v_worker_id", "v_attempt", "v_places"),
                     "sys_post_discovered_places": ("v_run_id", "v_partition_id", "v_worker_id", "v_attempt", "v_places")}
GROUP_CALLS = frozenset(("sys_post_worker_checkin.v_worker_group", "sys_post_partition_claim_next.v_worker_group"))
PLACES_CALLS = frozenset(fn + "." + p for fn in ("sys_get_discovery_places", "sys_post_discovered_places")
                         for p in CONTRACT_OPTIONAL[fn])

_CONTRACT_SQL = """
select p.proname, p.proargnames, p.proargmodes, p.pronargs, has_function_privilege(p.oid, 'EXECUTE') as can_run
  from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace
 where n.nspname = 'sentinel' and p.proname = any($1::text[])
"""


async def check_contract(db):
    """(base_ok, job_ok, missing names, optional present). A name is 'fn', 'fn(v_param)' or 'fn (no execute)'."""
    wanted = dict(CONTRACT_BASE)
    wanted.update(CONTRACT_JOB)
    rows = await db.fetch_catalog(_CONTRACT_SQL, sorted(set(wanted) | set(CONTRACT_OPTIONAL)))
    found = {}
    for r in rows:
        names = list(r["proargnames"] or [])
        modes = list(r["proargmodes"] or [])
        if modes:
            names = [n for n, m in zip(names, modes) if m in ("i", "b", "v")]
        entry = found.setdefault(r["proname"], [])
        entry.append((set(names), bool(r["can_run"])))

    def problems(fn, params):
        if fn not in found:
            return [fn]
        best = None
        for names, can_run in found[fn]:
            miss = [fn + "(" + p + ")" for p in params if p not in names]
            if not can_run:
                miss.append(fn + " (no execute)")
            if best is None or len(miss) < len(best):
                best = miss
        return best

    missing_base, missing_job = [], []
    for fn, params in CONTRACT_BASE.items():
        missing_base += problems(fn, params)
    for fn, params in CONTRACT_JOB.items():
        missing_job += problems(fn, params)
    optional = set()
    for fn, params in CONTRACT_OPTIONAL.items():
        for p in params:
            if fn in found and any(p in names and can_run for names, can_run in found[fn]):
                optional.add(fn + "." + p)
    return (not missing_base, not missing_base and not missing_job, missing_base + missing_job, optional)


# =====================================================================================
# 6. Walkers
# =====================================================================================
class WalkStopped(Exception):
    """Raised at a stop point when the walk has been told to stop. Not an error."""


class WalkAbandoned(WalkStopped):
    """The queue is no longer this worker's: nothing more may be written for it."""


class WalkerFault(Exception):
    """A walker broke a rule of the hand-in (an element without its required keys, a secret in an element)."""


class OutOfReach(Exception):
    """The whole data source, or a path its filter names, can't be walked, for a reason with one of this
    worker's codes. A release as retry, like a ConnectError (which carries the library's codes)."""

    def __init__(self, code, params=None):
        super().__init__(code)
        self.code = code
        self.params = dict(params or {})


class QueueSetAside(Exception):
    """A complete or a release refused the same way SET_ASIDE_AFTER times (the standard §12)."""
    def __init__(self, fn, hint):
        super().__init__(fn)
        self.fn = fn
        self.hint = hint


class FilterInvalid(Exception):
    """The filter has a value of the wrong shape for its key. The database checks filters, so this is a fault."""


class Unit(object):
    """The largest piece of a walk that can be finished and ticked off: a drive, a mailbox, a schema.
    Units are walked in order of their id, the same order on every attempt."""
    __slots__ = ("id",)

    def __init__(self, unit_id):
        self.id = str(unit_id)

    def __repr__(self):
        return "Unit(" + self.id + ")"


class WalkContext(object):
    """What a walker gets. It runs in a worker thread: everything here is safe to call from one."""

    def __init__(self, claim, source_type, handle, connection, scope, settings, stop_event, handin, secret_keys,
                 opener=None):
        self.run_id = claim.run_id
        self.source_type = source_type
        self.handle = handle
        # the connection's non-secret values (root_path, host, ...): a walker never needs a secret,
        # because the library has signed in already
        self.connection = {k: v for k, v in (connection or {}).items() if k not in set(secret_keys)}
        self.scope = dict(scope or {})
        self.file_roots = list(settings.file_roots)
        self.statement_sec = settings.statement_sec
        self.settings = settings
        self.reads_access = claim.reads_access      # hand in who can open each object
        self.access = None                          # what has been read of it: a read_access.AccessBook, made by the walker
        self.places = None                          # the database's calls for places: a ClaimPlaces, or None when it has none
        self.directory = (getattr(claim, "run_block", None) or {}).get("directory")   # what the claim says of the tenant's directory: {read, read_at}
        self._stop = stop_event
        self._handin = handin
        self._tls = threading.local()
        self._opener = opener

    def stopping(self):
        return self._stop.is_set()

    def wait_stop(self, seconds):
        """True as soon as the walk is told to stop, False after `seconds` without it."""
        return self._stop.wait(seconds)

    def open_handle(self):
        """Another sign-in through the library, with the data source's connection, secrets and all, which the
        walker never sees: for a second walk thread (a database handle is one per thread), or after a
        connection broke. Raises ConnectError with the library's code, as check() would."""
        if self._opener is None:
            raise dcl.ConnectError("unexpected", {"reason": "no_opener"})
        return self._opener()

    def stop_point(self):
        """Call at every point the walk can stop cleanly: after each page of results, between objects."""
        if self._stop.is_set():
            raise WalkStopped()

    def sleep(self, seconds):
        """A pause in the walk (before a retry) that ends at once, with WalkStopped, when the walk is told to stop."""
        if self._stop.wait(max(0.0, float(seconds))):
            raise WalkStopped()

    def pass_over(self, n=1):
        """Count files and folders the walk passed over by left_out(): counted, never named (§7)."""
        self._handin.pass_over(n, getattr(self._tls, "unit", None))

    def emit(self, element):
        """Hand an element to the buffer. Parents before children: emit a container before what is in it."""
        for k in ("key", "name", "obj_type", "obj_subtype"):
            v = element.get(k)
            if k == "obj_subtype" and v is None and element.get("obj_type") == "message":
                continue                            # a message has none (contract 2026.48.60.41 §3)
            if not isinstance(v, str) or not v:
                raise WalkerFault("element_without_" + k)
        self._handin.emit(element, getattr(self._tls, "unit", None))

    def unlisted(self, key, name, path, under, obj_type, obj_subtype, code="place_unlisted", params=None,
                 host=None, parent_key=None):
        """A place found and not listable, as its element: everything whose path begins with `under` is spared."""
        r = reason(code, params or {})
        if host is None and not getattr(WALKERS.get(self.source_type), "no_host", False):
            host = self.source_type
        return {"key": key, "parent_key": parent_key, "host": host, "path": path, "name": name,
                "obj_type": obj_type, "obj_subtype": obj_subtype, "bytes": None, "rows": None,
                "created_at": None, "modified_at": None, "accessed_at": None, "owners": [],
                "to_scan": False, "source": {}, "schema": None, "metadata": {},
                "unlisted": {"under": under, "code": r["code"], "params": r["params"], "text": r["text"]}}


PLACE_TRIES = 3                     # a place that can't be listed (a folder, a schema): tried this many times in all
PLACE_RETRY_DELAYS = (2.0, 5.0)     # seconds before the second and the third try


class Walker(object):
    """One source type's walk. Subclasses set source_type, by, default_threads, and implement units() and
    walk_unit(). Both run in worker threads and call ctx.stop_point() at every page."""
    source_type = None
    by = "unit"                 # what the checkpoint's units are: "drive_id", "schema", "path"
    default_threads = 1
    needs_places = False        # its units are places of the database's (contract 2026.48.60.41): not offered without them
    no_host = False             # what it hands in has no host

    def __init__(self, ctx):
        self.ctx = ctx

    def numbers(self):
        """Counts of its own for the queue's progress and its summary: numbers, by name."""
        return {}

    def waiting(self):
        """Whether the data source asked it to slow down, and it is waiting as long as it was told."""
        return False

    def units(self):
        raise NotImplementedError

    def walk_unit(self, unit):
        raise NotImplementedError

    def place(self, unit):
        """The unit as the element it would be handed in as if it couldn't be listed, or None when it has none. It is
        announced with it: should the worker die in the unit three times, the database lists it as skipped."""
        return None

    def close(self):
        """After the last walk thread has ended: let go of anything the walker opened itself."""


WALKERS = {}                    # source type -> Walker subclass; filled by the walk modules as they are ported


def register(walker_cls):
    WALKERS[walker_cls.source_type] = walker_cls
    return walker_cls


# The files an operating system leaves behind (architect 2026-49-106 §7; Kevin, 9 December: "They add no value").
# Never handed in on a file share, and the folders never walked into. No setting: every file walk asks this one
# function, so the file families to come follow the same rule. $RECYCLE.BIN and .Trashes are not among them: they
# hold real files that someone deleted. A zip's __MACOSX/ and ._ entries are scan's, not discovery's.
LEFT_OUT_FILES = frozenset((".ds_store", "thumbs.db", "desktop.ini"))
LEFT_OUT_FILE_PREFIXES = ("._", "~$")                  # AppleDouble files; the lock file Office writes while a document is open
LEFT_OUT_FOLDERS = frozenset(("__macosx", ".spotlight-v100", ".fseventsd", "system volume information"))


def left_out(name, folder):
    """True for a file (folder=False) or a folder (folder=True) an operating system leaves behind. Names are compared
    without case, as the shares that write them compare them."""
    n = name.lower()
    if folder:
        return n in LEFT_OUT_FOLDERS
    return n in LEFT_OUT_FILES or n.startswith(LEFT_OUT_FILE_PREFIXES)


# =====================================================================================
# 7. The hand-in buffer
# =====================================================================================
class HandIn(object):
    """Elements in walk order, shared by the walk threads (emit) and the event loop (peek, mark_stored).

    A batch is always the front of the buffer, so a parent emitted before its child is handed in
    in the same batch or an earlier one. A unit is finished when its end has been seen and its last
    element is in a stored batch; the checkpoint is the last unit before the first unfinished one,
    with the elements, their bytes and the files passed over up to it, so a resumed claim counts the run.

    What a walk has read of a place (a drive) waits here until its last element is stored, and its unit isn't finished before
    the database has been told of it: a resumed claim would skip the unit, and nobody would tell it then."""

    def __init__(self, buffer_max, by, inherited_checkpoint=None):
        self.cv = threading.Condition()
        self.items = deque()            # (seq, element, monotonic time added)
        self.next_seq = 1
        self.stored_through = 0
        self.buffer_max = buffer_max
        self.abandoned = False
        self.by = by
        self.units = []                 # this attempt's units, in order
        self.skipped = 0                # units the inherited checkpoint covered
        self.unit_last_seq = {}         # unit index -> seq of its last element so far
        self.unit_ended = set()
        self.unit_objects = {}          # unit index -> elements emitted
        self.unit_unlisted = {}
        self.low_water = 0              # units [0, low_water) are finished
        self.ticked = []                # units ticked off since the last take_ticked()
        self.inherited = inherited_checkpoint
        self.checkpoint = None          # the newest low-water mark of this attempt
        self.checkpoint_sent = None
        self.handed_in = 0              # stored by this claim
        self.base_handed_in = 0         # handed in up to the inherited checkpoint's mark, by earlier claims
        self.done_objects = 0           # elements of this claim's finished units
        self.bytes = 0                  # the bytes of the elements this claim stored (architect 2026-49-106, item 3)
        self.base_bytes = 0
        self.unit_bytes = {}
        self.done_bytes = 0
        self.left_out = 0               # passed over outside any unit (a top folder, an include path): this attempt's
        self.base_left_out = 0
        self.unit_left_out = {}
        self.done_left_out = 0
        self.places = deque()           # (the element it waits for, unit index, what was read, monotonic time added)
        self.unit_places = {}           # unit index -> its places not told yet
        self.directory = isinstance(inherited_checkpoint, dict) and inherited_checkpoint.get("directory") is True
        self.numbers = None             # the walk's own counts: a function
        self.last_activity = time.monotonic()

    # ---- set up
    def set_units(self, units, skipped):
        with self.cv:
            self.units = list(units)
            self.skipped = skipped
            mark = self.inherited if skipped and isinstance(self.inherited, dict) else {}

            def count(key):
                n = mark.get(key)
                return n if isinstance(n, int) and not isinstance(n, bool) and n >= 0 else 0
            self.base_handed_in, self.base_bytes, self.base_left_out = count("handed_in"), count("bytes"), count("left_out")

    # ---- walk threads
    def emit(self, element, unit_index):
        with self.cv:
            while len(self.items) >= self.buffer_max and not self.abandoned:
                self.cv.wait(0.5)
            if self.abandoned:
                raise WalkAbandoned()
            seq = self.next_seq
            self.next_seq += 1
            self.items.append((seq, element, time.monotonic()))
            if unit_index is not None:
                self.unit_last_seq[unit_index] = seq
                self.unit_objects[unit_index] = self.unit_objects.get(unit_index, 0) + 1
                b = element.get("bytes")
                if b:
                    self.unit_bytes[unit_index] = self.unit_bytes.get(unit_index, 0) + b
                if "unlisted" in element:
                    self.unit_unlisted[unit_index] = self.unit_unlisted.get(unit_index, 0) + 1
            self.last_activity = time.monotonic()
            self.cv.notify_all()

    def pass_over(self, n, unit_index):
        with self.cv:
            if unit_index is None:
                self.left_out += n
            else:
                self.unit_left_out[unit_index] = self.unit_left_out.get(unit_index, 0) + n

    def place_read(self, doc, unit_index):
        """Everything of a place that is handed in has been emitted: what the database is to be told of it."""
        with self.cv:
            self.places.append((self.unit_last_seq.get(unit_index, 0), unit_index, doc, time.monotonic()))
            self.unit_places[unit_index] = self.unit_places.get(unit_index, 0) + 1

    def unit_end(self, unit_index):
        with self.cv:
            self.unit_ended.add(unit_index)
            self._advance()

    # ---- event loop
    def pending(self):
        with self.cv:
            return len(self.items)

    def oldest_age(self):
        with self.cv:
            return (time.monotonic() - self.items[0][2]) if self.items else 0.0

    def peek(self, n):
        with self.cv:
            return [(seq, el) for seq, el, _t in list(self.items)[:n]]

    def mark_stored(self, through_seq, count):
        with self.cv:
            while self.items and self.items[0][0] <= through_seq:
                self.bytes += self.items.popleft()[1].get("bytes") or 0
            self.stored_through = max(self.stored_through, through_seq)
            self.handed_in += count
            self.last_activity = time.monotonic()
            self._advance()
            self.cv.notify_all()

    def _ready(self):
        return [p for p in self.places if p[0] <= self.stored_through]

    def places_ready(self):
        """The places whose elements are all stored, as many as one call may carry."""
        with self.cv:
            return self._ready()[:PLACES_A_CALL]

    def places_due(self, max_age, now):
        """Whether to tell the database of them: at once when `now`, else when there are enough or one has waited long."""
        with self.cv:
            ready = self._ready()
            return bool(ready) and (now or len(ready) >= PLACES_A_CALL or time.monotonic() - ready[0][3] >= max_age
                                    or sum(len(p[2].get("marker") or "") for p in ready) >= PLACES_CHARS)

    def places_told(self, told):
        with self.cv:
            for p in told:
                self.places.remove(p)
                self.unit_places[p[1]] -= 1
            self.last_activity = time.monotonic()
            self._advance()

    def directory_told(self):
        with self.cv:
            self.directory = True
            self._mark()

    def _advance(self):
        while self.low_water < len(self.units):
            i = self.low_water
            if (i not in self.unit_ended or self.unit_last_seq.get(i, 0) > self.stored_through
                    or self.unit_places.get(i)):
                break
            self.low_water += 1
            self.ticked.append(i)
            self.done_objects += self.unit_objects.get(i, 0)
            self.done_bytes += self.unit_bytes.get(i, 0)
            self.done_left_out += self.unit_left_out.get(i, 0)
        if self.low_water > 0:
            self._mark()

    def _mark(self):
        """The checkpoint as things stand. Before a unit is finished there is one only when the directory was handed in: it
        keeps what an earlier claim had reached."""
        inherited = self.inherited.get("done_through") if self.skipped else None
        self.checkpoint = {"v": 1, "by": self.by,
                           "done_through": self.units[self.low_water - 1].id if self.low_water > 0 else inherited,
                           "handed_in": self.base_handed_in + self.done_objects,
                           "bytes": self.base_bytes + self.done_bytes,
                           "left_out": self.base_left_out + self.done_left_out}
        if self.directory:
            self.checkpoint["directory"] = True

    def take_ticked(self):
        with self.cv:
            out, self.ticked = self.ticked, []
            return [(self.skipped + i + 1, self.unit_objects.get(i, 0), self.unit_unlisted.get(i, 0)) for i in out]

    def checkpoint_unsent(self):
        """The checkpoint to give at the next renewal, or None when it hasn't moved since it was last given."""
        with self.cv:
            cp = self.checkpoint
            if cp is None or cp == self.checkpoint_sent:
                return None
            if len(json.dumps(cp)) > CHECKPOINT_MAX_CHARS:
                return None
            return dict(cp)

    def checkpoint_given(self, cp):
        with self.cv:
            self.checkpoint_sent = cp

    def abandon(self):
        with self.cv:
            self.abandoned = True
            self.items.clear()
            self.places.clear()
            self.cv.notify_all()

    def counts(self):
        """The queue's progress, and at the end its summary: units are how far the walk has got; bytes is the sum
        over the elements handed in; left_out counts the files and folders passed over by left_out(). A walk of
        Microsoft's cloud adds its own: how often it was asked to slow down, and for how long."""
        own = self.numbers() if self.numbers is not None else {}
        with self.cv:
            total = self.skipped + len(self.units)
            return dict({"units_total": total, "units_done": self.skipped + self.low_water,
                         "handed_in": self.base_handed_in + self.handed_in, "bytes": self.base_bytes + self.bytes,
                         "left_out": self.left_out + self.base_left_out + sum(self.unit_left_out.values())}, **own)

    def all_finished(self):
        with self.cv:
            return self.low_water == len(self.units) and not self.items and not self.places


def resume_skip(units, checkpoint, by):
    """(units still to walk, how many the checkpoint covered). A checkpoint that doesn't fit is ignored."""
    ordered = sorted(units, key=lambda u: u.id)
    if not isinstance(checkpoint, dict) or checkpoint.get("v") != 1 or checkpoint.get("by") != by:
        return ordered, 0
    mark = checkpoint.get("done_through")
    if not isinstance(mark, str) or not mark:
        return ordered, 0
    rest = [u for u in ordered if u.id > mark]
    return rest, len(ordered) - len(rest)


# =====================================================================================
# 8. The claim: one queue, from claim to complete or release
# =====================================================================================
FILTER_KEYS = ("scope_snapshot",)      # the claim's run block, as DB-70 builds it
_STOP_RANK = {"sigterm": 1, "paused": 2, "stopped": 3, "cancelled": 4, "lost": 9}


class DirectoryNotRead(Exception):
    """The tenant's people and groups can't be read or handed in: the run goes on without them. Its text is a few words."""


class ClaimPlaces(object):
    """The database's calls for places, as a walk's threads use them (contract 2026.48.60.41 §3)."""

    def __init__(self, claim, loop):
        self.claim, self.loop = claim, loop
        self.usable = True              # False once the database says that no marker of this run's may be used

    def _wait(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result()

    def markers(self, places):
        """{place: marker} of those that have one this run may use. The others are read whole."""
        return self._wait(self.claim.ask_markers(self, places)) if self.usable and places else {}

    def read(self, place, how, marker, gone):
        """Everything of the place that is handed in has been emitted. how: "whole" or "changes"; the marker for the next run, or
        None; the keys that are no longer there."""
        self.claim.handin.place_read({"place": place, "read": how, "marker": marker, "gone": list(gone)},
                                     getattr(self.claim.walker.ctx._tls, "unit", None))


class Claim(object):

    def __init__(self, svc, run_id, stage, partition_id, attempt, run_block, resumed=False):
        self.svc = svc
        self.resumed = resumed          # held from before: one renewal at once (the standard §8)
        self.run_id = int(run_id)
        self.stage = stage
        self.partition_id = int(partition_id)
        self.attempt = int(attempt)
        self.run_block = dict(run_block or {})
        self.state = "working"
        self.stop_kind = None
        self.stop_event = threading.Event()
        self.stop_deadline = None
        self.fault = None               # (reason dict) when the walk failed
        self.lost = False
        self.handin = None
        self.walker = None
        self.handle = None
        self.renew_wake = asyncio.Event()
        self.renew_lock = asyncio.Lock()
        self.task = None
        self.renew_task = None
        self.threads_done = False
        self.secrets = []
        self.refusals = 0
        self.started = time.monotonic()
        self._finished = False
        self._fault_lock = threading.Lock()
        self.reads_access = False
        self.access_refused = None      # the reason's words, once what was read of access can't be handed in
        self.log_file = None            # its run's log file, while the claim is worked
        self.outcome = "failed"         # for the worker's own log: how the queue ended here
        self._unit = None               # the place being walked, as announced; None when it isn't one to announce
        self._untold = False            # the database couldn't be told of it: the next renewal does
        self._announce_lock = asyncio.Lock()

    # ---- its log
    def say(self, level, text):
        """A line about this queue from outside its own tasks (a stop, a SIGTERM): it goes to its run's file too."""
        token = _QUEUE_LOG.set(self.log_file)
        try:
            log.log(level, text)
        finally:
            _QUEUE_LOG.reset(token)

    def _open_log(self):
        """The queue's lines go to its run's file from here on (the standard 2026-49-222). When the folder or the file
        can't be made, they stay in the worker's own log and the worker takes no more work until they can."""
        s = self.svc.s
        if not s.log_dir or not os.path.isdir(s.log_dir):
            return
        f = QueueLog(s, self.run_id, self.partition_id)
        problem = f.open()
        if problem is not None:
            self.svc.note_folder(problem)
            return
        self.log_file = f
        log.info("queue_log_opened " + kv(run_id=self.run_id, partition_id=self.partition_id, file=f.rel))
        _QUEUE_LOG.set(f)
        log.info("queue_log " + kv(run_id=self.run_id, stage=self.stage, partition_id=self.partition_id,
                                   attempt=self.attempt, worker=s.service, version=__version__))

    def _close_log(self):
        f, self.log_file = self.log_file, None
        if f is None:
            return
        _QUEUE_LOG.set(None)
        f.close()
        log.info("queue_log_closed " + kv(run_id=self.run_id, partition_id=self.partition_id, outcome=self.outcome,
                                          **(self.handin.counts() if self.handin else {})))

    # ---- identity
    def ids(self):
        return dict(v_run_id=self.run_id, v_stage=self.stage, v_partition_id=self.partition_id,
                    v_worker_id=self.svc.worker_id, v_attempt=self.attempt)

    def block(self):
        since = time.monotonic() - (self.handin.last_activity if self.handin else self.started)
        out = {"run_id": self.run_id, "stage": self.stage, "partition_id": self.partition_id,
               "attempt": self.attempt, "state": self.state, "seconds_since_progress": int(since)}
        out.update(self.handin.counts() if self.handin else {"units_total": 0, "units_done": 0, "handed_in": 0})
        return out

    def _run_value(self, *names):
        for n in names:
            if n in self.run_block and self.run_block[n] is not None:
                return self.run_block[n]
        ds = self.run_block.get("data_source")
        ds = ds if isinstance(ds, dict) else {}
        for n in names:
            if n in ds and ds[n] is not None:
                return ds[n]
        return None

    # ---- stopping
    def request_stop(self, kind):
        if self.stop_kind is None or _STOP_RANK[kind] > _STOP_RANK[self.stop_kind]:
            if self.stop_kind is None:
                self.say(logging.INFO, kv(discover="stop", run=self.run_id, why=kind))
            self.stop_kind = kind
        if kind == "sigterm" and self.stop_deadline is None:
            self.stop_deadline = time.monotonic() + SIGTERM_GRACE_SEC
        self.state = "winding_down"
        self.stop_event.set()

    def mark_lost(self, why):
        if not self.lost:
            self.say(logging.WARNING, kv(discover="lost", run=self.run_id, why=why))
        self.lost = True
        self.outcome = "lost"
        self.request_stop("lost")
        if self.handin:
            self.handin.abandon()
        self.renew_wake.set()

    # ---- renew
    def _apply(self, ans):
        if not isinstance(ans, dict) or not ans.get("held"):
            self.mark_lost("not_held")
        elif ans.get("cancel"):
            self.request_stop("cancelled")
        elif ans.get("stop"):
            self.request_stop("stopped")
        elif ans.get("pause"):
            self.request_stop("paused")

    async def renew(self):
        """One renewal, with the progress counts and the checkpoint when it has moved. Raises DbGone."""
        async with self.renew_lock:
            if self.lost or self._finished:
                return None
            cp = self.handin.checkpoint_unsent() if self.handin else None
            if cp is not None and any(s in json.dumps(cp) for s in self.secrets):
                self.handin.checkpoint_given(cp)
                self._record_fault(unexpected("secret_in_checkpoint"), "fault", WalkerFault("secret_in_checkpoint"))
                cp = None
            progress = self.handin.counts() if self.handin else None
            try:
                ans = await self.svc.db.call("sys_post_partition_renew", v_progress=progress, v_checkpoint=cp,
                                             **self.ids())
            except DbRefusal as r:
                if r.hint == "checkpoint_invalid" and cp is not None:
                    log.error(kv(discover="checkpoint_refused", run=self.run_id))
                    self.handin.checkpoint_given(cp)           # don't offer it again
                    ans = await self.svc.db.call("sys_post_partition_renew", v_progress=progress,
                                                 v_checkpoint=None, **self.ids())
                else:
                    raise
            if cp is not None and isinstance(ans, dict) and ans.get("held"):
                self.handin.checkpoint_given(cp)
            self._apply(ans)
        if self._untold and not self.lost:
            await self.announce(self._unit)                    # the link was down when the walk came to it
        return ans

    # ---- the place being walked (contract 2026.48.60.25: one that stops a worker three times is skipped alone)
    async def announce(self, unit):
        """"I am in this place now". The deaths charged to it so far, or None when the database couldn't be told: the walk
        goes on into the buffer, and the next renewal tells it. One at a time, and never a place the walk has left."""
        async with self._announce_lock:
            if unit is None or unit is not self._unit:
                return None
            self._untold = False
            try:
                ans = await self.svc.db.call("sys_post_object_start", v_unit=unit, **self.ids())
            except DbGone:
                self._untold = True
                return None
            except DbRefusal as r:                              # refused: not asked again
                log.error(kv(discover="announce_refused", run=self.run_id, hint=r.hint or r.sqlstate or "-"))
                return None
            if not isinstance(ans, dict) or not ans.get("held"):
                self.mark_lost("not_held")
                return None
            return int(ans.get("tries") or 0)

    async def _renew_loop(self):
        wait = 0 if self.resumed else RENEW_SEC
        while not self.lost and not self._finished:
            try:
                await asyncio.wait_for(self.renew_wake.wait(), wait)
            except (asyncio.TimeoutError, TimeoutError):
                pass
            self.renew_wake.clear()
            if self.lost or self._finished:
                return
            try:
                await self.renew()
                wait = RENEW_SEC
            except DbGone:
                wait = 5                                     # keep its place; renew as soon as the link is back
            except DbRefusal as r:
                log.error(kv(discover="renew_refused", run=self.run_id, hint=r.hint))
                wait = RENEW_SEC

    # ---- hand-in
    def _check_no_secret(self, text):
        for s in self.secrets:
            if s in text:
                raise WalkerFault("secret_in_output")

    async def hand_in_once(self):
        """One batch from the front of the buffer. 'stored', 'lost' or 'retry'."""
        items = self.handin.peek(self.svc.s.batch)
        if not items:
            return "stored"
        try:
            await self.renew()
        except DbGone:
            return "retry"
        if self.lost:
            return "lost"
        elements = [el for _seq, el in items]
        if self.access_refused:
            elements = [access_taken_off(el, self.access_refused) for el in elements]
        self.state = "handing_in"
        t0 = time.monotonic()
        try:
            access = await self._access_before(elements) if self.reads_access else None
            if self.lost:
                return "lost"
            payload = await asyncio.to_thread(json.dumps, elements)
            self._check_no_secret(payload)
            ans = await self._post(payload, access)
        except DbGone:
            return "retry"
        except WalkerFault as e:
            if not self.reads_access or str(e) != "secret_in_output":
                raise
            # a role or a user is named as a secret of the connection reads: it can't be told from the secret itself
            self._without_access("a name on it is one of the connection's own values", "secret_in_output")
            return "retry"                                      # without it; should the elements hold it too, that is a fault
        except DbRefusal as r:
            if self.reads_access and about_access(r):
                problems = sorted({str(p.get("problem")) for p in _problems(r) if isinstance(p, dict)})
                self._without_access("the database refused it", r.hint, problems)
                return "retry"
            if r.hint == "objects_invalid":
                raise WalkerFault("objects_invalid")
            self.refusals += 1
            log.error(kv(discover="handin_refused", run=self.run_id, hint=r.hint, times=self.refusals))
            if self.refusals >= HANDIN_REFUSALS_MAX:
                raise WalkerFault("handin_refused")
            return "retry"
        finally:
            if self.state == "handing_in":
                self.state = "winding_down" if self.stop_kind else "working"
        self.refusals = 0
        if isinstance(ans, dict) and ans.get("stored"):
            if access:
                self.walker.ctx.access.sent(access)
            self.handin.mark_stored(items[-1][0], len(items))
            log.info("discover run=" + str(self.run_id) + " handin " + kv(
                n=len(items), new=ans.get("new", 0), known=ans.get("known", 0), moved=ans.get("moved", 0),
                ms=int((time.monotonic() - t0) * 1000)))
            self._log_ticked()
            return "stored"
        if isinstance(ans, dict) and ans.get("why") == "not_held":
            self.mark_lost("not_held")
            return "lost"
        log.error(kv(discover="handin_answer", run=self.run_id))
        raise WalkerFault("handin_answer")

    def _log_ticked(self):
        for n, objects, unlisted in self.handin.take_ticked():
            log.info("discover run=" + str(self.run_id) + " unit " + kv(n=n, of=self.handin.counts()["units_total"],
                                                                        objects=objects, unlisted=unlisted))

    # ---- places: a drive, and the tenant's directory (contract 2026.48.60.41 §3)
    async def ask_markers(self, places, keys):
        """The markers of these places that this run may use. Without an answer the places are read whole."""
        out, todo = {}, list(dict.fromkeys(keys))
        while todo:
            if self.lost:
                raise WalkAbandoned()
            if self.stop_event.is_set():
                raise WalkStopped()
            part = todo[:PLACES_A_CALL]
            try:
                ans = await self.svc.db.call("sys_get_discovery_places", timeout=HANDIN_CALL_SEC, v_run_id=self.run_id,
                                             v_partition_id=self.partition_id, v_worker_id=self.svc.worker_id,
                                             v_attempt=self.attempt, v_places=tuple(part))     # a list goes as JSON
            except DbGone:
                await self._wait_or_reconnected(2)
                continue
            except DbRefusal as r:
                log.error(kv(discover="markers_refused", run=self.run_id, hint=r.hint or r.sqlstate or "-"))
                places.usable = False
                return out
            if not isinstance(ans, dict) or not ans.get("held"):
                self.mark_lost("not_held")
                raise WalkAbandoned()
            out.update((p["place"], p["marker"]) for p in ans.get("places") or () if p.get("marker"))
            if not ans.get("usable"):       # none of a drive: the directory's is the tenant's, and may come all the same
                places.usable = False
                log.info(kv(discover="markers", run=self.run_id, usable="no", why=ans.get("why") or "-"))
                return out
            again = [k for k in ans.get("ask_again") or () if k not in out]
            todo = (again if len(again) < len(part) else []) + todo[len(part):]     # one that never fits is read whole
        return out

    async def _tell(self, docs):
        """Tell the database what was read of these places, in as many calls as it takes; again while it says there is more.
        {unchanged, to_read, gone, calls}, or None when the queue is no longer this worker's. Raises DbGone and DbRefusal."""
        total = {"unchanged": 0, "to_read": 0, "gone": 0, "calls": 0}
        for call in place_calls(docs):
            payload = await asyncio.to_thread(json.dumps, call)
            self._check_no_secret(payload)
            while True:
                ans = await self.svc.db.call("sys_post_discovered_places", timeout=HANDIN_CALL_SEC, v_run_id=self.run_id,
                                             v_partition_id=self.partition_id, v_worker_id=self.svc.worker_id,
                                             v_attempt=self.attempt, v_places=payload)
                total["calls"] += 1
                if not isinstance(ans, dict) or not ans.get("held") or not ans.get("stored"):
                    self.mark_lost("not_held")
                    return None
                if not ans.get("more"):
                    break
                self.handin.last_activity = time.monotonic()
            for p in ans.get("places") or ():
                for k in ("unchanged", "to_read", "gone"):
                    total[k] += int(p.get(k) or 0)
        return total

    async def tell_places(self):
        """The places whose elements are all stored. 'stored', 'lost' or 'retry'."""
        ready = self.handin.places_ready()
        if not ready:
            return "stored"
        try:
            await self.renew()
        except DbGone:
            return "retry"
        if self.lost:
            return "lost"
        docs = [p[2] for p in ready]
        if self.access_refused:                             # read again whole next time: these files' lists aren't stored
            docs = [dict(d, marker=None) for d in docs]
        t0 = time.monotonic()
        try:
            total = await self._tell(docs)
        except DbGone:
            return "retry"
        except DbRefusal as r:
            self.refusals += 1
            problems = sorted({str(p.get("problem")) for p in _problems(r) if isinstance(p, dict)})
            log.error(kv(discover="places_refused", run=self.run_id, hint=r.hint or r.sqlstate or "-",
                         problems=",".join(problems) or "-", times=self.refusals))
            if r.hint == "places_invalid" or self.refusals >= PLACES_REFUSED_MAX:
                raise WalkerFault("places_refused")
            return "retry"
        if total is None:
            return "lost"
        self.refusals = 0
        self.handin.places_told(ready)
        log.info("discover run=" + str(self.run_id) + " places " + kv(
            n=len(docs), changes=sum(d["read"] == "changes" for d in docs), markers=sum(bool(d["marker"]) for d in docs), **total)
            + " " + kv(ms=int((time.monotonic() - t0) * 1000)))
        self._log_ticked()
        return "stored"

    # ---- the tenant's people and groups
    def _reads_directory(self):
        d = self.run_block.get("directory")
        return (isinstance(d, dict) and d.get("read") is True and self.reads_access and self.walker.ctx.places is not None
                and not self.handin.directory and hasattr(self.walker, "read_directory"))

    def _directory_thread(self, loop):
        """In a walk thread: the reader gives its pages one by one, each stored before the next is read."""
        def give(access):
            asyncio.run_coroutine_threadsafe(self._give_access(access), loop).result()
        t0 = time.monotonic()
        try:
            doc, counts = self.walker.read_directory(give)
            asyncio.run_coroutine_threadsafe(self._tell_directory(doc), loop).result()
            log.info("discover run=" + str(self.run_id) + " directory " + kv(**counts) + " "
                     + kv(ms=int((time.monotonic() - t0) * 1000)))
        except WalkStopped:
            return
        except DirectoryNotRead as e:
            log.warning("discover run=" + str(self.run_id) + " directory " + kv(read="no", why='"' + str(e) + '"'))
        except (dcl.ConnectError, OutOfReach) as e:
            self._record_fault(reason(e.code, e.params), "unreachable", e)
        except Exception as e:
            self._record_fault(unexpected(e), "fault", e)

    async def _until_stored(self, step):
        """One step of the directory's hand-in, until the database has answered it."""
        backoff = 1.0
        while True:
            if self.lost:
                raise WalkAbandoned()
            if self.stop_event.is_set():
                raise WalkStopped()
            try:
                return await step()
            except DbGone:
                await self._wait_or_reconnected(backoff)
                backoff = min(backoff * 2, RECONNECT_MAX_SEC)
            except DbRefusal as r:
                problems = sorted({str(p.get("problem")) for p in _problems(r) if isinstance(p, dict)})
                log.error(kv(discover="directory_refused", run=self.run_id, hint=r.hint or r.sqlstate or "-",
                             problems=",".join(problems) or "-"))
                raise DirectoryNotRead("the database refused it")
            except WalkerFault:
                raise DirectoryNotRead("a value in it is one of the connection's own")

    async def _give_access(self, access):
        async def step():
            ans = await self._post("[]", access)
            if not isinstance(ans, dict) or not ans.get("stored"):
                self.mark_lost("not_held")
                raise WalkAbandoned()
        await self._until_stored(step)
        self.walker.ctx.access.has(access)
        self.handin.last_activity = time.monotonic()

    async def _tell_directory(self, doc):
        if await self._until_stored(lambda: self._tell([doc])) is None:
            raise WalkAbandoned()
        self.handin.directory_told()

    async def _post(self, payload, access):
        """The hand-in's one call. v_access is given only to a database that takes it."""
        params = dict(v_run_id=self.run_id, v_partition_id=self.partition_id, v_worker_id=self.svc.worker_id,
                      v_attempt=self.attempt, v_objects=payload)
        if self.reads_access:
            params["v_access"] = None if access is None else await asyncio.to_thread(json.dumps, access)
            self._check_no_secret(params["v_access"] or "")
        return await self.svc.db.call("sys_post_discovered_objects", timeout=HANDIN_CALL_SEC, **params)

    async def _access_before(self, elements):
        """What the database must know before it can read this batch's lists: the members of the groups it is the first to
        name go now, in calls with no objects. Returns what goes with the batch itself: its new lists, and who is on them."""
        book = self.walker.ctx.access
        if book is None:
            return None
        pages, access = await asyncio.to_thread(book.for_batch, elements)
        for page in pages:
            ans = await self._post("[]", page)
            if not isinstance(ans, dict) or not ans.get("stored"):
                self.mark_lost("not_held")
                return None
            book.sent(page)
        return access

    def _without_access(self, words, hint, problems=()):
        """What was read of who can open what can't be handed in: no reason to lose the discovery. The rest of the claim is
        handed in without it, each object saying why."""
        log.error(kv(discover="access_refused", run=self.run_id, hint=hint, problems=",".join(problems) or "-"))
        self.reads_access = False
        self.access_refused = words

    async def _wait_or_reconnected(self, sec):
        """Wait up to `sec`, and stop waiting the moment the database link has been made again."""
        gen = self.svc.db.generation
        t_end = time.monotonic() + sec
        while time.monotonic() < t_end and not self.lost:
            if self.svc.db.connected and self.svc.db.generation != gen:
                return
            await asyncio.sleep(0.25)

    async def _handin_loop(self):
        backoff = 1.0
        stored = False                                  # a batch just was: the places it finished are told at once
        while True:
            if self.lost:
                return
            n = self.handin.pending()
            places = self.handin.places_due(self.svc.s.flush_sec, stored or (n == 0 and self.threads_done))
            if n == 0 and self.threads_done and not places:
                self._log_ticked()                      # units with no elements of their own
                return
            due = (n >= self.svc.s.batch or (n > 0 and self.handin.oldest_age() >= self.svc.s.flush_sec)
                   or (n > 0 and self.threads_done))
            if self.stop_deadline is not None and time.monotonic() > self.stop_deadline:
                log.warning(kv(discover="grace_over", run=self.run_id, buffered=n))
                return
            if not due and not places:
                stored = False
                await asyncio.sleep(0.2)
                continue
            try:
                result = await (self.tell_places() if places else self.hand_in_once())
            except WalkerFault as e:
                self._record_fault(unexpected(str(e)), "fault", e)
                return
            if result == "lost":
                return
            stored = result == "stored" and not places or stored and result == "retry"
            if result == "retry":
                log.warning(kv(discover="handin_retry", run=self.run_id, buffered=n, wait=int(backoff)))
                await self._wait_or_reconnected(backoff)
                backoff = min(backoff * 2, RECONNECT_MAX_SEC)
            else:
                backoff = 1.0

    # ---- the walk threads
    def _skip(self, unit, state, i):
        """Tell the database where the walk is, when one thread walks: a worker that dies is charged to one place, and with
        several in hand nobody could say which. True when workers died in it too often: the database has listed it as a
        place that couldn't be listed, and the walk goes on past it."""
        if not state["announce"]:
            return False
        place = self._unit = self.walker.place(unit)
        if place is None:
            return False
        tries = asyncio.run_coroutine_threadsafe(self.announce(place), state["loop"]).result()
        if tries is None or tries < PLACE_DEATHS:
            return False
        log.warning(kv(discover="unit_skipped", run=self.run_id, n=self.handin.skipped + i + 1, tries=tries))
        return True

    def _thread_main(self, state):
        while not self.stop_event.is_set():
            with state["lock"]:
                i = state["next"]
                state["next"] += 1
            if i >= len(state["units"]):
                return
            self.walker.ctx._tls.unit = i
            try:
                if not self._skip(state["units"][i], state, i):
                    self.walker.walk_unit(state["units"][i])
            except WalkStopped:
                return
            except (dcl.ConnectError, OutOfReach) as e:
                self._record_fault(reason(e.code, e.params), "unreachable", e)
                return
            except Exception as e:
                self._record_fault(unexpected(e), "fault", e)
                return
            finally:
                self.walker.ctx._tls.unit = None
            self.handin.unit_end(i)

    def _record_fault(self, why, kind, exc):
        with self._fault_lock:
            if self.fault is None:
                self.fault = why
                log.error(kv(discover=kind, run=self.run_id, code=why["code"], where=where(exc)))
        self.stop_event.set()

    def filter_snapshot(self):
        """The estate's filter from the claim's run block (scope_snapshot), or None when the block carries none."""
        for name in FILTER_KEYS:
            if name in self.run_block:
                v = self.run_block[name]
                return v if isinstance(v, dict) else ({} if v is None else None)
        return None

    async def _walk(self, source_type, walker_cls, connection, handle, scope):
        checkpoint = self._run_value("checkpoint")
        secret_keys = ()
        info = dcl.types().get(source_type)
        if info is not None:
            secret_keys = info.secret_keys
        self.handin = HandIn(self.svc.s.buffer_max, walker_cls.by, checkpoint)
        settings = self.svc.s
        self.reads_access = settings.access and self.svc.takes_access()
        log.info(kv(discover="access", run=self.run_id, read="on" if self.reads_access else "off",
                    why="-" if self.reads_access else "contract" if settings.access else "setting"))

        def opener():
            return dcl.connect(source_type, connection, timeout=dcl.DEFAULT_TIMEOUT_SEC, file_roots=settings.file_roots,
                               ca_file=ca_file_for(settings), proxy=settings.proxy())
        ctx = WalkContext(self, source_type, handle, connection, scope, settings, self.stop_event,
                          self.handin, secret_keys, opener)
        loop = asyncio.get_running_loop()
        if self.svc.takes_places():
            ctx.places = ClaimPlaces(self, loop)
        self.walker = walker_cls(ctx)
        self.handin.numbers = self.walker.numbers
        handin_task = asyncio.create_task(self._handin_loop())
        try:
            try:
                all_units = await asyncio.to_thread(self.walker.units)
            except WalkStopped:
                all_units = None
            except (dcl.ConnectError, OutOfReach) as e:
                self._record_fault(reason(e.code, e.params), "unreachable", e)
                all_units = None
            except Exception as e:
                self._record_fault(unexpected(e), "fault", e)
                all_units = None
            if all_units is not None:
                units, skipped = resume_skip(all_units, checkpoint, walker_cls.by)
                self.handin.set_units(units, skipped)
                log.info(kv(discover="units", run=self.run_id, total=len(all_units), skipped=skipped,
                            attempt=self.attempt))
                if self._reads_directory():
                    # before the drives, so whoever their lists name is there with a name; after the data estate's names were
                    # found, since a run that ends for one of them reads nothing
                    await loop.run_in_executor(self.svc.executor, contextvars.copy_context().run, self._directory_thread, loop)
                n = max(1, min(self.svc.s.threads or walker_cls.default_threads, max(1, len(units))))
                state = {"lock": threading.Lock(), "next": 0, "units": units, "loop": loop,
                         "announce": n == 1 and "sys_post_object_start.v_unit" in self.svc.contract["optional"]}
                threads = [loop.run_in_executor(self.svc.executor, contextvars.copy_context().run, self._thread_main, state)
                           for _ in range(n)]
                await asyncio.gather(*threads, return_exceptions=True)
        finally:
            try:
                await asyncio.to_thread(self.walker.close)
            except Exception as e:
                log.warning(kv(discover="walker_close", run=self.run_id, where=where(e)))
            self.threads_done = True
            await handin_task

    # ---- the whole claim
    async def run(self):
        self._open_log()
        self.renew_task = asyncio.create_task(self._renew_loop())
        try:
            await self._work()
        except NotService:
            self.svc.fatal("not_service")
        except QueueSetAside as e:
            self._finished = True
            self.outcome = "set_aside"
            self.svc.set_queue_aside(self, e)
        except Exception as e:
            log.error(kv(discover="claim_failed", run=self.run_id, where=where(e)))
        finally:
            self._finished = True
            self.renew_wake.set()
            if self.handle is not None:
                h, self.handle = self.handle, None
                await asyncio.to_thread(h.close)
            self._access_line()
            self._close_log()
            if self.svc.claim is self:
                self.svc.claim = None
            self.svc.wake()
            self.svc._ask_now.set()          # its next queue shouldn't wait a poll period (architect 2026-47-34)

    def _access_line(self):
        book = self.walker.ctx.access if self.walker is not None else None
        if book is not None:
            log.info("discover run=" + str(self.run_id) + " access " + kv(**book.counts()))

    async def _work(self):
        source_type = str(self._run_value("source_type") or "")
        data_source_id = self._run_value("data_source_id")
        if self.resumed:
            log.info(kv(discover="resume", run=self.run_id, attempt=self.attempt))
        log.info(kv(discover="claimed", run=self.run_id, partition=self.partition_id, attempt=self.attempt,
                    type=source_type or "?"))
        walker_cls = WALKERS.get(source_type)
        if walker_cls is None or walker_cls.needs_places and not self.svc.takes_places():
            return await self._finish_release("retry", reason("type_not_walked", {"source_type": source_type}))
        scope = self.filter_snapshot()
        if scope is None:
            # never walk the whole data source because the filter didn't arrive
            log.error(kv(discover="run_block_without_filter", run=self.run_id))
            return await self._finish_release("retry", unexpected("run_block_without_filter"))

        # the connection, as the database holds it: V2 keys, secrets decrypted
        connection = None
        while connection is None:
            if self.lost or self.stop_kind:
                return await self._finish()
            try:
                connection = await self.svc.db.call("sys_get_data_source_connection", v_data_source_id=data_source_id)
            except DbGone:
                await asyncio.sleep(2)
            except DbRefusal as r:
                if r.hint == "data_source_inactive":
                    return await self._finish_release("retry", reason("data_source_inactive"))
                return await self._finish_release("retry", unexpected(str(r.hint or r.sqlstate)))
        if not isinstance(connection, dict) or _looks_v1(connection):
            log.error(kv(discover="connection_v1_shaped", run=self.run_id, type=source_type))
            return await self._finish_release("retry", unexpected("connection_v1_shaped"))
        info = dcl.types().get(source_type)
        self.secrets = _secret_strings(connection, info.secret_keys if info else ())

        # sign in, through the library only
        try:
            self.handle = await asyncio.to_thread(
                dcl.connect, source_type, connection, timeout=dcl.DEFAULT_TIMEOUT_SEC,
                file_roots=self.svc.s.file_roots, ca_file=ca_file_for(self.svc.s), proxy=self.svc.s.proxy())
        except dcl.ConnectError as e:
            log.warning(kv(discover="connect_failed", run=self.run_id, code=e.code))
            return await self._finish_release("retry", reason(e.code, e.params))
        log.info(kv(discover="connected", run=self.run_id, type=source_type))
        if self.lost or self.stop_kind:
            return await self._finish()

        await self._walk(source_type, walker_cls, connection, self.handle, scope)
        return await self._finish()

    async def _finish(self):
        """After the walk: complete, release, or keep the claim (SIGTERM), by what stopped it."""
        if self.lost:
            return
        kind = self.stop_kind
        if kind in ("cancelled", "stopped", "paused"):
            return await self._finish_release(kind, None)
        if self.fault is not None:
            return await self._finish_release("failed" if self.fault["code"] in FINAL_REASONS else "retry", self.fault)
        if kind == "sigterm":
            await self._final_renew()
            self.outcome = "kept"
            log.info(kv(discover="sigterm_kept", run=self.run_id, buffered=self.handin.pending() if self.handin else 0))
            return
        if self.handin is not None and self.handin.all_finished():
            return await self._finish_complete()
        # the walk ended without finishing and without a reason: the worker's own fault
        return await self._finish_release("retry", unexpected("walk_incomplete"))

    async def _final_renew(self):
        """The renewal before letting go, so the checkpoint the next holder starts from is current."""
        for _ in range(3):
            if self.lost:
                return
            try:
                await self.renew()
                return
            except DbGone:
                if self.stop_deadline is not None and time.monotonic() > self.stop_deadline:
                    return
                await asyncio.sleep(2)
            except DbRefusal:
                return

    async def _until_answered(self, fn, **params):
        """A final call (complete, release): tried until it has an answer, the claim is lost, or SIGTERM's
        time is up. A refusal is tried again; refused the same way SET_ASIDE_AFTER times, the queue is set
        aside (QueueSetAside) instead of looping (the standard §12)."""
        backoff = 1.0
        refused = {}
        while not self.lost:
            try:
                return await self.svc.db.call(fn, **params)
            except DbGone as e:
                if self.stop_deadline is not None and time.monotonic() > self.stop_deadline:
                    return None
                if str(e) == "timeout" and self.svc.db.connected:      # it is there and doesn't answer this call
                    refused["timeout"] = refused.get("timeout", 0) + 1
                    log.error(kv(discover="final_unanswered", run=self.run_id, call=fn, times=refused["timeout"]))
                    if refused["timeout"] >= SET_ASIDE_AFTER:
                        raise QueueSetAside(fn, "timeout")
                await self._wait_or_reconnected(backoff)
                backoff = min(backoff * 2, RECONNECT_MAX_SEC)
            except DbRefusal as r:
                key = r.hint or r.sqlstate or "-"
                refused[key] = refused.get(key, 0) + 1
                log.error(kv(discover="final_refused", run=self.run_id, call=fn, hint=key, times=refused[key]))
                if refused[key] >= SET_ASIDE_AFTER:
                    raise QueueSetAside(fn, key)
                await asyncio.sleep(refused[key] * 2)
        return None

    async def _finish_release(self, outcome, why):
        await self._final_renew()
        if self.lost:
            return
        if outcome in ("retry", "failed"):
            code, params, text = why["code"], why["params"], why["text"]
        else:
            code = params = text = None                       # the database writes the reason for these
        async with self.renew_lock:
            ans = await self._until_answered("sys_post_partition_release", v_outcome=outcome, v_code=code,
                                             v_params=params, v_text=text, **self.ids())
            self._finished = True
        self.outcome = {"retry": "released"}.get(outcome, outcome)
        log.info(kv(discover="released", run=self.run_id, outcome=outcome, code=code or "-",
                    state=(ans or {}).get("state", "?") if isinstance(ans, dict) else "?"))

    async def _keep_numbers(self):
        """The user and group numbers met on this file share, for the site's script that asks its directory for each
        (deploy/names_by_number.sh). Only where the site gave a file for them."""
        path, book = self.svc.s.numbers_file, self.walker.ctx.access
        owners = getattr(self.walker, "owners", None)
        if not path or book is None or owners is None or owners.own_numbers:
            return
        try:
            total, added = await asyncio.to_thread(keep_numbers, path, book.numbers())
            log.info(kv(discover="numbers_kept", run=self.run_id, numbers=total, new=added))
        except OSError as e:
            log.warning(kv(discover="numbers_not_kept", run=self.run_id, why=type(e).__name__))

    async def _finish_complete(self):
        await self._keep_numbers()
        summary = self.handin.counts()
        for _ in range(5):
            async with self.renew_lock:
                ans = await self._until_answered("sys_post_partition_complete", v_summary=summary, **self.ids())
                if isinstance(ans, dict) and ans.get("done"):
                    self._finished = True
            if not isinstance(ans, dict):
                return
            if ans.get("done"):
                self.outcome = "completed"
                own = {k: v for k, v in summary.items() if k not in ("units_total", "units_done", "handed_in", "bytes", "left_out")}
                log.info(kv(discover="completed", run=self.run_id, handed_in=summary["handed_in"],
                            units=summary["units_total"], bytes=summary["bytes"], left_out=summary["left_out"], **own))
                return
            if ans.get("why") == "not_held":
                self.mark_lost("not_held")
                return
            await asyncio.sleep(5)                           # objects_waiting / more_coming: carry on
        log.error(kv(discover="complete_refused", run=self.run_id))


def place_calls(docs):
    """What was read of places, as the calls that tell of it: as many places in one as the database takes, and one with more
    keys that are gone than fit is told of again with the rest."""
    call, gone, chars = [], 0, 0
    for d in docs:
        keys, at = d.get("gone") or [], 0
        while True:
            part = keys[at:at + GONE_A_CALL]
            size = len(d.get("marker") or "") + sum(len(k) + 8 for k in part) + 200
            if call and (len(call) >= PLACES_A_CALL or gone + len(part) > GONE_A_CALL or chars + size > PLACES_CHARS):
                yield call
                call, gone, chars = [], 0, 0
            doc = {"place": d["place"], "read": d["read"], "marker": d.get("marker")}
            if part:
                doc["gone"] = part
            call.append(doc)
            gone, chars, at = gone + len(part), chars + size, at + len(part)
            if at >= len(keys):
                break
    if call:
        yield call


def _problems(refusal):
    try:
        found = json.loads(refusal.detail or "[]")
        return found if isinstance(found, list) else []
    except (TypeError, ValueError):
        return []


def about_access(refusal):
    """Whether the database refused a hand-in for nothing but what was read of who can open what."""
    if refusal.hint == "access_invalid":
        return True
    problems = [p.get("problem") for p in _problems(refusal) if isinstance(p, dict)]
    return (refusal.hint == "objects_invalid" and bool(problems)
            and all(p in ("access_not_given", "owner_not_given", "access_form") for p in problems))


def access_taken_off(el, words):
    """An element as it is handed in once what was read of who can open what can't be."""
    if "access" not in el and "access_unread" not in el:
        return el
    el = {k: v for k, v in el.items() if k not in ("access", "owner_who", "owner_stopped", "access_flags")}
    el.setdefault("access_unread", reason("access_not_readable", {"reason": words}))
    return el


NUMBERS_HEAD = "# data-sentinel: the user (u) and group (g) numbers discovery has met on file shares; for names_by_number.sh"


def keep_numbers(path, numbers):
    """Add these numbers to the file, one a line. (how many it holds, how many are new). Written beside it and put in its
    place at once, so whoever reads it never meets half a file."""
    have = {"u": set(), "g": set()}
    try:
        with open(path, encoding="utf-8") as f:
            for text in f:
                kind, _sp, n = text.strip().partition(" ")
                if kind in have and n.isdigit():
                    have[kind].add(int(n))
    except FileNotFoundError:
        pass
    before = len(have["u"]) + len(have["g"])
    for kind in have:
        have[kind] |= numbers[kind]
    total = len(have["u"]) + len(have["g"])
    if total > before:
        fd, new = tempfile.mkstemp(prefix=".numbers_", dir=os.path.dirname(path) or "/")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(NUMBERS_HEAD + "\n" + "".join("%s %d\n" % (k, n) for k in ("u", "g") for n in sorted(have[k])))
            os.chmod(new, 0o644)             # numbers alone: whoever runs the script may read it
            os.replace(new, path)
        except OSError:
            try:
                os.unlink(new)
            except OSError:
                pass
            raise
    return total, total - before


_V1_ONLY_KEYS = {"URL", "AzureTenant", "OAuthClientId", "OAuthClientSecret", "includeChats", "tenantId", "clientId",
                 "clientSecret", "baseUrl", "lakehouseName", "accessToken", "repoId", "certificatetrust", "initStr",
                 "gmailCreds", "keyfilepath", "filepath", "startDate", "endDate", "workspaceId"}


def _looks_v1(connection):
    return any(k in _V1_ONLY_KEYS for k in connection)


def _secret_strings(connection, secret_keys):
    found = set()

    def collect(v):
        if isinstance(v, str):
            found.add(v)
            for line in v.splitlines():
                found.add(line.strip())
        elif isinstance(v, dict):
            for x in v.values():
                collect(x)
        elif isinstance(v, (list, tuple)):
            for x in v:
                collect(x)

    for k in secret_keys:
        collect(connection.get(k))
    return sorted((s for s in found if len(s) >= dcl.SECRET_MIN_CHARS), key=len, reverse=True)


# =====================================================================================
# 9. The service
# =====================================================================================
class Service(object):

    def __init__(self, settings):
        self.s = settings
        self.db = Database(settings)
        self.db.on_contract_broken = self._contract_dirty
        self.worker_id = None
        self.status_word = "starting"
        self.contract = {"base": False, "job": False, "missing": [], "optional": set(), "checked_at": None}
        self.claim = None
        self.claim_lock = asyncio.Lock()
        self.stopping = False
        self.fatal_reason = None
        self.started_at = datetime.now(timezone.utc)
        self.last_heartbeat = None
        self.health_sent = None
        self.read_work = False
        self.executor = None
        self._wake = asyncio.Event()
        self._task = None
        self._contract_due = 0.0
        self._extra_checks = []
        self._heartbeat_due = 0.0
        self._ping_due = 0.0
        self._reconcile_due = None      # set when what it holds must be read again (a lost answer, worker_busy)
        self._ask_task = None
        self._asking = False            # the contract check has passed since the link last came up
        self._ask_now = asyncio.Event() # a queue just ended: ask at once, not at the next poll (2026-47-34)
        self.last_ask = None
        self.asks = 0                   # asks made since it started, for /status (the standard 2026-49-105 §5)
        self.set_aside = None           # {run_id, stage, partition_id, attempt} of a queue set aside (the standard §12)
        self._set_aside_due = 0.0
        self.folder_problem = None      # {setting, step, path}: a folder it writes to and can't use (the standard §20)
        self._folder_checks = []
        self._folder_due = 0.0
        self.report_sent = None         # the report as the database last had it
        self.edition = None             # the contract's edition as the check-in's answer names it, as four numbers
        self.group_key = None           # its worker group's key, as the check-in answered it
        self.checked_in_on = None       # what the database could take at that check-in
        self.notes = release_notes_file()
        self._notes_task = None
        self._old_logs_due = 0.0
        self._db_down_class = None      # why the last connect failed, logged once until it changes
        self._exit_hook = None

    # ---- state
    @property
    def ready(self):
        return (self.db.connected and self.worker_id is not None and self.contract["job"]
                and not self.stopping and self.fatal_reason is None and self.takes_group()
                and self.folder_problem is None and self.set_aside is None)

    def ready_step(self):
        if self.stopping:
            return "stopping"
        if not self.db.connected:
            return "reconnecting" if self.worker_id is not None else "connecting"
        if not self.contract["base"] or not self.contract["job"]:
            return "contract_missing" if self.contract["checked_at"] else "checking_contract"
        if self.worker_id is None:
            return "checking_in"
        if not self.takes_group():
            return "worker_group_not_taken"
        if self.folder_problem is not None:
            return "folder_unusable"
        if self.set_aside is not None:
            return "queue_set_aside"
        return "ready"

    def health(self):
        if self.ready:
            problem = None
        elif self.stopping:
            problem = health_item("stopping")
        elif self.contract["checked_at"] and (not self.contract["base"] or not self.contract["job"]):
            problem = health_item("contract_missing", {"missing": self.contract["missing"]})
        elif self.worker_id is not None and not self.db.connected:
            problem = health_item("reconnecting")
        elif self.contract["checked_at"] and not self.takes_group():
            problem = health_item("worker_group_not_taken")
        elif self.folder_problem is not None:
            problem = health_item("folder_unusable", self.folder_problem)
        elif self.set_aside is not None:
            problem = health_item("queue_set_aside", {"run_id": self.set_aside["run_id"]})
        else:
            problem = health_item("starting")
        c = self.claim
        if c is None:
            work = health_item("idle")
        elif c.stop_kind:
            work = health_item("winding_down", {"run_id": c.run_id})
        elif c.walker is not None and c.walker.waiting():
            work = health_item("waiting_for_source", {"run_id": c.run_id})
        else:
            work = health_item("working", {"stage": c.stage, "run_id": c.run_id})
        return {"ready": self.ready, "problem": problem, "work": work,
                "detail": {"queue": c.block() if c else None,
                           "last_heartbeat": self.last_heartbeat, "last_ask": self.last_ask}}

    def status(self):
        return {
            "worker": {"name": self.s.service, "id": self.worker_id, "version": __version__,
                       "connect_lib": dcl.__version__, "status": self.status_word,
                       "started_at": self.started_at.isoformat(), "step": self.ready_step(), "worker_group": self.group_key,
                       "types": self.types()},
            "asks": self.asks, "last_ask": self.last_ask, "set_aside": self.set_aside,
            "database": {"connected": self.db.connected, "listening": False, "lock": None,
                         "edition": ".".join(map(str, self.edition)) if self.edition else None,
                         "contract": {"ok": self.contract["job"], "missing": self.contract["missing"]},
                         "last_heartbeat": self.last_heartbeat, "health_sent": self.health_sent},
            "queue": self.claim.block() if self.claim else None,
            "health": self.health(),
        }

    def capabilities(self):
        """Generated from code, and from the same list as the report's reads (the standard §6, §18.2)."""
        return {"discover": {"types": self.types()}}

    def types(self):
        return walkable_types(self.s.file_roots, self.takes_places())

    def report(self):
        doc, _lines = worker_report(places=self.takes_places(), group=self.group_key)
        return doc

    def takes_places(self):
        """Whether the database takes places, and with them Microsoft's cloud: by its two functions, so it is known at the
        check-in, which names the types."""
        return PLACES_CALLS <= self.contract["optional"]

    def takes_group(self):
        """False only when this worker was given a group and the database has nowhere to put it: it must not take the first
        group's work (the standard 2026-49-342 §1.2)."""
        return self.s.worker_group is None or GROUP_CALLS <= self.contract["optional"]

    def takes_access(self):
        """Whether the database takes who can open what: by the edition its check-in named, never by trying (the standard
        2026-49-187 §3)."""
        return (self.edition is not None and self.edition >= ACCESS_CONTRACT
                and "sys_post_discovered_objects.v_access" in self.contract["optional"])

    def version(self):
        return __version__ + " (connect " + dcl.__version__ + ")"

    def wake(self):
        self._wake.set()

    def fatal(self, why, code=1, **more):
        if self.fatal_reason is None:
            self.fatal_reason = why
            log.error(kv(discover="fatal", why=why, **more))
            if self._exit_hook:
                self._exit_hook(code)

    def _contract_dirty(self):
        self._contract_due = 0.0
        self.wake()

    # ---- life
    async def start(self):
        from concurrent.futures import ThreadPoolExecutor
        self.executor = ThreadPoolExecutor(max_workers=64, thread_name_prefix="ds_discover.walk")
        log.info("discover start " + kv(version=__version__, connect=dcl.__version__,
                                        python=sys.version.split()[0]) + " " + self.s.describe())
        self._task = asyncio.create_task(self._supervise())
        self._ask_task = asyncio.create_task(self._ask_loop())

    async def _supervise(self):
        backoff = 1.0
        first = True
        while self.fatal_reason is None:
            try:
                if not self.db.connected:
                    self._asking = False
                    try:
                        await self.db.connect()
                    except DbGone as e:
                        why = str(e) or "DbGone"
                        if why != self._db_down_class:          # once, and again when the cause changes
                            self._db_down_class = why
                            log.warning(kv(discover="db_connect_failed", why=why, retry_max_sec=RECONNECT_MAX_SEC))
                        await self._sleep(backoff)
                        backoff = min(backoff * 2, RECONNECT_MAX_SEC)
                        continue
                    backoff = 1.0
                    self._db_down_class = None
                    log.info(kv(discover="db_connected", first=str(first).lower()))
                    if not first:
                        now = time.monotonic()
                        self._extra_checks = [now + d for d in CONTRACT_AFTER_BREAK]
                    first = False
                    await self._after_connect()
                now = time.monotonic()
                if now >= self._contract_due or (self._extra_checks and now >= self._extra_checks[0]):
                    if self._extra_checks and now >= self._extra_checks[0]:
                        self._extra_checks.pop(0)
                    await self._check_contract()
                if self.worker_id is None and self.contract["base"]:
                    await self._checkin()
                elif self._database_changed() and self.claim is None and not self.claim_lock.locked() and not self.stopping:
                    async with self.claim_lock:         # no ask for work meanwhile: a check-in lets go of what is held
                        await self._checkin()
                    self._reconcile_due = 0.0
                if now >= self._heartbeat_due and self.worker_id is not None:
                    await self._heartbeat()
                if now >= self._ping_due:
                    self._ping_due = now + PING_SEC
                    await self.db.ping()
                if (self._reconcile_due is not None and now >= self._reconcile_due and self.contract["job"]
                        and self.worker_id is not None and self.claim is None and not self.stopping):
                    await self._reconcile()
                    self._reconcile_due = None      # only once read: a link that broke meanwhile reads it again
                if self.folder_problem is not None and now >= self._folder_due:
                    await self._check_folders()
                if now >= self._old_logs_due:                 # at the start, and once a day
                    self._old_logs_due = now + 86400
                    n = await asyncio.to_thread(remove_old_run_logs, self.s)
                    if n:
                        log.info("run_logs_removed " + kv(files=n, days=self.s.log_run_days))
                if (self.set_aside is not None and now >= self._set_aside_due and self.contract["job"]
                        and self.worker_id is not None and not self.stopping):
                    self._set_aside_due = now + CONTRACT_SEC
                    await self._reconcile()          # clears it once the database no longer lists the queue as its
            except NotService:
                self.fatal("not_service")
                return
            except DbGone:
                pass
            except Exception as e:
                log.error(kv(discover="supervise", where=where(e)))
            await self._sleep(1.0)

    async def _sleep(self, sec):
        try:
            await asyncio.wait_for(self._wake.wait(), sec)
        except (asyncio.TimeoutError, TimeoutError):
            pass
        self._wake.clear()

    async def _after_connect(self):
        await self._check_contract()
        if self.contract["base"]:
            if self.worker_id is None:
                await self._checkin()
            await self._heartbeat()
        if self.contract["job"] and self.worker_id is not None:
            await self._reconcile()
            if self.claim is not None:
                self.claim.renew_wake.set()                  # renew at once: signals sent meanwhile are lost

    async def _check_contract(self):
        self._contract_due = time.monotonic() + CONTRACT_SEC
        base, job, missing, optional = await check_contract(self.db)
        changed = missing != self.contract["missing"] or self.contract["checked_at"] is None
        took_group = self.contract["checked_at"] is None or self.takes_group()
        became_whole = job and not self.contract["job"] and self.contract["checked_at"] is not None
        self.contract.update(base=base, job=job, missing=missing, optional=optional,
                             checked_at=datetime.now(timezone.utc).isoformat())
        if became_whole and self.worker_id is not None:
            self._reconcile_due = 0.0       # the job is whole now: read what it holds, then take work, no restart
        self._asking = bool(job)
        if changed:
            if missing:
                log.error(kv(discover="contract_missing", n=len(missing)) + " missing=" + ",".join(missing))
            else:
                log.info(kv(discover="contract_ok"))
        if took_group and base and not self.takes_group():
            log.warning(kv(discover="worker_group_not_taken", setting="DS_WORKER_GROUP", takes_work="false"))

    def _database_changed(self):
        """Whether the database can take something else than at the last check-in, which named the types and gave the group: an
        upgrade while the worker ran. It then checks in again, between two queues."""
        return (self.worker_id is not None and self.contract["base"] and self.checked_in_on is not None
                and self.contract["optional"] != self.checked_in_on)

    async def _checkin(self):
        """On the two base calls alone (the standard 2026-49-105 §3), with the worker's report when the database
        takes one. A report it can't read doesn't refuse the check-in: the answer says so, and the worker carries on."""
        params = dict(v_worker_type=WORKER_TYPE, v_worker_name=self.s.service, v_worker_version=self.version(),
                      v_address=self.s.address, v_port=self.s.port, v_capabilities=self.capabilities())
        doc = None
        on = self.contract["optional"]
        if "sys_post_worker_checkin.v_report" in on:
            doc = self.report()
            params["v_report"] = doc
        if "sys_post_worker_checkin.v_worker_group" in on:
            params["v_worker_group"] = self.s.worker_group
        try:
            ans = await self.db.call("sys_post_worker_checkin", **params)
        except DbRefusal as r:
            if r.hint == "worker_group_invalid":
                return self.fatal("worker_group_invalid", 2, setting="DS_WORKER_GROUP")
            raise
        self.worker_id = int(ans["worker_id"])
        self.checked_in_on = on
        group = (ans or {}).get("worker_group")
        self.group_key = group.get("key") if isinstance(group, dict) else None
        self.report_sent = doc if (ans or {}).get("report") == "stored" else None
        self.edition = edition((ans or {}).get("contract"))
        log.info(kv(discover="checked_in", worker_id=self.worker_id, worker_group=self.group_key or "-",
                    types=",".join(self.types()) or "-",
                    report=(ans or {}).get("report") or "-", report_problem=(ans or {}).get("report_problem") or "-",
                    contract=(ans or {}).get("contract") or "-"))
        self._heartbeat_due = 0.0
        self._notes_task = asyncio.create_task(self.send_release_notes(self.worker_id))     # it never holds the worker up
        if self.report_sent is not None:
            await self.send_report()                # with what the check-in answered: the group's key

    async def send_release_notes(self, worker_id):
        """The release notes, after every check-in (the standard 2026-49-187 §1.3): their hash, and the document when the
        database asks for it. Whatever comes of it changes nothing in the worker."""
        if not all("sys_post_release_notes." + p in self.contract["optional"] for p in ("v_worker_id", "v_hash", "v_notes")):
            return
        doc, digest = self.notes
        if doc is None:
            return log.warning("release_notes " + kv(kept="-", why="file_unreadable"))
        try:
            ans = await self.db.call("sys_post_release_notes", v_worker_id=worker_id, v_hash=digest, v_notes=None) or {}
            if ans.get("why") == "notes_needed":
                ans = await self.db.call("sys_post_release_notes", v_worker_id=worker_id, v_hash=digest, v_notes=doc) or {}
            counts = {k: v for k, v in ans.items() if isinstance(v, int) and not isinstance(v, bool)}
            refused = ans.get("refused") or []
            (log.warning if refused else log.info)("release_notes " + kv(
                kept=str(bool(ans.get("kept"))).lower(), why=ans.get("why") or "-", refused=len(refused), **counts))
        except DbRefusal as r:
            log.warning("release_notes " + kv(kept="false", why="refused", hint=r.hint or r.sqlstate or "-"))
        except NotService:
            self.fatal("not_service")
        except Exception as e:
            log.warning("release_notes " + kv(kept="false", why=type(e).__name__))

    async def send_report(self):
        """The report again, when something in it changed while the worker runs (a folder became usable)."""
        if self.worker_id is None:
            return
        opt = self.contract["optional"]
        if "sys_post_worker_report.v_worker_id" not in opt or "sys_post_worker_report.v_report" not in opt:
            return
        doc = self.report()
        if doc == self.report_sent:
            return
        try:
            await self.db.call("sys_post_worker_report", v_worker_id=self.worker_id, v_report=doc)
            self.report_sent = doc
            log.info(kv(discover="report_sent"))
        except DbRefusal as r:
            log.error(kv(discover="report_refused", hint=r.hint or r.sqlstate or "-"))

    # ---- a folder it writes to (the standard §20): the log folder
    def note_folder(self, problem):
        """At start, or after a check: a problem {setting, step, path}, or None when the folder can be used."""
        now = time.monotonic()
        if problem is not None:
            if self.folder_problem is None:
                log.error(kv(discover="folder_unusable", setting=problem["setting"], step=problem["step"])
                          + " path=" + problem["path"] + " takes_work=false")
                self._folder_checks = [now + d for d in FOLDER_RECHECK]
            self.folder_problem = {"setting": problem["setting"], "step": problem["step"], "path": problem["path"]}
            self._folder_due = self._folder_checks.pop(0) if self._folder_checks else now + CONTRACT_SEC
            return False
        if self.folder_problem is not None:
            log.info(kv(discover="folder_usable", setting=self.folder_problem["setting"]))
        self.folder_problem = None
        return True

    def _folder_problem_now(self):
        """The log folder again, and the run's folder in it when that was what couldn't be made or written."""
        problem = attach_log_file(self.s)
        path = (self.folder_problem or {}).get("path")
        if problem is None and path and path != self.s.log_dir and os.path.isdir(self.s.log_dir):
            try:
                os.makedirs(path, exist_ok=True)
            except OSError:
                return {"setting": "DS_LOG_DIR", "step": "create", "path": path}
            if not os.access(path, os.W_OK | os.X_OK):
                return {"setting": "DS_LOG_DIR", "step": "write", "path": path}
        return problem

    async def _check_folders(self):
        if self.note_folder(await asyncio.to_thread(self._folder_problem_now)):
            self._heartbeat_due = 0.0
            await self.send_report()

    def set_queue_aside(self, claim, exc):
        """Refused three times the same way: the queue is let go of here, not renewed, and not taken up again while
        the database still lists it as this worker's. The worker isn't ready meanwhile, and says why."""
        self.set_aside = {"run_id": claim.run_id, "stage": claim.stage, "partition_id": claim.partition_id,
                          "attempt": claim.attempt}
        log.error(kv(discover="queue_set_aside", run=claim.run_id, call=exc.fn, hint=exc.hint, times=SET_ASIDE_AFTER))
        self._set_aside_due = time.monotonic() + CONTRACT_SEC
        self._heartbeat_due = 0.0
        self.wake()

    def _is_set_aside(self, h):
        a = self.set_aside
        return (a is not None and h.get("run_id") == a["run_id"] and h.get("stage") == a["stage"]
                and int(h.get("partition_id") or 1) == a["partition_id"] and h.get("attempt") == a["attempt"])

    async def _heartbeat(self, again=True):
        self._heartbeat_due = time.monotonic() + HEARTBEAT_SEC
        if self.worker_id is None:
            return
        use_health = "sys_post_worker_heartbeat.v_health" in self.contract["optional"]
        h = self.health() if use_health else None
        try:
            if use_health:
                await self.db.call("sys_post_worker_heartbeat", v_worker_id=self.worker_id, v_status=self.status_word,
                                   v_health=h)
            else:
                await self.db.call("sys_post_worker_heartbeat", v_worker_id=self.worker_id, v_status=self.status_word)
        except DbRefusal as r:
            if r.hint == "worker_not_found" and again:
                log.warning(kv(discover="worker_not_found"))
                self.worker_id = None
                if self.claim is not None:
                    self.claim.renew_wake.set()               # a rebuilt database: the renew will say not held
                await self._checkin()
                return await self._heartbeat(again=False)
            if r.hint == "health_invalid":
                log.error(kv(discover="health_invalid"))
                await self.db.call("sys_post_worker_heartbeat", v_worker_id=self.worker_id, v_status=self.status_word)
                h = None
            else:
                raise
        self.last_heartbeat = datetime.now(timezone.utc).isoformat()
        self.health_sent = h

    async def _reconcile(self):
        """What the database says this worker holds. A held discovery queue it isn't working on is resumed,
        at the same attempt, from its checkpoint: after a restart, or when a claim's answer was lost."""
        held = await self.db.call("sys_get_partitions_held", v_worker_id=self.worker_id)
        if isinstance(held, dict):
            held = held.get("partitions") or [held]
        held = [h for h in (held or []) if isinstance(h, dict)]
        if not self.read_work:
            self.read_work = True
            self.status_word = "active"
            await self._heartbeat()         # active before its first ask: the database doesn't offer to 'starting'
        if self.set_aside is not None and not any(self._is_set_aside(h) for h in held):
            log.info(kv(discover="set_aside_cleared", run=self.set_aside["run_id"]))
            self.set_aside = None
            self._heartbeat_due = 0.0
        for h in held if self.takes_group() else ():
            if h.get("stage") != STAGE:
                log.warning(kv(discover="held_other_stage", run=h.get("run_id"), stage=h.get("stage")))
                continue
            if self._is_set_aside(h):
                continue
            async with self.claim_lock:
                if self.claim is not None or self.stopping:
                    continue
                self._start_claim(h["run_id"], h["stage"], h.get("partition_id", 1), h["attempt"], h.get("run") or {},
                                  resumed=True)
        if self.claim is None:
            self._ask_now.set()             # holding nothing: the loop begins with an ask, not a poll's wait

    def _start_claim(self, run_id, stage, partition_id, attempt, run_block, resumed=False):
        c = Claim(self, run_id, stage, partition_id, attempt, run_block, resumed)
        self.claim = c
        c.task = asyncio.create_task(c.run())
        return c

    # ---- the idle loop: a worker takes its work (architect 2026-47-29; Kevin, 17 November)
    def can_ask(self):
        """Ready, its holdings read since it started, the contract check passed since the link came up, no queue
        held or being taken, not winding down."""
        return (self.ready and self.read_work and self._asking and self.claim is None
                and not self.claim_lock.locked() and self._reconcile_due is None)

    async def _ask_loop(self):
        while self.fatal_reason is None and not self.stopping:
            wait = self.s.poll_sec * random.uniform(1.0 - POLL_JITTER, 1.0 + POLL_JITTER)
            try:
                await asyncio.wait_for(self._ask_now.wait(), timeout=wait)
            except asyncio.TimeoutError:
                pass
            self._ask_now.clear()
            if not self.can_ask():
                continue
            try:
                await self.ask()
            except NotService:
                self.fatal("not_service")
                return
            except Exception as e:
                log.error(kv(discover="ask", where=where(e)))

    async def ask(self):
        """One ask for a queue of this worker's type. True when one was taken."""
        async with self.claim_lock:
            if self.claim is not None or self.stopping:
                return False
            self.asks += 1
            try:
                group = ({"v_worker_group": self.s.worker_group}
                         if "sys_post_partition_claim_next.v_worker_group" in self.contract["optional"] else {})
                ans = await self.db.call("sys_post_partition_claim_next", timeout=CLAIM_CALL_SEC,
                                         v_worker_id=self.worker_id, **group)
            except DbGone:
                # the claim may have gone through with its answer lost: read what it holds once the link is back
                self._reconcile_due = 0.0
                self.wake()
                return False
            except DbRefusal as r:
                self.last_ask = datetime.now(timezone.utc).isoformat()
                if r.hint == "worker_not_found":
                    log.warning(kv(discover="worker_not_found"))
                    self.worker_id = None                    # the supervisor checks in again
                    self.wake()
                else:
                    log.warning(kv(discover="ask_refused", sqlstate=r.sqlstate, hint=r.hint or "-"))
                return False
            self.last_ask = datetime.now(timezone.utc).isoformat()
            if not isinstance(ans, dict):
                log.warning(kv(discover="ask_answer", kind=type(ans).__name__))
                return False
            if ans.get("claimed"):
                try:
                    run_id, stage = int(ans["run_id"]), str(ans["stage"])
                    partition_id, attempt = int(ans.get("partition_id", 1)), int(ans["attempt"])
                except (KeyError, TypeError, ValueError):
                    log.error(kv(discover="ask_answer", kind="claimed_without_ids"))
                    self._reconcile_due = 0.0
                    return False
                if stage != STAGE:
                    log.warning(kv(discover="held_other_stage", run=run_id, stage=stage))
                    return False
                self._start_claim(run_id, stage, partition_id, attempt, ans.get("run") or {})   # _work logs it
                return True
            if ans.get("why") == "worker_busy":
                self._reconcile_due = 0.0                    # it holds something it doesn't know about
                self.wake()
            # nothing_on_offer, worker_not_ready: the normal answers, thousands a day: no log line
            return False

    # ---- SIGTERM
    async def shutdown(self):
        """The standard's SIGTERM: heartbeat stopping, start nothing, give running work up to 30 seconds, heartbeat
        stopped, close the links. The worker lets go of nothing itself: at stopped the database gives a queue it still
        holds to the next worker that asks."""
        if self.stopping:
            return
        self.stopping = True
        self.status_word = "stopping"
        log.info(kv(discover="stopping"))
        try:
            await asyncio.wait_for(self._heartbeat(), 5)
        except Exception:
            pass
        c = self.claim
        if c is not None:
            c.request_stop("sigterm")
            try:
                await asyncio.wait_for(asyncio.shield(c.task), SIGTERM_GRACE_SEC + 2)
            except Exception:
                pass
        for t in (self._ask_task, self._task, self._notes_task):        # nothing is called after the last word
            if t is not None and not t.done():
                t.cancel()
                await asyncio.gather(t, return_exceptions=True)
        await self._last_word()
        await self.db.close()
        if self.executor is not None:
            self.executor.shutdown(wait=False, cancel_futures=True)
        log.info(kv(discover="stopped"))


    async def _last_word(self):
        """The heartbeat that says stopped (the standard 2026-49-187 §2): the last call the worker makes. A database before
        db 2026-48-29 may refuse the word: the claim is then kept, as before."""
        if self.worker_id is None or not self.db.connected or "stopped" == self.status_word:
            return
        self.status_word = "stopped"
        params = dict(v_worker_id=self.worker_id, v_status="stopped")
        if "sys_post_worker_heartbeat.v_health" in self.contract["optional"]:
            params["v_health"] = self.health()
        try:
            await asyncio.wait_for(self.db.call("sys_post_worker_heartbeat", timeout=4, **params), 5)
            log.info("last_heartbeat " + kv(status="stopped", sent="true"))
        except DbRefusal as r:
            log.warning("last_heartbeat " + kv(status="stopped", sent="false", hint=r.hint or r.sqlstate or "-"))
        except Exception as e:
            log.warning("last_heartbeat " + kv(status="stopped", sent="false", why=type(e).__name__))


# =====================================================================================
# 10. Endpoints
# =====================================================================================
def create_app(settings):
    app = Quart(__name__)
    svc = Service(settings)
    app.config["service"] = svc

    @app.before_serving
    async def _start():
        await svc.start()

    @app.after_serving
    async def _stop():
        await svc.shutdown()

    @app.errorhandler(Exception)
    async def failed(e):
        # never a traceback: the class and where it happened
        code = getattr(e, "code", None)
        if isinstance(code, int) and 400 <= code < 500:
            return jsonify({"error": type(e).__name__}), code
        log.error(kv(discover="endpoint", where=where(e)))
        return jsonify({"error": "internal"}), 500

    @app.get("/health")
    async def health():
        return jsonify({"up": True}), 200

    @app.get("/ready")
    async def ready():
        if svc.ready:
            return jsonify({"ready": True, "step": "ready"}), 200
        return jsonify({"ready": False, "step": svc.ready_step()}), 503

    @app.get("/status")
    async def status():
        return jsonify(svc.status()), 200

    # Nothing calls a worker (architect 2026-47-29): no /run, no /stop. It asks for its queue, and a stop
    # reaches it at its next renewal.
    return app


# =====================================================================================
# 11. main
# =====================================================================================
def main():
    _doc, lines = worker_report()
    rlog, handlers = write_report_lines(lines)
    try:
        settings = Settings()
    except SettingsError as e:
        text = "settings_invalid variable=" + e.variable + " problem=" + json.dumps(e.why)
        if e.path:
            text += " path=" + json.dumps(e.path)
        rlog.error(text)
        for h in handlers:
            h.flush()
        os._exit(2)
    rlog.info("settings_ok")
    for h in handlers:
        rlog.removeHandler(h)
        h.close()
    folder_problem = setup_logging(settings)

    import uvicorn

    app = create_app(settings)
    svc = app.config["service"]
    svc.note_folder(folder_problem)
    exit_code = {"code": 0}

    class Server(uvicorn.Server):
        """SIGTERM winds the work down first (the standard's four steps), then lets uvicorn stop."""

        def handle_exit(self, sig, frame):
            if self.should_exit:
                self.force_exit = True
                return
            if getattr(self, "_winding", False):
                return
            self._winding = True
            loop = self._ds_loop

            def begin():
                async def wind():
                    try:
                        await asyncio.wait_for(svc.shutdown(), SIGTERM_GRACE_SEC + 5)
                    finally:
                        self.should_exit = True
                asyncio.ensure_future(wind())
            loop.call_soon_threadsafe(begin)

    config = uvicorn.Config(app, host="0.0.0.0", port=settings.port, log_level="warning",
                            access_log=False, lifespan="on")
    server = Server(config)

    def exit_hook(code):
        exit_code["code"] = code
        server.should_exit = True

    svc._exit_hook = exit_hook

    async def serve():
        server._ds_loop = asyncio.get_running_loop()
        await server.serve()

    try:
        asyncio.run(serve())
    except BaseException as e:                                # never a traceback in the log
        if not isinstance(e, (KeyboardInterrupt, SystemExit)):
            log.error(kv(discover="main", where=where(e)))
            exit_code["code"] = exit_code["code"] or 1
    logging.shutdown()
    os._exit(exit_code["code"])


# =====================================================================================
# The walks: each module registers its walker when imported. Imported last, because each uses the
# names above. A walk whose driver isn't in the image still registers; offered_types() says why it isn't offered.
# =====================================================================================
import walk_directory       # noqa: E402,F401
import walk_postgres        # noqa: E402,F401
import walk_drives          # noqa: E402,F401
import walk_mail            # noqa: E402,F401


if __name__ == "__main__":
    main()
