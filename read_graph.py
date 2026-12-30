# read_graph.py - asking Microsoft Graph for a walk (architect 2026-49-388, 2026-49-389 and 2026-49-399)
#
# The sign-in, the address, the certificates and the proxy are the connection library's: every call goes through the handle
# it returned. This file adds what a long walk needs of the calls:
#
#   reading only   get() and pages() are GETs. batch() is Graph's own way to ask up to 20 GETs in one round trip; it takes
#                  addresses, never a method, so nothing in this worker can write to a tenant
#   slowing down   a 429, or a 503 that names a time, is waited for as long as Microsoft says, by every thread of the walk,
#                  and counted: how often, and for how long. A stop ends the wait at once
#   trying again   a lost connection or a 5xx is tried three times in all, then it is the caller's to judge
#   next pages     the address of a next page is Microsoft's. It is followed on Graph's own host only: the bearer goes with it
#
# An answer that says no is a Refused: its status and Graph's own code, never its text, which can hold a name.
# Nothing here writes a name, an address or a marker in a log.
import collections
import json
import threading
import time
import urllib.parse
from email.utils import parsedate_to_datetime

import ds_connect_lib as dcl
import ds_discover as dd

V1 = "/v1.0"
BATCH_MAX = 20                      # what Graph takes in one batch
ASK_TRIES = 3                       # a lost connection or a 5xx, in all
SLOW_TRIES = 100                    # times one call is put off before the source counts as out of reach
SLOW_UNSAID = (2, 4, 8, 16, 32, 60)     # seconds to wait when Microsoft doesn't say
PASSING = frozenset(("no_answer", "check_timeout", "refused", "host_not_found", "service_error", "unexpected"))


class Refused(Exception):
    """Graph said no: status and code. where: the address a 410 sends the caller to (a list to start again)."""

    def __init__(self, status, code=None, where=None):
        super().__init__("%s %s" % (status, code or "-"))
        self.status = int(status)
        self.code = str(code or "")
        self.where = where

    def words(self):
        """The reason's few words. Never a name."""
        if self.status == 403:
            return "permission denied"
        if self.status == 404:
            return "not found"
        if self.status == 423:
            return "locked"
        return "Microsoft answered %d" % self.status


class _SlowDown(Exception):
    """Raised from inside a call by the session's hook, so the wait is this file's: the library waits in one sleep that
    a stop can't end, five minutes at most, and doesn't say that it waited."""

    def __init__(self, wait):
        super().__init__("slow down")
        self.wait = wait


def seconds_asked(value):
    """A Retry-After as seconds, or None: a number, or a date."""
    v = str(value or "").strip()
    if not v:
        return None
    try:
        return max(0.0, float(v))
    except ValueError:
        pass
    try:
        return max(0.0, parsedate_to_datetime(v).timestamp() - time.time())
    except (TypeError, ValueError):
        return None


def _hook(response, *_a, **_k):
    if response.status_code == 429 or (response.status_code == 503 and response.headers.get("Retry-After")):
        asked = seconds_asked(response.headers.get("Retry-After"))
        response.content                    # read to its end, so the connection can be used again
        raise _SlowDown(asked)
    return response


class Graph(object):
    """Graph's answers for one walk. Its threads share it."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.handle = ctx.handle
        self.base = self.handle.base_url.rstrip("/")
        self.host = urllib.parse.urlsplit(self.base).netloc.lower()
        self.handle.client.hooks["response"].append(_hook)
        self._lock = threading.Lock()
        self._not_before = 0.0          # monotonic: no call before it, when Microsoft asked for a pause
        self.calls = self.batched = self.throttled = 0
        self.throttled_sec = 0.0
        self.by = collections.Counter()     # what was asked -> how often

    # ---- slowing down
    def _put_off(self, asked, tries, calls=1):
        """Microsoft asked for a pause: all of the walk's threads hold until it is over."""
        wait = SLOW_UNSAID[min(tries, len(SLOW_UNSAID) - 1)] if asked is None else asked
        with self._lock:
            self.throttled += calls
            now = time.monotonic()
            until = now + wait
            if until > self._not_before:            # two threads told the same thing wait once
                self.throttled_sec += until - max(now, self._not_before)
                self._not_before = until

    def _hold(self):
        while True:
            self.ctx.stop_point()
            with self._lock:
                left = self._not_before - time.monotonic()
            if left <= 0:
                return
            self.ctx.sleep(left)

    def waiting(self):
        """Whether every thread of the walk is holding, as long as Microsoft asked."""
        with self._lock:
            return self._not_before > time.monotonic()

    def numbers(self):
        """For the queue's progress and summary, where the contract has them by these names."""
        with self._lock:
            return {"throttled": self.throttled, "throttled_seconds": round(self.throttled_sec, 1)}

    # ---- one call
    def _url(self, address):
        if address.startswith("/"):
            return self.base + V1 + address
        at = urllib.parse.urlsplit(address)
        if at.scheme != urllib.parse.urlsplit(self.base).scheme or at.netloc.lower() != self.host:
            raise Refused(0, "next_page_elsewhere")      # the bearer never goes to another host
        return address

    def inside(self, address):
        """An address as a batch takes it: without the host and the version."""
        url = self._url(address)
        top = self.base + V1
        if not url.startswith(top + "/"):
            raise Refused(0, "next_page_elsewhere")
        return url[len(top):]

    def _ask(self, method, address, what, headers=None, **kw):
        url = self._url(address)
        lost = slow = 0
        while True:
            self._hold()
            try:
                with self._lock:
                    self.calls += 1
                    self.by[what] += 1
                return self.handle.call(method, url, headers=dict(self.handle.token.auth(), Accept="application/json",
                                                                  **(headers or {})), **kw)
            except _SlowDown as s:
                slow += 1
                if slow > SLOW_TRIES:
                    raise dcl.ConnectError("service_error", {"host": self.host, "status": 429, "status_text": "Too Many Requests"})
                self._put_off(s.wait, slow - 1)
            except dcl.ConnectError as e:
                lost += 1
                if e.code not in PASSING or lost >= ASK_TRIES:
                    raise
                self.ctx.sleep(dd.PLACE_RETRY_DELAYS[min(lost - 1, len(dd.PLACE_RETRY_DELAYS) - 1)])

    @staticmethod
    def _body(status, headers, body):
        if status == 200:
            if not isinstance(body, dict):
                raise Refused(status, "not_json")
            return body
        if status == 401:
            raise dcl.ConnectError("token_rejected")
        error = body.get("error") if isinstance(body, dict) else None
        raise Refused(status, error.get("code") if isinstance(error, dict) else None,
                      next((v for k, v in (headers or {}).items() if k.lower() == "location"), None) if status == 410 else None)

    def get(self, address, what, prefer=None):
        """One answer, as Graph's JSON object. Raises Refused, or ConnectError when Microsoft can't be reached."""
        r = self._ask("GET", address, what, {"Prefer": prefer} if prefer else None)
        try:
            body = r.json()
        except ValueError:
            body = None
        return self._body(r.status_code, r.headers, body)

    def pages(self, address, what, prefer=None):
        """Every page of a list, in order: its answer, whole (a marker comes on the last one)."""
        while address:
            page = self.get(address, what, prefer)
            yield page
            address = page.get("@odata.nextLink")

    def items(self, address, what):
        for page in self.pages(address, what):
            for item in page.get("value") or ():
                yield item

    # ---- twenty at once
    def batch(self, addresses, what, prefer=None):
        """[answer or Refused] for each address, in the order given: 20 a round trip. One that is put off is asked again
        alone with the others that were, after the longest wait any of them was told."""
        out = [None] * len(addresses)
        todo = list(range(len(addresses)))
        lost = collections.Counter()
        slow = 0
        while todo:
            again, longest, put_off = [], None, 0
            for at in range(0, len(todo), BATCH_MAX):
                part = todo[at:at + BATCH_MAX]
                requests = []
                for i in part:
                    r = {"id": str(i), "method": "GET", "url": addresses[i]}
                    if prefer:
                        r["headers"] = {"Prefer": prefer}
                    requests.append(r)
                answer = self._ask("POST", "/$batch", "batch", {"Content-Type": "application/json"},
                                   data=json.dumps({"requests": requests}))
                try:
                    body = self._body(answer.status_code, answer.headers, answer.json())
                except ValueError:
                    raise Refused(answer.status_code, "not_json")
                with self._lock:
                    self.batched += len(part)
                    self.by[what] += len(part)
                got = {str(x.get("id")): x for x in body.get("responses") or ()}
                for i in part:
                    x = got.get(str(i)) or {"status": 504}
                    status, headers = int(x.get("status") or 0), x.get("headers") or {}
                    asked = next((v for k, v in headers.items() if k.lower() == "retry-after"), None)
                    if status == 429 or (status == 503 and asked):
                        again.append(i)
                        put_off += 1
                        if seconds_asked(asked) is not None:
                            longest = max(longest or 0.0, seconds_asked(asked))
                        continue
                    if status >= 500 and lost[i] < ASK_TRIES - 1:
                        lost[i] += 1
                        again.append(i)
                        continue
                    try:
                        out[i] = self._body(status, headers, x.get("body"))
                    except Refused as e:
                        out[i] = e
            if put_off:
                slow += 1
                if slow > SLOW_TRIES:
                    raise dcl.ConnectError("service_error", {"host": self.host, "status": 429, "status_text": "Too Many Requests"})
                self._put_off(longest, slow - 1, put_off)
            elif again:
                self.ctx.sleep(dd.PLACE_RETRY_DELAYS[0])
            todo = again
        return out

    def counts(self):
        """For the log and the queue's numbers: counts only."""
        with self._lock:
            return dict({"calls": self.calls, "batched": self.batched, "throttled": self.throttled,
                         "throttled_seconds": round(self.throttled_sec, 1)},
                        **{"asked_" + k: v for k, v in sorted(self.by.items()) if k != "batch"})
