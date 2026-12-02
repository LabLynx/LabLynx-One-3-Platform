# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Rate limits: per API key or session, in each worker process.

Two limits apply together to one caller:
    burst      at most `burst` requests in any one-second window (60): the 61st in a second answers 429
    sustained  a token bucket refilled at `sustained` per second (20) holding at most `burst` tokens,
               so a caller may burst to 60 and then keeps 20 a second
File downloads (/app/download.php, and uploads read with format=binary) have their own window of
200 a second instead. A refused request answers 429 with Retry-After in whole seconds and uses
no allowance. The caller is identified by a SHA-256 of the Authorization header or the session
cookie, never the text itself; a request with neither is counted by client address. Health
routes are not limited.

A request an application's key makes for a named person counts against that key and that person, so one busy person
cannot use up everyone else's allowance. Such a request is first held to its credential's own allowance, without using
any of it, before the key is even checked, because checking a key from 2.x is bcrypt: past that allowance it answers 429
and costs nothing. Only a request that has passed every check then counts against the key and the person (api/deps.py),
before its route runs, and uses none of the credential's own. The middleware counts every other request that names
someone as its credential's own, after the answer is made: the number in a header is the caller's to choose, so it can
never buy a fresh allowance by itself.

A SITE-SCOPE KEY HAS A CLASS OF ITS OWN. LabLynx.One's backend makes every person's cross-team
reads with one site-scope key, so that key's allowance is shared by everyone signed in. Once a request has shown that
its key is site-scope (api/deps.py marks it after the key is checked), that caller is held to site_burst and
site_sustained instead (settings OAP_RATE_SITE_BURST and OAP_RATE_SITE_SUSTAINED in the server's settings file; no API
route changes them). Until a server sets its own numbers they are R42's, burst and sustained (#103 R121). Each key is
counted separately. Refusals are counted per caller as well as in total, and /metrics prints them by the first 12 hex
digits of the caller's hash, and a site-scope key's refusals also by the key's number, never its text.

A CREDENTIAL THAT FAILS COUNTS AGAINST THE CLIENT'S ADDRESS. Each new credential text gets an allowance of its own, so
guessing with a new key or cookie every time would never be slowed by the limits above (security code review of the
0.3.0 test copy, F-004). So a credential that is refused (401) counts as a failure against its client address, once
however often it is sent (a browser re-sending its expired cookie is one failure, a guesser's every new text is one
more), and once an address has FAIL_LIMIT different refused credentials in FAIL_WINDOW seconds, a request from it with a credential not yet seen
to work answers 429 before the credential is checked. A credential that has worked is never held back by this, so
people signed in behind one proxy keep working while someone at that address guesses.
"""
import hashlib
import math
import threading
import time
from collections import deque

from .auth import apikeys

EXEMPT_PATHS = ("/healthz", "/readyz", "/metrics")
ACT_FOR, ACT_TEAM, APP_SESSION = "x-oap-act-for", "x-oap-act-team", "x-oap-app-session"
REFUSED = "Too many requests: slow down and retry."
FAIL_LIMIT, FAIL_WINDOW = 30, 60.0          # refused credentials per client address, and the window in seconds


class _Caller:
    __slots__ = ("window", "tokens", "stamp", "dl_window", "seen", "site")

    def __init__(self, burst, now):
        self.window = deque()
        self.tokens = float(burst)
        self.stamp = now
        self.dl_window = deque()
        self.seen = now
        self.site = False


class Limiter:
    def __init__(self, burst=60, sustained=20, downloads=200, clock=time.monotonic, site_burst=0, site_sustained=0):
        self.burst = int(burst)
        self.sustained = float(sustained)
        self.site_burst = int(site_burst) or int(burst)
        self.site_sustained = float(site_sustained) or float(sustained)
        self._site = set()                   # caller ids shown to be site-scope keys
        self._site_key = {}                  # caller id -> the site-scope key's number (#103 R121)
        self.refused_by_site_key = {}        # key number -> refusals
        self.refused_by = {}                 # caller id -> refusals
        self.downloads = int(downloads)
        self.clock = clock
        self._callers = {}
        self._lock = threading.Lock()
        self._last_sweep = clock()
        self.refused = 0
        self._fails = {}                     # client address -> {refused caller id: when} (F-004)
        self._good = {}                      # caller id -> when a credential last worked

    @property
    def enabled(self):
        return self.burst > 0 and self.sustained > 0

    def check(self, who, download=False, spend=True):
        """None when allowed, or the Retry-After seconds when refused. An allowed request is counted, unless spend is False,
        which only asks whether this caller is past its allowance."""
        if not self.enabled:
            return None
        now = self.clock()
        with self._lock:
            self._sweep(now)
            site = who in self._site
            burst, sustained = (self.site_burst, self.site_sustained) if site else (self.burst, self.sustained)
            c = self._callers.get(who)
            if c is None:
                c = self._callers[who] = _Caller(burst, now)
            if site and not c.site:
                c.site, c.tokens = True, float(burst)
            c.seen = now
            if download:
                wait = self._window(c.dl_window, self.downloads, now, spend)
                if wait is not None:
                    self._count(who)
                return wait
            # refill the bucket
            c.tokens = min(float(burst), c.tokens + (now - c.stamp) * sustained)
            c.stamp = now
            while c.window and c.window[0] <= now - 1.0:
                c.window.popleft()
            wait = 0.0
            if len(c.window) >= burst:
                wait = c.window[0] + 1.0 - now
            if c.tokens < 1.0:
                wait = max(wait, (1.0 - c.tokens) / sustained)
            if wait > 0:
                self.refused += 1
                self._count(who)
                return max(1, int(math.ceil(wait)))
            if spend:
                c.tokens -= 1.0
                c.window.append(now)
            return None

    def failed(self, host, who):
        """A credential presented from this address was refused."""
        if not self.enabled:
            return
        now = self.clock()
        with self._lock:
            self._fails.setdefault(host, {})[who] = now

    def worked(self, who):
        """This credential was accepted: it is never held back for its address's failures."""
        if not self.enabled:
            return
        with self._lock:
            self._good[who] = self.clock()

    def failing(self, who, host):
        """None, or the Retry-After seconds for a credential not yet seen to work, from an address past FAIL_LIMIT."""
        if not self.enabled:
            return None
        now = self.clock()
        with self._lock:
            if who in self._good:
                return None
            q = self._fails.get(host)
            if not q:
                return None
            for k in [k for k, t in q.items() if t <= now - FAIL_WINDOW]:
                del q[k]
            if len(q) < FAIL_LIMIT:
                return None
            self.refused += 1
            self._count("a:" + host)
            return max(1, int(math.ceil(min(q.values()) + FAIL_WINDOW - now)))

    def mark_site(self, who, key_id=None):
        """This caller is a site-scope key: from its next request on it is held to the site class. key_id is the key's
        number, by which /metrics counts its refusals."""
        with self._lock:
            self._site.add(who)
            if key_id is not None:
                self._site_key[who] = int(key_id)

    def is_site(self, who):
        return who in self._site

    def _count(self, who):
        self.refused_by[who] = self.refused_by.get(who, 0) + 1
        kid = self._site_key.get(who)
        if kid is not None:
            self.refused_by_site_key[kid] = self.refused_by_site_key.get(kid, 0) + 1

    def site_key_refusals(self):
        """[(key number, refusals)] for site-scope keys (#103 R121)."""
        with self._lock:
            return sorted(self.refused_by_site_key.items())

    def refusals(self):
        """[(label, count)]: the caller's kind and the first 12 hex digits of its hash, never the credential."""
        with self._lock:
            return sorted(((w.split(":")[0] + ":" + w.split(":")[1][:12] if ":" in w and w[:2] in ("k:", "s:") else w.split(":")[0] + ":address",
                            n) for w, n in self.refused_by.items()))

    def _window(self, window, limit, now, spend=True):
        while window and window[0] <= now - 1.0:
            window.popleft()
        if len(window) >= limit:
            self.refused += 1
            return max(1, int(math.ceil(window[0] + 1.0 - now)))
        if spend:
            window.append(now)
        return None

    def _sweep(self, now):
        if now - self._last_sweep < 60:
            return
        self._last_sweep = now
        for k in [k for k, c in self._callers.items() if now - c.seen > 120]:
            del self._callers[k]
        for k in [k for k, t in self._good.items() if now - t > 3600]:
            del self._good[k]
        for k in [k for k, q in self._fails.items() if not q or max(q.values()) <= now - FAIL_WINDOW]:
            del self._fails[k]


def caller_id(request, cookie_name):
    key = apikeys.from_header(request.headers.get("authorization"))     # the key itself, so a new spelling is no new allowance
    if key:
        return "k:" + hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()
    cookie = request.cookies.get(cookie_name)
    if cookie:
        return "s:" + hashlib.sha256(cookie.encode("utf-8", "replace")).hexdigest()
    host = request.client.host if request.client else "unknown"
    return "a:" + host


def client_host(request):
    return request.client.host if request.client else "unknown"


def names_someone(request):
    """Whether a request carries either header that names a person. A header with nothing in it still counts."""
    return ACT_FOR in request.headers or ACT_TEAM in request.headers


def is_download(request):
    path = request.url.path
    return path.endswith("/app/download.php") or (
        "/uploads/" in path and request.method == "GET" and request.query_params.get("format") == "binary")
