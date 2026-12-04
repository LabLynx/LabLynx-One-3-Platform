# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Which proxy may name the caller's address (D.3996).

The rate limits, the failed-credential lockout, the refused-tries audit and the security log all name the caller by
address, so behind a web server in front the Platform needs the end user's address that server forwards. It must
believe that only from the web server in front, never from anything else that can reach the API: under Swarm the
API's networks are shared with other services and applications, and believing every sender (uvicorn's
`--forwarded-allow-ips "*"`) let any of them name any address, 127.0.0.1 included.

OAP_TRUSTED_PROXIES names the proxies, comma-separated: an address, a network (address/prefix) or a DNS name. A name
is looked up and its addresses trusted, which is how a Swarm stack names its front (tasks.<stack>_front, every task of
that service, whatever address Swarm gives it). The lookup is kept for TRUST_TTL seconds and looked up again early
when an untrusted peer arrives, at most once every RETRY_S seconds.

From a trusted peer, X-Forwarded-For is read right to left, skipping trusted addresses (nginx's real_ip_recursive), and
the first other address becomes the client; X-Forwarded-Proto sets the scheme. From any other peer both headers are
ignored. With no setting nothing is changed (a server whose uvicorn already handles a proxy on 127.0.0.1 keeps it).
The socket peer is kept as scope["oap.peer"] for the loopback gate (oap/main.py is_local), which never uses a
forwarded address."""
import ipaddress
import socket
import threading
import time

TRUST_TTL = 10.0
RETRY_S = 2.0


def _ip(text):
    try:
        return ipaddress.ip_address(text.strip().strip("[]"))
    except ValueError:
        return None


class Trusted:
    def __init__(self, spec, resolve=None, clock=time.monotonic):
        self.networks, self.names = [], []
        for item in (spec or "").split(","):
            item = item.strip()
            if not item:
                continue
            try:
                self.networks.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                self.names.append(item)
        self._resolve = resolve or _resolve
        self._clock = clock
        self._lock = threading.Lock()
        self._addrs, self._at, self._tried = frozenset(), None, None

    def __bool__(self):
        return bool(self.networks or self.names)

    def _named(self, fresh=False):
        if not self.names:
            return frozenset()
        now = self._clock()
        with self._lock:
            stale = self._at is None or now - self._at > TRUST_TTL
            may_retry = self._tried is None or now - self._tried > RETRY_S
            if stale or (fresh and may_retry):
                self._tried = now
                found = set()
                for name in self.names:
                    try:
                        found.update(self._resolve(name))
                    except OSError:
                        pass         # a name that does not resolve trusts nothing; the others still count
                self._addrs, self._at = frozenset(found), now
            return self._addrs

    def has(self, text):
        ip = _ip(text or "")
        if ip is None:
            return False
        if any(ip in n for n in self.networks):
            return True
        if not self.names:
            return False
        return ip in self._named() or ip in self._named(fresh=True)


def _resolve(name):
    out = set()
    for info in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP):
        ip = _ip(info[4][0])
        if ip is not None:
            out.add(ip)
    return out


def client_from(forwarded_for, trusted):
    """The rightmost address in X-Forwarded-For that is not a trusted proxy, or None."""
    hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
    for hop in reversed(hops):
        if not trusted.has(hop):
            return hop if _ip(hop) is not None else None
    return None


class TrustedProxies:
    """ASGI middleware, the outermost one: it sees the socket peer before anything else."""

    def __init__(self, app, trusted):
        self.app = app
        self.trusted = trusted

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            client = scope.get("client")
            peer = client[0] if client else None
            scope["oap.peer"] = peer
            if self.trusted and peer and self.trusted.has(peer):
                xff, proto = [], None
                for name, value in scope.get("headers") or ():
                    if name == b"x-forwarded-for":
                        xff.append(value.decode("latin1"))
                    elif name == b"x-forwarded-proto":
                        proto = value.decode("latin1").strip().lower()
                if xff:
                    host = client_from(",".join(xff), self.trusted)
                    if host:
                        scope["client"] = (host, 0)
                if proto in ("http", "https"):
                    scope["scheme"] = proto.replace("http", "ws") if scope["type"] == "websocket" else proto
        await self.app(scope, receive, send)
