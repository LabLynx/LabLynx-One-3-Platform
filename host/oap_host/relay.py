# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The relay: the one way an application, or one of its units, reaches an address outside this server
(Charter 6.3 item 2).

An application's own service is blocked from the network. It reaches the relay on the loopback, at OAP_RELAY_URL, and asks
for a tunnel with HTTP CONNECT host:port, naming itself with Proxy-Authorization: Basic <caller>:<token>. The relay opens
the tunnel only to an address on that caller's list, and then carries the connection unread, so HTTPS, SFTP, a database's
own protocol and SMTP submission each go through it with their encryption end to end. It never decrypts, reads or keeps
what it carries; it logs the caller, the address, the time and the bytes.

THE LIST is a file LabLynx OAP Host writes (relay.json), read again on every request, so a withdrawn address closes at once:

    {"apps": {"<app>": {"token": "...", "account": "oap-app-<app>" | "source": ["<its network>"],
                        "addresses": [{"address": "api.example.com:443", "private": false}],
                        "units": {"<unit>": {"token": "...", "account": "..." | "source": [...], "gateway": "<key>",
                                             "addresses": [...]}}}}}

A caller is an application (<app>) or one of its units (<app>--<unit>), and each has its own token and its own list: an
address on one caller's list opens for no other. A list that cannot be read opens nothing.

THE CALLER IS KNOWN BY MORE THAN ITS TOKEN. Under the service driver the Host names the caller's account, and the relay
looks up which account owns the connecting socket (the kernel's own socket table, as the identification protocol does);
a connection from any other account is refused, whatever token it carries. Under the Swarm driver the Host names the
caller's network instead (source), and a connection from anywhere else is refused. A row with neither is judged by its token
alone, which the Host never writes.

A UNIT UNDER THE SWARM DRIVER is known by its gateway. A unit reaches the relay only through its own gateway, on the
application's network, so its connections come from that network's subnet like the application's own. The gateway, which
the unit's code cannot alter, opens each relay connection with one signed line before anything the unit sent:

    UNIT-GATEWAY 1 <app>--<unit> <unix seconds> <nonce, 32 hex> <HMAC-SHA-256 hex>\r\n

signed with the unit's gateway key (gateway in the list), which the Host derives for that unit alone and hands to the
gateway as a Swarm secret the unit never receives. A unit's row with a gateway key opens only for a connection whose line
the key signs, names the same caller as the token, is no more than GATEWAY_SKEW seconds from the relay's clock and carries
a nonce the relay has not seen; any other row refuses a connection that carries such a line. So unit A's token through
unit B's gateway, a unit's token from the application's own service, the application's token through a unit's gateway, and
a line seen once and sent again each open nothing. The line goes before the tunnel opens; what the tunnel carries is the
unit's own, unread, with its encryption end to end.

WHAT NEVER OPENS, on any row: an address of this machine, a loopback, link-local (the cloud metadata address included),
unspecified, multicast or reserved address, and the networks the server's settings name (its container networks and
Swarm's address pools). A private network address opens only on a private row, which is an address an administrator
approved under a purpose. A name is resolved once, its answers are judged, and the relay dials an answer it judged, so a
name cannot change between the check and the connection.

Relay(list_file, resolve=None, dial=None): serve() binds the loopback on a free port, or the port given, and returns it;
close() stops it. resolve(host) -> [ip, ...] and dial(ip, port) -> socket stand in for the network in a test.
`python -m oap_host relay` runs it, from oap-relay.service under the service driver.
"""
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import pwd
import re
import socket
import sys
import threading
import time

HOST_PORT = re.compile(r"^(?=.{1,253}:)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?:(?P<port>[1-9][0-9]{0,4})\Z", re.ASCII)
IP_PORT = re.compile(r"^(?P<ip>[0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9a-f:.]{2,45}\]):(?P<port>[1-9][0-9]{0,4})\Z", re.ASCII)
CALLER = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*(--[a-z0-9]+(-[a-z0-9]+)*)?\Z", re.ASCII)
GATEWAY_LINE = re.compile(r"^UNIT-GATEWAY 1 (?P<caller>[a-z0-9-]{1,200}) (?P<at>[0-9]{1,12}) (?P<nonce>[0-9a-f]{32}) (?P<mac>[0-9a-f]{64})\Z",
                          re.ASCII)
GATEWAY_SKEW = 300
MAX_HEAD = 8192
HEAD_SECONDS = 10
DIAL_SECONDS = 15
CHUNK = 65536
LOCAL_REFRESH = 60
LOG = logging.getLogger("oap_host.relay")
STATUS = {200: "Connection established", 403: "Forbidden", 405: "Method Not Allowed", 407: "Proxy Authentication Required",
          400: "Bad Request", 502: "Bad Gateway"}
WHERE = "An administrator of the installation approves outside addresses on the LabLynx OAP Admin screen."


def gateway_mac(key, caller, at, nonce):
    """The signature a unit's gateway puts on its line: HMAC-SHA-256 under the unit's gateway key (its text, as the Host
    writes it), over the caller, the time and the nonce. build/gateway/gateway.py signs the same way."""
    text = key.encode() if isinstance(key, str) else key
    return hmac.new(text, b"oap gateway\0" + caller.encode() + b"\0" + str(at).encode() + b"\0" + nonce.encode(), hashlib.sha256).hexdigest()


class Refusal(Exception):
    def __init__(self, status, words):
        super().__init__(words)
        self.status, self.words = status, words


def _ip(text):
    ip = ipaddress.ip_address(text)
    if ip.version == 6 and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def default_resolve(host):
    return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})


def default_dial(ip, port):
    return socket.create_connection((ip, port), timeout=DIAL_SECONDS)


def _proc_rows(name):
    try:
        with open(name, encoding="ascii") as fh:
            return [line.split() for line in list(fh)[1:]]
    except OSError:
        return []


def _hex_addr(text):
    """An address as /proc/net/tcp writes it: hex, each 32-bit word in the machine's byte order, then the port."""
    host, port = text.split(":")
    raw = binascii.unhexlify(host)
    words = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4)) if sys.byteorder == "little" else raw
    return _ip(socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, words)), int(port, 16)


def socket_owner(peer, local):
    """The account (a uid) that owns the far end of an accepted loopback connection, read from the kernel's socket table, or
    None. peer and local are (ip, port) of the accepted socket."""
    want = ((_ip(peer[0]), peer[1]), (_ip(local[0]), local[1]))
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        for row in _proc_rows(name):
            try:
                if (_hex_addr(row[1]), _hex_addr(row[2])) == want:
                    return int(row[7])
            except (ValueError, IndexError, OSError):
                continue
    return None


def local_addresses():
    """Every address this machine holds, from the kernel: the IPv4 ones in its local routing table and every IPv6 one."""
    found = set()
    try:
        with open("/proc/net/fib_trie", encoding="ascii") as fh:
            last = None
            for line in fh:
                words = line.split()
                if len(words) >= 2 and words[0] in ("|--", "+--"):
                    last = words[1].split("/")[0]
                elif last and "/32 host LOCAL" in line:
                    found.add(last)
    except OSError:
        pass
    for row in _proc_rows("/proc/net/if_inet6"):
        try:
            found.add(socket.inet_ntop(socket.AF_INET6, binascii.unhexlify(row[0])))
        except (ValueError, OSError, IndexError):
            pass
    out = set()
    for text in found:
        try:
            out.add(_ip(text))
        except ValueError:
            pass
    return out


class Relay:
    def __init__(self, list_file, resolve=None, dial=None, owner=None, listen="127.0.0.1", port=0, refuse_networks=(), here=None):
        self.list_file = list_file
        self.resolve, self.dial = resolve or default_resolve, dial or default_dial
        self.owner = owner or socket_owner
        self.listen, self.port = listen, port
        self.refused = [ipaddress.ip_network(n, strict=False) for n in refuse_networks]
        self._here, self._here_at = here, 0.0
        self.fixed_here = here is not None
        self.sock, self.stopping = None, threading.Event()
        self.clock = time.time
        self._nonces, self._nonce_lock = {}, threading.Lock()

    # ------------------------------------------------------------------------------- running
    def serve(self):
        family = socket.AF_INET6 if ":" in self.listen else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.listen, self.port))
        sock.listen(64)
        self.sock = sock
        threading.Thread(target=self._accept, daemon=True).start()
        return sock.getsockname()[1]

    def serve_forever(self):
        port = self.serve()
        LOG.info(json.dumps({"relay": "listening", "address": self.listen, "port": port}))
        self.stopping.wait()

    def close(self):
        self.stopping.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass

    def _accept(self):
        while not self.stopping.is_set():
            try:
                conn, peer = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn, peer), daemon=True).start()

    # ------------------------------------------------------------------------------- the list
    def _list(self):
        try:
            with open(self.list_file, encoding="utf-8") as fh:
                data = json.load(fh)
            apps = data["apps"]
            if not isinstance(apps, dict):
                raise ValueError("apps is not a map")
            return apps
        except (OSError, ValueError, KeyError, TypeError):
            return None

    @staticmethod
    def _caller(apps, name):
        app, _sep, unit = name.partition("--")
        entry = apps.get(app) if isinstance(apps.get(app), dict) else None
        if entry is not None and unit:
            units = entry.get("units") if isinstance(entry.get("units"), dict) else {}
            entry = units.get(unit) if isinstance(units.get(unit), dict) else None
        return entry

    def here(self):
        if self.fixed_here:
            return self._here
        if time.monotonic() - self._here_at > LOCAL_REFRESH:
            self._here, self._here_at = local_addresses(), time.monotonic()
        return self._here

    def never(self, ip):
        """Why an address never opens on any row, or None."""
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            return "an address of this machine, a link-local or a reserved address"
        if ip in self.here():
            return "an address of this machine"
        if any(ip in net for net in self.refused if net.version == ip.version):
            return "an address in this server's own networks"
        return None

    # ----------------------------------------------------------------------------- a request
    def _head(self, conn):
        conn.settimeout(HEAD_SECONDS)
        data = b""
        while b"\r\n\r\n" not in data:
            got = conn.recv(4096)
            if not got:
                raise Refusal(400, "The request ended before it was complete.")
            data += got
            if len(data) > MAX_HEAD:
                raise Refusal(400, "The request is too long for the relay.")
        head, _sep, rest = data.partition(b"\r\n\r\n")
        try:
            lines = head.decode("ascii").split("\r\n")
        except UnicodeDecodeError:
            raise Refusal(400, "The request is not one the relay reads.")
        signed = None
        if lines[0].startswith("UNIT-GATEWAY "):     # a unit's gateway's signed line, before the unit's own request
            signed = GATEWAY_LINE.match(lines.pop(0))
            if signed is None or not lines:
                raise Refusal(407, "The gateway's line is not one the relay reads, so it opens nothing.")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            raise Refusal(400, "The request is not one the relay reads.")
        headers = {}
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        return parts[0], parts[1], headers, rest, signed

    def _who(self, headers):
        said = headers.get("proxy-authorization", "")
        kind, _sep, text = said.partition(" ")
        if kind.lower() != "basic":
            return None, None
        try:
            name, sep, token = base64.b64decode(text.strip(), validate=True).decode("utf-8").partition(":")
        except (ValueError, UnicodeDecodeError):
            return None, None
        return (name, token) if sep and CALLER.match(name) else (None, None)

    def _signed(self, key, line, name):
        """Whether the gateway's line names this caller, is signed with its gateway key, is recent and has not been seen."""
        if line is None or not isinstance(key, str) or len(key) < 32 or line.group("caller") != name:
            return False
        at = int(line.group("at"))
        now = self.clock()
        if abs(now - at) > GATEWAY_SKEW:
            return False
        if not hmac.compare_digest(gateway_mac(key, name, at, line.group("nonce")), line.group("mac")):
            return False
        with self._nonce_lock:
            for old in [n for n, until in self._nonces.items() if until < now]:
                del self._nonces[old]
            if line.group("nonce") in self._nonces:
                return False
            self._nonces[line.group("nonce")] = now + 2 * GATEWAY_SKEW
        return True

    def _known(self, entry, peer, local, line=None, name=None):
        """Whether the connection comes from the caller the token names: the account that owns the socket, or the network it
        came from, as the Host wrote it, and for a unit under Swarm, also its own gateway's signed line."""
        if "gateway" in entry:
            if not self._signed(entry["gateway"], line, name):
                return False
        elif line is not None:
            return False        # only a unit's row is reached through a gateway
        if "account" in entry:
            try:
                uid = pwd.getpwnam(str(entry["account"])).pw_uid
            except KeyError:
                return False
            return self.owner(peer, local) == uid
        if "source" in entry:
            try:
                ip = _ip(peer[0])
                return any(ip in ipaddress.ip_network(n, strict=False) for n in entry["source"] or [])
            except (ValueError, TypeError):
                return False
        return True

    def _open(self, conn, peer):
        verb, target, headers, rest, line = self._head(conn)
        if verb != "CONNECT":
            raise Refusal(405, "The relay only opens a tunnel with CONNECT to an approved address. It is not a web proxy, and its "
                               "list cannot be read or changed here.")
        apps = self._list()
        if apps is None:
            raise Refusal(403, "The relay's list cannot be read, so it opens nothing. %s" % WHERE)
        name, token = self._who(headers)
        entry = self._caller(apps, name) if name else None
        if entry is None or not isinstance(entry.get("token"), str) or not hmac.compare_digest(entry["token"].encode(), (token or "").encode()):
            raise Refusal(407, "The relay does not know that caller. An application names itself with its own relay address, OAP_RELAY_URL.")
        if not self._known(entry, peer, conn.getsockname(), line, name):
            if "gateway" in entry or line is not None:
                raise Refusal(407, "That token is %s's, and this connection does not come through %s's own gateway." % (name, name))
            raise Refusal(407, "That token is %s's, and this connection does not come from %s." % (name, name))
        rows = [r for r in entry.get("addresses") or [] if isinstance(r, dict) and r.get("address") == target]
        literal = IP_PORT.match(target)
        if not rows or not (HOST_PORT.match(target) or literal):
            raise Refusal(403, "%s is not an address approved for %s, so the relay did not open it. %s" % (target, name, WHERE))
        private = any(r.get("private") is True for r in rows)
        host, _sep, port = target.rpartition(":")
        port = int(port)
        if port > 65535:
            raise Refusal(403, "%s is not an address the relay opens." % target)
        try:
            answers = [host.strip("[]")] if literal else list(self.resolve(host))
        except OSError:
            answers = []
        allowed, why = [], None
        for text in answers:
            try:
                ip = _ip(text)
            except ValueError:
                continue
            why = self.never(ip) or (None if ip.is_global or private else
                                     "a private network address, which opens only when it is approved under a purpose")
            if why is None:
                allowed.append(str(ip))
        if not allowed:
            raise Refusal(403, "%s leads to %s, which the relay never opens for %s." % (target, why or "no address", name))
        upstream = None
        for ip in allowed:
            try:
                upstream = self.dial(ip, port)
                break
            except OSError:
                continue
        if upstream is None:
            raise Refusal(502, "%s could not be reached. The relay opened nothing." % target)
        return name, target, upstream, rest

    def _answer(self, conn, status, words):
        body = (words + "\n").encode("utf-8")
        head = "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n" % (
            status, STATUS.get(status, "Refused"), len(body))
        if status == 407:
            head += 'Proxy-Authenticate: Basic realm="LabLynx OAP relay"\r\n'
        try:
            conn.sendall(head.encode("ascii") + b"\r\n" + body)
        except OSError:
            pass

    def _one(self, conn, peer):
        opened, name, target = time.time(), None, None
        try:
            try:
                name, target, upstream, rest = self._open(conn, peer)
            except Refusal as r:
                LOG.info(json.dumps({"relay": "refused", "status": r.status, "caller": name, "address": target, "at": opened}))
                self._answer(conn, r.status, r.words)
                return
            except Exception:  # noqa: BLE001 - a request that breaks the relay's reading closes, and opens nothing
                return
            conn.settimeout(None)
            upstream.settimeout(None)
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
            counts = {"up": len(rest), "down": 0}
            done = threading.Thread(target=self._pipe, args=(upstream, conn, counts, "down"), daemon=True)
            done.start()
            self._pipe(conn, upstream, counts, "up")
            done.join()
            upstream.close()
            LOG.info(json.dumps({"relay": "carried", "caller": name, "address": target, "at": opened, "seconds": round(time.time() - opened, 3),
                                 "bytes_up": counts["up"], "bytes_down": counts["down"]}))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _pipe(src, dst, counts, way):
        """One direction, unread. The end of one side is passed on as the end of writing, so a half-closed connection works."""
        try:
            while True:
                data = src.recv(CHUNK)
                if not data:
                    break
                dst.sendall(data)
                counts[way] += len(data)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def main(list_file, port, listen="127.0.0.1", refuse_networks=()):
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    Relay(list_file, listen=listen, port=port, refuse_networks=refuse_networks).serve_forever()
    return 0
