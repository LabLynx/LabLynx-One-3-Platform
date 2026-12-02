# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A unit's gateway (#111 v19 R54, open question 22 decided (a)). Standard library only.

Under the Swarm driver each unit runs on an internal network of its own, joined by nothing but the unit and one gateway
service started from this image. The gateway is also on the application's own network, which the platform's API and the
relay already join. It carries a fixed list of TCP connections and nothing else:

    from the unit:          GATEWAY:7001 -> the API         GATEWAY:7002 -> the relay
                            GATEWAY:7003 -> its application's own service
    from the application:   GATEWAY:<unit port> -> the unit

The list arrives as OAP_GATEWAY_FORWARD, written by the provisioning service from the GATEWAY request it checked
(oap/host/oap_host/provisioner.py): four entries separated by spaces, each LISTEN=HOST:PORT, in that order. The gateway
refuses to start on any other list: a fifth entry, a listen port other than 7001, 7002, 7003 and the unit's, or a target
that is not host:port. It carries each connection unread; it decrypts nothing and logs only which entry carried it.

On the relay entry it first sends one line of its own, signed with the unit's gateway key, so the relay knows which unit
calls by something the unit's code cannot set (oap/host/oap_host/relay.py):

    UNIT-GATEWAY 1 <app>--<unit> <unix seconds> <nonce, 32 hex> <HMAC-SHA-256 hex>\r\n

The key is a Swarm secret of the unit's that only the gateway mounts (OAP_GATEWAY_KEY_FILE, /run/secrets/oap_gateway_key by
default), and the caller is OAP_GATEWAY_CALLER; the gateway refuses to start without either. The line goes when the unit
has sent its first bytes, so a health check that only connects reaches nothing, and everything the unit sends after it is
carried unread, so a tunnel through the relay stays encrypted end to end.

`gateway.py health` is the image's health check: every listener in the list answers on the loopback address.
"""
import hashlib
import hmac
import os
import re
import signal
import socket
import sys
import threading
import time

FIXED = (7001, 7002, 7003)
CHUNK = 65536
ENTRY = re.compile(r"^(\d{1,5})=([A-Za-z0-9][A-Za-z0-9._-]{0,252}):(\d{1,5})$")
CALLER = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*--[a-z0-9]+(-[a-z0-9]+)*$")
KEY_FILE = "/run/secrets/oap_gateway_key"
RELAY_ENTRY = 1


def say(text):
    print("gateway: " + text, file=sys.stderr, flush=True)


def forwards(text):
    """The list, as [(listen, (host, port))], or ValueError saying why it is not the fixed list."""
    parts = (text or "").split()
    if len(parts) != 4:
        raise ValueError("the list has %d entries, and a gateway carries exactly four" % len(parts))
    out = []
    for i, part in enumerate(parts):
        m = ENTRY.match(part)
        if not m:
            raise ValueError("%r is not LISTEN=HOST:PORT" % part)
        listen, host, port = int(m.group(1)), m.group(2), int(m.group(3))
        if not (0 < port < 65536 and 0 < listen < 65536):
            raise ValueError("%r names a port outside 1 to 65535" % part)
        if i < 3 and listen != FIXED[i]:
            raise ValueError("entry %d listens on %d, and the unit reaches the API, the relay and its application at %s" % (
                i + 1, listen, ", ".join(map(str, FIXED))))
        if i == 3 and (listen in FIXED or listen != port):
            raise ValueError("the unit's own entry listens on the unit's port, %d, which is none of %s" % (port, FIXED))
        out.append((listen, (host, port)))
    return out


def signer():
    """The function that makes the relay line, or ValueError saying why the gateway has no key or no caller."""
    caller = os.environ.get("OAP_GATEWAY_CALLER") or ""
    if not CALLER.match(caller):
        raise ValueError("OAP_GATEWAY_CALLER names no unit (<app>--<unit>), so the relay could not know which unit calls")
    path = os.environ.get("OAP_GATEWAY_KEY_FILE") or KEY_FILE
    try:
        with open(path, "rb") as fh:
            key = fh.read().strip()
    except OSError:
        raise ValueError("the unit's gateway key (%s) cannot be read" % path)
    if len(key) < 32:
        raise ValueError("the unit's gateway key is too short")

    def line():
        at, nonce = str(int(time.time())), os.urandom(16).hex()
        mac = hmac.new(key, b"oap gateway\0" + caller.encode() + b"\0" + at.encode() + b"\0" + nonce.encode(), hashlib.sha256).hexdigest()
        return ("UNIT-GATEWAY 1 %s %s %s %s\r\n" % (caller, at, nonce, mac)).encode("ascii")
    return line


def pump(src, dst):
    try:
        while True:
            data = src.recv(CHUNK)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()


def one(client, target, sign):
    first = b""
    if sign is not None:            # the relay entry: the signed line, then the unit's first bytes
        try:
            client.settimeout(30)
            first = client.recv(CHUNK)
            client.settimeout(None)
        except OSError:
            first = b""
        if not first:
            client.close()
            return
    try:
        upstream = socket.create_connection(target, timeout=10)
        upstream.settimeout(None)
        if sign is not None:
            upstream.sendall(sign() + first)
    except OSError as e:
        say("could not reach %s:%d: %s" % (target[0], target[1], e))
        client.close()
        return
    threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
    threading.Thread(target=pump, args=(upstream, client), daemon=True).start()


def carry(listener, target, sign=None):
    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=one, args=(client, target, sign), daemon=True).start()


def listen(port, host="0.0.0.0"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(64)
    return s


def health():
    try:
        listed = forwards(os.environ.get("OAP_GATEWAY_FORWARD"))
        signer()
    except ValueError:
        return 1
    host = os.environ.get("OAP_GATEWAY_LISTEN", "0.0.0.0")
    for port, _target in listed:
        try:
            socket.create_connection(("127.0.0.1" if host == "0.0.0.0" else host, port), timeout=2).close()
        except OSError:
            return 1
    return 0


def main():
    if sys.argv[1:] == ["health"]:
        return health()
    try:
        listed = forwards(os.environ.get("OAP_GATEWAY_FORWARD"))
        sign = signer()
    except ValueError as e:
        say("refused: %s" % e)
        return 2
    host = os.environ.get("OAP_GATEWAY_LISTEN", "0.0.0.0")
    for i, (port, target) in enumerate(listed):
        threading.Thread(target=carry, args=(listen(port, host), target, sign if i == RELAY_ENTRY else None), daemon=True).start()
        say("%d -> %s:%d" % (port, target[0], target[1]))
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda _s, _f: stop.set())
    stop.wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
