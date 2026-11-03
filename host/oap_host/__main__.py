# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The command line of LabLynx OAP Host.

    python -m oap_host keygen --publisher NAME --private P --public Q
    python -m oap_host seal --key P --source DIR --out FILE
    python -m oap_host [--root ROOT] steps | verify FILE | status
    python -m oap_host [--root ROOT] run-once | resume | serve
    python -m oap_host [--root ROOT] restore --preview | --confirm TOKEN [--by NAME]
    python -m oap_host [--root ROOT] rollback FILE --preview | --confirm TOKEN --by NAME
    python -m oap_host [--root ROOT] self-update FILE [--by NAME]

ROOT, default /, is prepended to every path the Host uses, so a whole server can be stood in by a folder.
oap/host/README.md says what each command is for. Commands that change something take the Host's one
lock, so the service and a person at the server never work at once.
"""
import argparse
import fcntl
import json
import os
import signal
import sys
import time

from . import __version__
from . import package as pkg
from .host import PROCEDURES, Host
from .package import Refused

POLL_SECONDS = 30


def lock(host):
    fd = os.open(host.path("var/lib/oap-host/lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def serve(root):
    """The service: one pass, then a wait, until told to stop. The lock is held only during a pass."""
    signal.signal(signal.SIGTERM, lambda *_a: sys.exit(0))
    while True:
        host = Host(root)
        fd = lock(host)
        try:
            host = Host(root)           # what the last holder left, not what was on disk before the wait
            host.once()
        except Exception as e:  # noqa: BLE001 - one bad pass must not end the service; the next one retries
            print("a pass stopped: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        finally:
            os.close(fd)
        time.sleep(float(host.conf.get("poll_seconds") or POLL_SECONDS))


def parser():
    ap = argparse.ArgumentParser(prog="oap_host", description="LabLynx OAP Host %s" % __version__)
    ap.add_argument("--root", default="/")
    sub = ap.add_subparsers(dest="command", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--publisher", required=True)
    k.add_argument("--private", required=True)
    k.add_argument("--public", required=True)
    s = sub.add_parser("seal")
    s.add_argument("--key", required=True)
    s.add_argument("--source", required=True)
    s.add_argument("--out", required=True)
    sub.add_parser("steps")
    v = sub.add_parser("verify")
    v.add_argument("file")
    for name in ("run-once", "resume", "serve", "status"):
        sub.add_parser(name)
    r = sub.add_parser("restore")
    r.add_argument("--preview", action="store_true")
    r.add_argument("--confirm")
    r.add_argument("--by", default="")
    b = sub.add_parser("rollback")
    b.add_argument("file")
    b.add_argument("--preview", action="store_true")
    b.add_argument("--confirm")
    b.add_argument("--by", default="")
    u = sub.add_parser("self-update")
    u.add_argument("file")
    u.add_argument("--by", default="")
    return ap


def person(by):
    return by or os.environ.get("SUDO_USER") or os.environ.get("USER") or "the server's administrator"


def work(a, host):
    """The commands that change something, under the lock."""
    if a.command == "run-once":
        return host.once()
    if a.command == "resume":
        host.resume()
        host.flush()
        return 0
    if a.command == "restore":
        code = host.restore(a.confirm, person(a.by))
    elif a.command == "rollback":
        code = host.rollback(os.path.abspath(a.file), a.confirm, a.by)
    else:
        code = host.self_update(os.path.abspath(a.file), a.by)
    host.flush()
    return code


def main():
    a = parser().parse_args()
    try:
        if a.command == "keygen":
            print(json.dumps(pkg.keygen(a.publisher, a.private, a.public)))
            return 0
        if a.command == "seal":
            m = pkg.seal(a.key, a.source, a.out)
            print("sealed %s %s, %d file(s)" % (m["name"], m["version"], len(m["files"])))
            return 0
        if a.command == "steps":
            print(json.dumps(PROCEDURES))
            return 0
        if a.command == "serve":
            serve(a.root)
        host = Host(a.root)
        if a.command == "verify":
            print(json.dumps(host.verify(a.file)))
            return 0
        if a.command == "status":
            print(json.dumps(host.status()))
            return 0
        if a.command == "restore" and a.preview:
            print(json.dumps(host.preview()))
            return 0
        if a.command == "rollback" and a.preview:
            print(json.dumps(host.rollback_view(a.file)[0]))
            return 0
        fd = lock(host)
        try:
            return work(a, Host(a.root))
        finally:
            os.close(fd)
    except Refused as e:
        print(e.reason)
        return 1


if __name__ == "__main__":
    sys.exit(main())
