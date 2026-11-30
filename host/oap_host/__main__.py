# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The command line of LabLynx OAP Host.

    python -m oap_host keygen --publisher NAME --private P --public Q
    python -m oap_host seal --key P --source DIR --out FILE
    python -m oap_host prepare --source DIR --commit SHA --out MANIFEST [--statement FILE]
    python -m oap_host sign --key P --manifest MANIFEST --review REF --build-record REF --out SEAL
    python -m oap_host join --source DIR --manifest MANIFEST --seal SEAL --out FILE
    python -m oap_host [--root ROOT] steps | verify FILE | status | waiting
    python -m oap_host [--root ROOT] store list | store fetch NAME VERSION [--out FILE]
    python -m oap_host [--root ROOT] run-once | resume | serve
    python -m oap_host [--root ROOT] restore --preview | --confirm TOKEN [--by NAME]
    python -m oap_host [--root ROOT] rollback FILE --preview | --confirm TOKEN --by NAME
    python -m oap_host [--root ROOT] self-update FILE [--by NAME]
    python -m oap_host [--root ROOT] forget APP [--by NAME]
    python -m oap_host [--root ROOT] release-unit APP UNIT --preview
    python -m oap_host [--root ROOT] release-unit APP UNIT --backup NAME --confirm TOKEN --by NAME | --as-is --by NAME
    python -m oap_host [--root ROOT] release-app APP --preview
    python -m oap_host [--root ROOT] release-app APP --backup NAME --confirm TOKEN --by NAME | --as-is --by NAME
    python -m oap_host [--root ROOT] check-files [APP]
    python -m oap_host [--root ROOT] reinstall APP --by NAME
    python -m oap_host [--root ROOT] relay [--list FILE] [--port N] [--listen ADDRESS] [--refuse CIDR ...]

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
    first = True                        # the first pass after the Host starts, at a boot or not, starts what should run (task 773)
    while True:
        host = Host(root)
        fd = lock(host)
        try:
            host = Host(root)           # what the last holder left, not what was on disk before the wait
            host.once(revive=first)
            first = False
        except Exception as e:  # noqa: BLE001 - one bad pass must not end the service; the next one retries
            print("a pass stopped: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        finally:
            os.close(fd)
        # With the long-held read the record itself waits, up to long_poll_seconds, so a pause of a second is enough here;
        # one that answered at once, because the API is away, still waits the whole poll.
        held = host.conf.get("long_poll_seconds") and host.state.get("wanted_stamp") and not host.state.get("job")
        time.sleep(1.0 if held else float(host.conf.get("poll_seconds") or POLL_SECONDS))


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
    pr = sub.add_parser("prepare")
    pr.add_argument("--source", required=True)
    pr.add_argument("--commit", required=True)
    pr.add_argument("--out", required=True)
    pr.add_argument("--statement", default=None)
    sg = sub.add_parser("sign")
    sg.add_argument("--key", required=True)
    sg.add_argument("--manifest", required=True)
    sg.add_argument("--review", required=True)
    sg.add_argument("--build-record", required=True)
    sg.add_argument("--out", required=True)
    j = sub.add_parser("join")
    j.add_argument("--source", required=True)
    j.add_argument("--manifest", required=True)
    j.add_argument("--seal", required=True)
    j.add_argument("--out", required=True)
    sub.add_parser("steps")
    v = sub.add_parser("verify")
    v.add_argument("file")
    for name in ("run-once", "resume", "serve", "status", "waiting", "alive"):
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
    f = sub.add_parser("forget", help="clear a removed sample-* test application's highest-version mark")
    f.add_argument("app")
    f.add_argument("--by", default="")
    ru = sub.add_parser("release-unit", help="put back and start again a unit held stopped because its folder could not be put back")
    ru.add_argument("app")
    ru.add_argument("unit")
    ru.add_argument("--preview", action="store_true", help="list the unit's backups, what each would lose, and a token for each")
    ru.add_argument("--backup", default=None, help="the backup to put back, by the name --preview lists")
    ru.add_argument("--confirm", default=None, help="the token --preview gave for that backup")
    ru.add_argument("--by", default="", help="who releases it: the journal and the audit log record it")
    ru.add_argument("--as-is", action="store_true", help="the folder was put back by hand: restore nothing")
    ra = sub.add_parser("release-app", help="put back and start again an application held stopped because its data folder could not be put back")
    ra.add_argument("app")
    ra.add_argument("--preview", action="store_true", help="list the application's backups, what each would lose, and a token for each")
    ra.add_argument("--backup", default=None, help="the backup to put back, by the name --preview lists")
    ra.add_argument("--confirm", default=None, help="the token --preview gave for that backup")
    ra.add_argument("--by", default="", help="who releases it: the journal and the audit log record it")
    ra.add_argument("--as-is", action="store_true", help="the data folder was put back by hand: restore nothing")
    st = sub.add_parser("store", help="LabLynx's private package store: list it, or fetch one version and check its seal here")
    st_sub = st.add_subparsers(dest="store_command", required=True)
    st_sub.add_parser("list", help="every package the store lists, with what this server runs")
    sf = st_sub.add_parser("fetch", help="download one version, check its seal against this server's publisher file, keep it")
    sf.add_argument("name")
    sf.add_argument("version")
    sf.add_argument("--out", default=None, help="also copy the checked package here, for LabLynx OAP Admin's upload")
    cf = sub.add_parser("check-files", help="check installed versions' files against their sealed packages now")
    cf.add_argument("app", nargs="?", default=None, help="one application; every installed one when left out")
    ri = sub.add_parser("reinstall", help="put an installed version back from its sealed package, after its files failed the check")
    ri.add_argument("app")
    ri.add_argument("--by", default="", help="who asks for it: the journal and the audit log record it")
    rl = sub.add_parser("relay",help="the relay for outside addresses: its own account and service, never the Host's")
    rl.add_argument("--list", default=None, help="the relay's list, which the Host writes (default: relay_list in host.json)")
    rl.add_argument("--port", type=int, default=None, help="the port (default: relay_port in host.json)")
    rl.add_argument("--listen", default="127.0.0.1", help="the address it listens on: the loopback, or under Swarm the stack's network")
    rl.add_argument("--refuse", action="append", default=[], help="a network no row ever opens, such as a container network")
    return ap


def relay(a):
    """The relay reads only its list. Its port, list and refused networks come from the command line, which its unit states,
    or from host.json where that can be read."""
    from . import relay as relay_mod
    from .host import RELAY_LIST
    conf = {}
    if a.list is None or a.port is None:
        with open(os.path.join(a.root, "etc/oap-host/host.json"), encoding="utf-8") as fh:
            conf = json.load(fh)
    listed = a.list or os.path.join(a.root, conf.get("relay_list") or RELAY_LIST)
    port = a.port if a.port is not None else conf.get("relay_port")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        print("the relay needs a port: --port, or relay_port in host.json")
        return 1
    refuse = list(a.refuse) + os.environ.get("OAP_RELAY_REFUSE", "").replace(",", " ").split() + list(conf.get("relay_refuse_networks") or [])
    try:
        return relay_mod.main(listed, port, a.listen, refuse)
    except ValueError as e:
        print("the relay's refused networks cannot be read: %s" % e)
        return 1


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
        if a.command == "prepare":
            m = pkg.prepare(a.source, a.commit, a.out, a.statement)
            print("prepared %s %s, %d file(s), from commit %s, fingerprint %s: give %s alone to a key-file signer, or the"
                  " name, version and fingerprint alone to the sealing service (statement in %s)" % (
                      m["name"], m["version"], len(m["files"]), m["source_commit"], pkg.fingerprint(open(a.out, "rb").read()),
                      a.out, a.statement or a.out + ".statement"))
            return 0
        if a.command == "sign":
            m = pkg.sign(a.key, a.manifest, a.review, a.build_record, a.out)
            print("signed %s %s: carry %s back and join it to the code" % (m["name"], m["version"], a.out))
            return 0
        if a.command == "join":
            m = pkg.join(a.source, a.manifest, a.seal, a.out)
            print("joined %s %s, %d file(s), into %s" % (m["name"], m["version"], len(m["files"]), a.out))
            return 0
        if a.command == "steps":
            print(json.dumps(PROCEDURES))
            return 0
        if a.command == "serve":
            serve(a.root)
        if a.command == "relay":
            return relay(a)
        host = Host(a.root)
        if a.command == "verify":
            print(json.dumps(host.verify(a.file)))
            return 0
        if a.command == "status":
            print(json.dumps(host.status()))
            return 0
        if a.command == "store":            # changes nothing that runs: installing stays LabLynx OAP Admin's
            from . import store as store_mod
            if a.store_command == "list":
                print(json.dumps(store_mod.listing(host), indent=1))
                return 0
            fd = lock(host)
            try:
                print(json.dumps(store_mod.fetch(Host(a.root), a.name, a.version, out=a.out and os.path.abspath(a.out))))
            finally:
                os.close(fd)
            return 0
        if a.command == "alive":            # read only: what should be running and is not, for a check after a reboot (task 773)
            down = [what for what, _version, _unit in host.not_running()]
            failing = {app: row for app, row in host.files.status().items() if row.get("ok") is False}
            print(json.dumps({"should_run": len(host.services_here()), "not_running": down, "files_failed": failing}))
            return 1 if down or failing else 0
        if a.command == "waiting":          # under the Swarm driver: what waits for the provisioning service
            print(json.dumps(host.swarm.waiting() if host.swarm is not None else []))
            return 0
        if a.command == "restore" and a.preview:
            print(json.dumps(host.preview()))
            return 0
        if a.command in ("release-unit", "release-app") and a.preview:
            print(json.dumps(host.units.way_back(a.app, getattr(a, "unit", None)), indent=1))
            return 0
        if a.command == "rollback" and a.preview:
            print(json.dumps(host.rollback_view(a.file)[0]))
            return 0
        fd = lock(host)
        try:
            if a.command == "forget":       # under the lock, and the verb itself checks that it is held
                cleared = Host(a.root).forget(a.app, person(a.by), fd)
                print("cleared %s's highest-version mark, %s" % (a.app, cleared) if cleared else "%s has no highest-version mark; nothing cleared" % a.app)
                return 0
            if a.command in ("check-files", "reinstall"):        # each result is reported, so it reaches the audit log
                h = Host(a.root)
                try:
                    if a.command == "reinstall":
                        if not a.by:
                            raise Refused("files", "say who asks for the reinstall with --by NAME")
                        h.files.reinstall(a.app, a.by)
                        print("reinstalled %s from its sealed package; its installed files match it" % a.app)
                        return 0
                    rows = [h.files.check(app, v, sha, "server") for app, v, sha in h.files.installed() if a.app in (None, app)]
                    if a.app and not rows:
                        raise Refused("files", "%s is not installed here" % a.app)
                    if not a.app:
                        h.files.state["_last"] = time.time()
                        h.save()
                finally:
                    h.flush()
                for row in rows:
                    print(row["said"])
                return 0 if all(r["ok"] for r in rows) else 1
            if a.command in ("release-unit", "release-app"):     # each attempt is reported, so its result reaches the audit log at once
                held, unit = Host(a.root), getattr(a, "unit", None)
                try:
                    done = held.release(a.app, unit, a.by, fd, backup=a.backup, confirm=a.confirm, as_is=a.as_is)
                finally:
                    held.flush()
                print("released %s%s; it is running and passed its health check"
                      % ("the unit %s of %s" % (unit, a.app) if unit else "the application %s" % a.app,
                         ", its folder put back from %s" % os.path.basename(done["backup"]) if done["restored"] else ", restoring nothing"))
                return 0
            return work(a, Host(a.root))
        finally:
            os.close(fd)
    except Refused as e:
        print(e.reason)
        return 1


if __name__ == "__main__":
    sys.exit(main())
