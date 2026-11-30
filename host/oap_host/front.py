# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The web front's answer about the Host's routes, under the Swarm driver: the command web_reload names there.

Under the service driver the Host's web_reload starts a step on the server that checks the route files, writes nginx's
settings and reloads it, and its exit code is the answer. Under the Swarm driver the Host and the web front are
services of their own: the Host writes the route files to a volume the front mounts read-only, and the front's route
loader checks them as one set, loads them only if they are valid and otherwise keeps the last good set. The loader
writes what it did to a status file on a volume the Host mounts read-only:

    {"set": DIGEST, "result": "loaded" | "refused", "why": TEXT, "loaded": DIGEST, "routes": {...}, "at": TIME}

    python -m oap_host.front wait --routes DIR --status FILE [--timeout SECONDS]

waits until that file speaks of the route files the Host has now (DIGEST, set_digest below, which the loader computes
the same way), and exits 0 when they were loaded, 1 with the reason when they were refused or the front did not answer
in time. So the Host's own steps stay as they are: a refusal puts the old route file back and the old version keeps
serving. Nothing here asks the provisioning service for anything.
"""
import argparse
import hashlib
import json
import os
import sys
import time

TIMEOUT = 60.0
POLL = 0.5


def set_digest(routes):
    """SHA-256 over one line "<sha256 of the file>  <name>" per *.json file in the folder, in name order; a file that
    cannot be read counts with an empty hash. The front's route-loader.sh computes the same."""
    try:
        names = sorted(n for n in os.listdir(routes) if n.endswith(".json"))
    except OSError:
        names = []
    lines = []
    for name in names:
        try:
            with open(os.path.join(routes, name), "rb") as fh:
                h = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            h = ""
        lines.append("%s  %s\n" % (h, name))
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def read_status(path):
    try:
        with open(path, encoding="utf-8") as fh:
            said = json.load(fh)
        return said if isinstance(said, dict) else None
    except (OSError, ValueError):
        return None


def last_said(said, want):
    """What the front's status file last said, for a wait that ran out: when, about which set, and what it did. A stale
    time says the loader has stopped; a fresh one about another set says it reads a different folder."""
    return "; its status file last said %s at %s, about set %s (the Host has %s)" % (
        said.get("result") or "nothing", said.get("at") or "an unknown time", str(said.get("set") or "none")[:12], want[:12])


def wait(routes, status, timeout=TIMEOUT, poll=POLL):
    """(exit code, message): 0 when the front loaded the routes the Host has now, 1 otherwise."""
    want = set_digest(routes)
    until = time.monotonic() + timeout
    while True:
        said = read_status(status)
        if said and said.get("set") == want:
            if said.get("result") == "loaded":
                return 0, "the web front loaded the routes"
            return 1, "the web front refused the routes and keeps its last good set: %s" % (said.get("why") or "no reason given")
        if time.monotonic() >= until:
            return 1, "the web front did not answer about these routes within %d seconds%s" % (
                timeout, last_said(said, want) if said else ", and its status file %s cannot be read" % status)
        time.sleep(poll)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m oap_host.front")
    sub = ap.add_subparsers(dest="what", required=True)
    w = sub.add_parser("wait")
    w.add_argument("--routes", required=True)
    w.add_argument("--status", required=True)
    w.add_argument("--timeout", type=float, default=TIMEOUT)
    w.add_argument("--poll", type=float, default=POLL)
    a = ap.parse_args(argv)
    code, message = wait(a.routes, a.status, a.timeout, a.poll)
    print(message, file=sys.stdout if code == 0 else sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
