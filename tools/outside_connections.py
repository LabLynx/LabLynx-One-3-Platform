#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads this repository's code; no database, network or server)
"""The list of every outside connection the product makes (#103 R110 (4)).

    python3 tools/outside_connections.py --write    write docs/outside-connections.md from oap/connections.py
    python3 tools/outside_connections.py --check    exit 1 when the file differs from the code, or when a module
                                                    that opens a network connection is not in the list
"""
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
FILE = os.path.join(REPO, "docs", "outside-connections.md")
OPENS = re.compile(r"^\s*(import|from)\s+(smtplib|http\.client|urllib\.request|socket|ssl|ftplib|imaplib|poplib)\b", re.M)
# Modules that name one of those but open no outside connection (the local socket of a stand-in, address checks).
NOT_CONNECTIONS = {"oap/db/wait.py": "waits for the local database (R99's rule)",
                   "oap/db/scratch.py": "the local scratch database of the tests and the fresh comparison",
                   "oap/worker/runner.py": "reads this machine's host name only",
                   "oap/packages/own_address.py": "looks up this machine's own addresses; connects to nothing",
                   "oap/settings.py": "builds the database link's TLS context (R99)",
                   "oap/proxies.py": "looks up the trusted proxies' names (OAP_TRUSTED_PROXIES); connects to nothing"}


def modules_that_open():
    out = []
    for root, _d, names in os.walk(os.path.join(REPO, "oap")):
        for n in names:
            if n.endswith(".py"):
                p = os.path.join(root, n)
                with open(p, encoding="utf-8") as fh:
                    if OPENS.search(fh.read()):
                        out.append(os.path.relpath(p, REPO))
    return sorted(out)


def unlisted():
    from oap import connections
    listed = {m for c in connections.CONNECTIONS for m in c["modules"]}
    return [m for m in modules_that_open() if m not in listed and m not in NOT_CONNECTIONS]


def main(argv):
    from oap import connections
    text = connections.listing()
    if "--write" in argv:
        with open(FILE, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("wrote", FILE)
        return 0
    bad = unlisted()
    try:
        with open(FILE, encoding="utf-8") as fh:
            same = fh.read() == text
    except OSError:
        same = False
    if bad:
        print("modules that open a connection and are not in oap/connections.py:", ", ".join(bad))
    if not same:
        print("docs/outside-connections.md differs from the code; run --write")
    return 0 if same and not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
