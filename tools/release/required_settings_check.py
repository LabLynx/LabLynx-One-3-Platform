#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads files in a folder only)
"""The release check for the process settings no release installation may carry (#103 R98, R65 (11)).

    required_settings_check.py FOLDER [FOLDER ...]

Reads every file under each folder (a release package, a staged image context, a stack file, a template, an env file)
and exits 1, naming the file and line, when one turns on OAP_ACT_WRITES_ON_LIVE_SESSION or sets OAP_RATE_BURST or
OAP_RATE_SUSTAINED to 0 (which turns the request limits off). A release installation refuses to start with either
(oap/settings.py); this check stops them before they are shipped."""
import os
import re
import sys

ON = re.compile(r"""OAP_ACT_WRITES_ON_LIVE_SESSION["']?\s*[=:]\s*["']?(1|true|yes|on)\b""", re.I)
OFF = re.compile(r"""OAP_RATE_(BURST|SUSTAINED)["']?\s*[=:]\s*["']?0["']?\s*$""")


def scan(folders):
    found = []
    for top in folders:
        for dirpath, _dirs, names in os.walk(top):
            for n in names:
                path = os.path.join(dirpath, n)
                try:
                    with open(path, encoding="utf-8") as fh:
                        for i, line in enumerate(fh, 1):
                            line = line.strip()
                            if line.startswith("#"):
                                continue
                            if ON.search(line):
                                found.append((path, i, "turns on OAP_ACT_WRITES_ON_LIVE_SESSION"))
                            if OFF.search(line):
                                found.append((path, i, "turns the request limits off"))
                except (UnicodeDecodeError, OSError):
                    continue
    return found


def main(argv=None):
    folders = (argv if argv is not None else sys.argv[1:])
    if not folders:
        print(__doc__)
        return 2
    found = scan(folders)
    for path, i, why in found:
        print("REFUSED %s:%d %s (R98)" % (path, i, why))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
