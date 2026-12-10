#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads files in a folder only)
"""The release check for the process settings no release installation may carry (#103 R98, R65 (11)).

    required_settings_check.py FOLDER [FOLDER ...]

Reads every file under each folder (a release package, a staged image context, a stack file, a template, an env file)
and exits 1, naming the file and line, when one turns on OAP_ACT_WRITES_ON_LIVE_SESSION or sets OAP_RATE_BURST or
OAP_RATE_SUSTAINED to 0 (which turns the request limits off), turns OAP_SESSION_COOKIE_HOST_PREFIX off (3.0.2 F-019), or
gives the application a site-wide key
(OAP_SITE_KEY or OCC_SITE_KEY set to anything). A release installation refuses to start with any of the first three
(oap/settings.py); this check stops all four before they are shipped. A shipped file never carries a site-wide key for the
application: #103 R97 (1) gives LabLynx no standing access to hosted records (HIPAA review H-20, release step 5.12)."""
import os
import re
import sys

ON = re.compile(r"""OAP_ACT_WRITES_ON_LIVE_SESSION["']?\s*[=:]\s*["']?(1|true|yes|on)\b""", re.I)
SITE_KEY = re.compile(r"""\b(OAP|OCC)_SITE_KEY["']?\s*[=:]\s*["']?[A-Za-z0-9_$\-{]""")
OFF = re.compile(r"""OAP_RATE_(BURST|SUSTAINED)["']?\s*[=:]\s*["']?0["']?\s*$""")
PLAIN = re.compile(r"""OAP_SESSION_COOKIE_HOST_PREFIX["']?\s*(=\s*["']?(0|false|no|off)?["']?|:\s*(["']?(0|false|no|off)["']?|""|''))"""
                   r"""\s*$""", re.I)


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
                            if SITE_KEY.search(line):
                                found.append((path, i, "gives the application a site-wide key (OAP_SITE_KEY)"))
                            if OFF.search(line):
                                found.append((path, i, "turns the request limits off"))
                            if PLAIN.search(line):
                                found.append((path, i, "turns the __Host- cookie names off (3.0.2 F-019)"))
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
