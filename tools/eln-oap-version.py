#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The LabLynx.One Platform's version: read it, check it, or set it, in its one source. Touches no live system.

    python3 scripts/eln-oap-version.py              prints the Platform version (oap/oap/__init__.py)
    python3 scripts/eln-oap-version.py --check      exit 1 unless oap/pyproject.toml says the same number
    python3 scripts/eln-oap-version.py --set 0.2.0  writes the number to both files (nothing else)

ONE SOURCE. oap/oap/__init__.py's __version__ is the Platform's version. oap/pyproject.toml carries the same number
because Python packaging reads it there; this tool writes both, and --check (and scripts/check_one_oap_r38.py) fails
when they differ. Everything else READS it: the LabLynx.One package build puts "==<version>" in every 3.x package's
requires.oap (scripts/one_package_build.py platform_version(), #114 R33, R41), the Host compares the running Platform
with that rule (oap/host/oap_host/host.py supports()), an install stamps it with its commit (oap/deploy/oap_demo_install.py),
and the Platform qualification set names it (docs/build/validation/oap-qualification). So a Platform release changes
the number here, once, and the 3.0.0 package built afterwards requires exactly that Platform.

A version is N.N.N. --set refuses a number that is not greater than the current one: a Host refuses a Platform update
that is not newer than what runs (host.py platform_update), so a number may never go back.
"""
import argparse
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INIT = os.path.join(REPO, "oap", "oap", "__init__.py")
PYPROJECT = os.path.join(REPO, "oap", "pyproject.toml")
INIT_RE = re.compile(r'^(__version__\s*=\s*")([^"]+)(")', re.M)
PYPROJECT_RE = re.compile(r'^(version\s*=\s*")([^"]+)(")', re.M)
VERSION = re.compile(r"^\d+\.\d+\.\d+$")


def read(path, rx):
    with open(path, encoding="utf-8") as fh:
        m = rx.search(fh.read())
    return m.group(2) if m else None


def current():
    return read(INIT, INIT_RE)


def parts(v):
    return tuple(int(x) for x in v.split("."))


def write(path, rx, version):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    new, n = rx.subn(lambda m: m.group(1) + version + m.group(3), text, count=1)
    if n != 1:
        raise SystemExit("%s holds no version line to change" % os.path.relpath(path, REPO))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(new)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--set", metavar="N.N.N")
    a = ap.parse_args(argv)
    now, py = current(), read(PYPROJECT, PYPROJECT_RE)
    if a.set:
        if not VERSION.match(a.set):
            print("Not set: a Platform version is N.N.N, and %r is not." % a.set)
            return 1
        if now and VERSION.match(now) and parts(a.set) <= parts(now):
            print("Not set: %s is not newer than %s, and a Host refuses a Platform that is not newer than the one running." % (a.set, now))
            return 1
        write(INIT, INIT_RE, a.set)
        write(PYPROJECT, PYPROJECT_RE, a.set)
        print("The Platform version is now %s (was %s), in oap/oap/__init__.py and oap/pyproject.toml." % (a.set, now))
        return 0
    if a.check:
        if now != py or not now or not VERSION.match(now):
            print("FAIL: oap/oap/__init__.py says %s and oap/pyproject.toml says %s; they must be one N.N.N number." % (now, py))
            return 1
        print("ok: the Platform version is %s in both files." % now)
        return 0
    print(now)
    return 0


if __name__ == "__main__":
    sys.exit(main())
