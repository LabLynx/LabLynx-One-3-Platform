#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads a release tree's files, or a git tag's tree; no database, network, image engine or server)
"""Every deploy file the Host and its install name is in the release package (#142 line 8.6f).

    python3 tools/release/deploy_files_check.py [TREE]          a release tree (default: this checkout)
    python3 tools/release/deploy_files_check.py --ref TAG       a tag's or branch's tree, read from git

The 3.0.3-rc3 Platform release had no deploy/oap-app-step@.service, though its own Host code starts it
(host/oap_host/commands.py), its permission rule names it (deploy/50-oap-host.rules) and its unit test reads it; it had
no host.json sample either (found by the own-server install, line 8.6a). This check reads, in the tree it is given:
  * the Host's code (host/oap_host/*.py),
  * the permission rules (deploy/*.rules),
  * the unit files (deploy/*.service, *.slice, *.timer, *.socket) and the port limit (deploy/*.nft),
  * the root steps the units run (deploy/*.py),
and lists every deploy file they name: a systemd unit (a template for oap-x@<anything>.service, both spellings of a rule's
oap-x(-node)?@), a file installed from deploy/ (/usr/local/lib/oap/, /etc/systemd/system/, /etc/polkit-1/rules.d/), a
literal deploy/<file>, and the server's own settings (host.json, oap-web.json), which the release carries as a sample,
deploy/<name>.sample. It fails, naming each missing file and who names it, unless that file is in NOT_SHIPPED with its
reason. Prints the full list either way. Exit 0 only when nothing is missing. oap_release_check.py refuses the release
on any finding."""
import glob
import os
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

SOURCES = ("host/oap_host/*.py", "deploy/*.rules", "deploy/*.service", "deploy/*.slice", "deploy/*.timer",
           "deploy/*.socket", "deploy/*.nft", "deploy/*.py")
# A server's own settings: the release carries a sample, deploy/<name>.sample, which the install copies and fills in.
SETTINGS = {"host.json": "deploy/host.json.sample", "oap-web.json": "deploy/oap-web.json.sample"}
# Named, and deliberately not in the release, each with its reason. Anything else named and missing fails.
NOT_SHIPPED = {
    "deploy/oap-api.service": "the platform run by the service manager on the Host's own server, which the Host then "
                              "updates itself: the demo server's own arrangement (50-oap-host.rules: its rules are a "
                              "separate file, installed only there); a release install runs the platform its own way",
    "deploy/oap-platform-step@.service": "the platform's own update step in that same arrangement; started only when "
                                         "host.json names read_only or db_* commands, which the release sample does not",
    "deploy/oap.slice": "the platform's slice in that same arrangement; oapapps.slice names it only to explain its own name",
    "deploy/oap-apps.slice": "named only as the old name that oapapps.slice replaced",
}

UNIT = re.compile(r"\b(oap[a-z0-9-]*?)(\((-[a-z0-9-]+)\)\?)?(@[^\s\"'<>()]*)?\.(service|slice|timer|socket)\b")
RULE_TEMPLATE = re.compile(r"\b(oap[a-z0-9-]*?)(\((-[a-z0-9-]+)\)\?)?@")
INSTALLED = re.compile(r"(?:^|[\s\"'=(/])/?(?:usr/local/lib/oap|etc/systemd/system|etc/polkit-1/rules\.d)/([A-Za-z0-9_.@-]+)")
LITERAL = re.compile(r"(?<![A-Za-z0-9_.-])deploy/([A-Za-z0-9_.@-]+[A-Za-z0-9])")
BARE = re.compile(r"(?<![A-Za-z0-9_./-])((?:[0-9]{2}-)?oap[a-z0-9-]*\.(?:py|nft|rules))\b")
SETTING = re.compile(r"(?<![A-Za-z0-9_.-])(host\.json|oap-web\.json)\b")


def _units(text):
    out = set()
    for m in UNIT.finditer(text):
        base, extra, at, kind = m.group(1), m.group(3), m.group(4), m.group(5)
        for name in ([base, base + extra] if extra else [base]):
            out.add("%s%s.%s" % (name, "@" if at else "", kind))
    for m in RULE_TEMPLATE.finditer(text):           # a rule's pattern: /^oap-unit(-node)?@.../ names both templates
        base, extra = m.group(1), m.group(3)
        for name in ([base, base + extra] if extra else [base]):
            out.add("%s@.service" % name)
    return out


def named(tree):
    """{deploy path: sorted list of the files that name it}"""
    found = {}
    for pattern in SOURCES:
        for path in sorted(glob.glob(os.path.join(tree, pattern))):
            rel = os.path.relpath(path, tree)
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            names = {"deploy/" + u for u in _units(text)}
            names |= {"deploy/" + m for m in INSTALLED.findall(text)}
            names |= {"deploy/" + m for m in LITERAL.findall(text)}
            names |= {"deploy/" + m for m in BARE.findall(text)}
            for name in list(names):
                base = os.path.basename(name)
                if base in SETTINGS:                     # /usr/local/lib/oap/oap-web.json is a setting, not a file
                    names.discard(name)
            names |= {SETTINGS[m] for m in SETTING.findall(text)}
            for name in names:
                if name != rel:
                    found.setdefault(name, set()).add(rel)
    return {k: sorted(v) for k, v in found.items()}


def missing(tree):
    return {name: who for name, who in named(tree).items()
            if name not in NOT_SHIPPED and not os.path.isfile(os.path.join(tree, name))}


def refusals(tree=REPO):
    return ["%s is not in the release, yet %s name%s it" % (name, ", ".join(who), "s" if len(who) == 1 else "")
            for name, who in sorted(missing(tree).items())]


def tree_of_ref(ref, repo=REPO):
    """The ref's tree, unpacked into a new temporary folder (the caller removes it)."""
    out = tempfile.mkdtemp(prefix="deploy-files-check-")
    archive = subprocess.run(["git", "-C", repo, "archive", "--format=tar", ref], capture_output=True, check=True).stdout
    tar_path = os.path.join(out, ".tree.tar")
    with open(tar_path, "wb") as fh:
        fh.write(archive)
    with tarfile.open(tar_path) as tar:
        tar.extractall(out, filter="data")
    os.remove(tar_path)
    return out


def main(argv):
    import shutil
    temp = None
    if argv[:1] == ["--ref"]:
        tree = temp = tree_of_ref(argv[1])
        label = argv[1]
    else:
        tree = argv[0] if argv else REPO
        label = tree
    try:
        listed, gone = named(tree), missing(tree)
        print("deploy files named in %s (%d):" % (label, len(listed)))
        for name in sorted(listed):
            state = "NOT SHIPPED (reason on record)" if name in NOT_SHIPPED else ("MISSING" if name in gone else "present")
            print("  %-36s %-30s named by %s" % (name, state, ", ".join(listed[name])))
        for line in refusals(tree):
            print("REFUSED: " + line)
        print("%s: %d named, %d missing" % ("FAIL" if gone else "PASS", len(listed), len(gone)))
        return 1 if gone else 0
    finally:
        if temp:
            shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
