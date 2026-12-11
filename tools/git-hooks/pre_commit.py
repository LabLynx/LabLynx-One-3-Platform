#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The pre-commit check for this repository: refuse a commit that ADDS a source file without this repository's
copyright header, then run `gitleaks protect --staged` on what is being committed.

Install it once in each clone (every worktree of the clone shares the clone's hooks folder):

    cp tools/git-hooks/pre_commit.py "$(git rev-parse --git-common-dir)/hooks/pre-commit" && chmod +x "$(git rev-parse --git-common-dir)/hooks/pre-commit"

The header this repository needs: "SPDX-License-Identifier: AGPL-3.0-only" (CC-BY-4.0 for .md) and "Copyright (c) 2026 LabLynx, Inc." in the first 400 characters
A file another party wrote (it names another copyright holder or license, or says it is third-party or generated) is
let through unchanged: putting a LabLynx line on it would be a false statement. Files already in the repository are
not checked again; only files this commit adds or copies in.
"""
import os
import re
import shutil
import subprocess
import sys

KIND = "platform"                      # "proprietary" or "platform"
SOURCE_EXT = (".py", ".sql", ".toml", ".service", ".slice", ".conf", ".example", ".md", ".txt", ".sh", ".js", ".css", ".html")
SKIP_UNDER = ("LICENSE",)
SKIP_ANYWHERE = ("/node_modules/", "/dist/", "/__pycache__/", "/.venv/")
GITLEAKS_CONFIG = ".gitleaks.toml"            # path in the repository, used when present

RESERVED = "All rights " + "reserved"
PROPRIETARY = re.compile(r"Copyright \(c\) 20\d\d LabLynx, Inc\. " + RESERVED + r"\.")
PLATFORM_COPY = "Copyright (c) 2026 LabLynx, Inc."
SPDX = "SPDX-License-Identifier: AGPL-3.0-only"
SPDX_DOCS = "SPDX-License-Identifier: CC-BY-4.0"
OTHER_PARTY = re.compile(r"(?i)(third-party code|^\W*VENDORED\b|^\W*GENERATED\b|@license\b|"
                         r"\bcopyright\b|\(c\)\s*(19|20)\d\d|SPDX-License-Identifier|"
                         r"\b(MIT|BSD|Apache|L?GPL|MPL|ISC)\b[^\n]{0,20}\blicen[cs]e\b|\u00a9)")


def git(*args):
    return subprocess.run(["git"] + list(args), capture_output=True, check=True).stdout


def wants_header(path):
    if path in SKIP_UNDER or any(path.startswith(p) for p in SKIP_UNDER if p.endswith("/")):
        return False
    if any(s in "/" + path for s in SKIP_ANYWHERE):
        return False
    return path.endswith(SOURCE_EXT) or (KIND == "platform" and os.path.basename(path) == ".gitignore")


def other_party(head):
    """True when the file's opening lines name someone else's copyright or license, or mark it third-party/generated."""
    for line in head.splitlines()[:30]:
        if SPDX in line or SPDX_DOCS in line:
            continue
        if OTHER_PARTY.search(line) and "LabLynx" not in line:
            return True
    return False


def problem(path, text):
    head = text[:2000]
    if KIND == "platform":
        if RESERVED in text:
            return "a Platform file carries a proprietary '%s' line" % RESERVED
        first = text[:400]
        spdx = (SPDX, SPDX_DOCS) if path.endswith(".md") else (SPDX,)
        if any(s in first for s in spdx) and PLATFORM_COPY in first:
            return None
    else:
        if PROPRIETARY.search("\n".join(head.splitlines()[:30])):
            return None
    if other_party(head):
        return None
    return "no header"


def main():
    names = [n for n in git("diff", "--cached", "--name-only", "--diff-filter=AC", "-z").decode().split("\0") if n]
    bad = []
    for n in names:
        if not wants_header(n):
            continue
        try:
            text = git("show", ":" + n).decode("utf-8", errors="replace")
        except subprocess.CalledProcessError:
            continue
        why = problem(n, text)
        if why:
            bad.append((n, why))
    if bad:
        print("pre-commit: refused. These new files need the header:\n  %s\n" % "'SPDX-License-Identifier: AGPL-3.0-only' (CC-BY-4.0 for .md) and 'Copyright (c) 2026 LabLynx, Inc.' in the first 400 characters", file=sys.stderr)
        for n, why in bad:
            print("  - %s (%s)" % (n, why), file=sys.stderr)
        return 1
    if not shutil.which("gitleaks"):
        print("pre-commit: refused. gitleaks is not installed, so the secret scan cannot run.", file=sys.stderr)
        return 1
    cmd = ["gitleaks", "protect", "--staged", "--no-banner", "--redact"]
    top = git("rev-parse", "--show-toplevel").decode().strip()
    if GITLEAKS_CONFIG and os.path.isfile(os.path.join(top, GITLEAKS_CONFIG)):
        cmd += ["--config", os.path.join(top, GITLEAKS_CONFIG)]
    r = subprocess.run(cmd, cwd=top)
    if r.returncode:
        print("pre-commit: refused. gitleaks found a possible secret in the staged changes (above).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
