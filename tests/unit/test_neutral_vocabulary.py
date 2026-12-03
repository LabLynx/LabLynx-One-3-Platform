# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads this repository's tracked files; no database, network or server)
"""This public repository names no product built on the Platform: the word spelled n-o-t-e-b-o-o-k, in any case, appears in no
tracked file, in its path or in its text. There are no exceptions."""
import os
import subprocess

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORD = "note" + "book"  # built in two pieces so this file does not contain the word itself


def test_no_tracked_file_carries_the_word():
    files = subprocess.run(["git", "ls-files", "-z"], cwd=REPO, check=True, capture_output=True).stdout.split(b"\0")
    found = []
    for raw in filter(None, files):
        name = raw.decode("utf-8", "replace")
        if WORD in name.lower():
            found.append(name + " (path)")
        path = os.path.join(REPO, name)
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        with open(path, "rb") as fh:
            data = fh.read()
        if WORD.encode() in data.lower():
            found.append(name)
    assert not found, "the word appears in: " + ", ".join(found)
