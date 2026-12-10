# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""ASVS V1.2.2 (6.2, work list D.4196): LabLynx OAP Admin builds every API address that holds a value with at`...`, which
encodes each value as one path part, so an id or a name can't add a path step, a query or a fragment.

The review found record addresses neither encoded nor checked in a browser path (security-findings.md section 8A). The
module's at() is run in node; every screen is read so that no call's path holds a value outside at`...`; and a planted
copy without the tag, or an at() that doesn't encode, is caught."""
import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ADMIN = os.path.join(ROOT, "admin", "js")
if not os.path.isdir(ADMIN):
    ADMIN = os.path.join(ROOT, "..", "admin", "js")

# a call whose second argument is a template literal: call('GET', `...`), with or without the at tag
CALL = re.compile(r"call\(\s*'[A-Z]+',\s*(at)?`([^`]*)`")


def untagged(src):
    """Template paths given to call() that hold a value before any '?' and are not written at`...`."""
    return [m.group(0) for m in CALL.finditer(src) if not m.group(1) and "${" in m.group(2).split("?")[0]]


def _screens():
    for n in sorted(os.listdir(ADMIN)):
        if n.endswith(".js") and n != "api.js":
            with open(os.path.join(ADMIN, n), encoding="utf-8") as fh:
                yield n, fh.read()


def _at(values_js):
    js = ("import(%s).then((m) => { const v = %s; console.log(JSON.stringify(v.map((x) => m.at`/teams/${x}/archive`))); })"
          % (json.dumps("file://" + os.path.abspath(os.path.join(ADMIN, "api.js"))), values_js))
    out = subprocess.run(["node", "--input-type=module", "-e", js], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@pytest.mark.skipif(shutil.which("node") is None, reason="node is needed to run the module")
def test_at_encodes_each_value_as_one_path_part():
    got = _at('[7, "a/../../users", "x?admin=1", "y#z", "ünï code"]')
    assert got == ["/teams/7/archive", "/teams/a%2F..%2F..%2Fusers/archive", "/teams/x%3Fadmin%3D1/archive",
                   "/teams/y%23z/archive", "/teams/%C3%BCn%C3%AF%20code/archive"]


def test_no_screen_puts_a_value_in_a_path_outside_at():
    found = {n: untagged(src) for n, src in _screens()}
    assert not any(found.values()), found
    assert sum(len(CALL.findall(src)) for _, src in _screens()) > 20      # the scan really reads the calls


def test_no_value_is_encoded_twice():
    # at`` encodes each value itself; encodeURIComponent inside it would send %25-escaped text (a session handle's
    # address once did exactly that when at`` was first applied)
    twice = {n: re.findall(r"at`[^`]*encodeURIComponent[^`]*`", src) for n, src in _screens()}
    assert not any(twice.values()), twice


def test_the_scan_catches_a_planted_untagged_path():
    for n, src in _screens():
        if "at`" in src:
            planted = src.replace("at`", "`", 1)
            assert untagged(planted), "removing one at tag from %s went unseen" % n
            return
    pytest.fail("no screen uses at`")


@pytest.mark.skipif(shutil.which("node") is None, reason="node is needed to run the module")
def test_an_at_that_does_not_encode_is_caught(tmp_path):
    with open(os.path.join(ADMIN, "api.js"), encoding="utf-8") as fh:
        src = fh.read()
    broken = src.replace("encodeURIComponent(String(values[i]))", "String(values[i])")
    assert broken != src
    p = tmp_path / "api.js"
    p.write_text(broken, encoding="utf-8")
    js = ("import(%s).then((m) => { console.log(m.at`/teams/${'a/../b'}`); })" % json.dumps("file://" + str(p)))
    out = subprocess.run(["node", "--input-type=module", "-e", js], capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == "/teams/a/../b"          # the planted fault shows, so the first test would fail on it
