# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#110 R24 (1), (2) (work list D.4527): Sign-in providers shows which enabled provider is named for first sign-ins and
what that means, and BEFORE the named provider is turned off or removed it warns who could not sign in: with two or
more providers staying enabled it requires one of them to be chosen, sent in the same request (first_sign_in_to); with
just one staying enabled it says that one will be named. The Platform's half (both changes or neither, and the refusal)
is proved by the binding tests; this proves the screen's half.

admin/js/firstsignin.js decides the warning (leaving), proved here in node; providers.js is read to prove both ways of
turning the named provider off (Remove, and Edit with Enabled cleared) ask it first and send the choice."""
import json
import os
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ADMIN = os.path.join(ROOT, "admin", "js")
if not os.path.isdir(ADMIN):                      # the published Platform keeps admin/ beside oap/
    ADMIN = os.path.join(ROOT, "..", "admin", "js")

A = {"id": 1, "name": "Alpha", "enabled": 1, "first_sign_in": 1}
B = {"id": 2, "name": "Beta", "enabled": 1, "first_sign_in": 0}
C = {"id": 3, "name": "Gamma", "enabled": 1, "first_sign_in": 0}
D = {"id": 4, "name": "Delta", "enabled": 0, "first_sign_in": 0}


def _src(name):
    with open(os.path.join(ADMIN, name), encoding="utf-8") as fh:
        return fh.read()


def _leaving(cases):
    path = os.path.join(ADMIN, "firstsignin.js")
    js = ("import(%s).then((m) => { console.log(JSON.stringify(%s.map(([p, rows]) => m.leaving(p, rows)))); })"
          % (json.dumps("file://" + os.path.abspath(path)), json.dumps(cases)))
    out = subprocess.run(["node", "--input-type=module", "-e", js], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@pytest.mark.skipif(shutil.which("node") is None, reason="node is needed to run the module")
def test_the_warning_says_who_could_not_sign_in_and_what_happens():
    two, one, unnamed, alone = _leaving([[A, [A, B, C, D]], [A, [A, B, D]], [B, [A, B, C]], [A, [A, D]]])
    # two or more stay enabled: warn, and a choice among exactly those, none picked for the person
    assert "Alpha" in two["text"] and "has not signed in yet" in two["text"] and "Choose" in two["text"]
    assert two["choose"] == [[2, "Beta"], [3, "Gamma"]] and two["to"] is None
    # one stays enabled: warn, and say that one will be named; it is sent
    assert "Beta will be named for first sign-ins" in one["text"] and one["choose"] == [] and one["to"] == 2
    # a provider that is not named: nothing to warn about
    assert unnamed is None
    # the named one is the only enabled provider: no choice to make (the Platform refuses removing the last one)
    assert alone is not None and alone["choose"] == [] and alone["to"] is None


def test_remove_and_disable_both_ask_first_and_send_the_choice():
    src = _src("providers.js")
    assert "import { firstAction, leaving } from './firstsignin.js';" in src
    start = src.index("async function successor(")
    ask = src[start:src.index("async function load()", start)]
    assert "leaving(p, rows)" in ask and "choose:" in ask           # the one place the warning is put to the person
    remove = src[src.index("async function remove(p)"):src.index("function open(p)")]
    assert "await successor(p," in remove and "first_sign_in_to" in remove
    form = src[src.index("function open(p)"):]
    assert "await successor(p," in form and "send.first_sign_in_to" in form
    assert form.index("send.enabled === 0") < form.index("await successor(p,") < form.index("await call('PATCH'")


def test_the_confirm_dialog_can_require_a_choice():
    ui = _src("ui.js")
    assert "choose" in ui[ui.index("export function confirm("):ui.index("export function holdWrites(")]
