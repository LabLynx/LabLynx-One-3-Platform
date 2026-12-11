# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Work list D.4290 (6.2): Providers offers only the first-sign-ins acts the rule allows (#103 R94).

The Platform refuses to un-name the provider named for first sign-ins while any provider is enabled
(oap/people/config.py _apply_first_sign_in); the named one is changed by naming another enabled provider. Before
D.4290 the screen offered "Stop using for first sign-ins" on the named provider whatever the others were, and every
press was refused. admin/js/firstsignin.js decides each row's control, proved here in node; the screen is read to
prove it uses it, and no longer decides on first_sign_in alone."""
import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ADMIN = os.path.join(ROOT, "admin", "js")
if not os.path.isdir(ADMIN):                      # the published Platform keeps admin/ beside oap/
    ADMIN = os.path.join(ROOT, "..", "admin", "js")

A = {"id": 1, "name": "A", "enabled": 1, "first_sign_in": 1}
B = {"id": 2, "name": "B", "enabled": 1, "first_sign_in": 0}
C = {"id": 3, "name": "C", "enabled": 0, "first_sign_in": 0}
A_OFF = dict(A, enabled=0)
CASES = [
    # (row, rows, control)
    (A, [A, B, C], None),          # named and others enabled: name another instead (the rule refuses un-naming)
    (A, [A], None),                # named and itself enabled: still refused while any provider is enabled
    (B, [A, B, C], "use"),         # an enabled, unnamed provider may take first sign-ins
    (C, [A, B, C], None),          # a disabled one may not
    (A_OFF, [A_OFF, C], "stop"),   # nothing enabled: un-naming is allowed
]


def _src(name):
    with open(os.path.join(ADMIN, name), encoding="utf-8") as fh:
        return fh.read()


@pytest.mark.skipif(shutil.which("node") is None, reason="node is needed to run the module")
def test_each_row_offers_only_what_the_rule_allows():
    path = os.path.join(ADMIN, "firstsignin.js")
    assert os.path.exists(path), "admin/js/firstsignin.js is missing"
    js = ("import(%s).then((m) => { console.log(JSON.stringify(%s.map(([p, rows]) => m.firstAction(p, rows)))); })"
          % (json.dumps("file://" + os.path.abspath(path)), json.dumps([[p, rows] for p, rows, _ in CASES])))
    out = subprocess.run(["node", "--input-type=module", "-e", js], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == [want for _, _, want in CASES]


def test_the_providers_screen_uses_it():
    src = _src("providers.js")
    assert re.search(r"import \{ firstAction(, \w+)* \} from './firstsignin\.js';", src)
    assert "firstAction(p, rows) === 'stop'" in src and "firstAction(p, rows) === 'use'" in src
    assert "p.first_sign_in\n          ? rowButton('Stop using" not in src     # the old, rule-blind choice
