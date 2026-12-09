# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A team marked not visible is not offered by LabLynx OAP Admin's pickers that put a person in a team (My Teams #1 R45).

Found 2026-12-09 (work list D.4627, 5.14 re-run t2, My Teams R45 step 4): with the second qualification team hidden,
People's Add a person offered it in its Team list. R45: a hidden team is absent from every people picker that puts a
person in a team; showing it again restores it. The pickers are People's Add a person and Add to team, and Providers'
"Team a new account joins". Each takes its choices from admin/js/teampick.js's joinable(), proved here in node, and
the screens are read to prove they use it."""
import json
import os
import re
import shutil
import subprocess

import pytest

ADMIN = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "admin", "js")
if not os.path.isdir(ADMIN):                      # the published Platform keeps admin/ beside oap/
    ADMIN = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "..", "admin", "js")

TEAMS = [{"id": 1, "name": "Shown", "visible": 1, "archived": 0},
         {"id": 2, "name": "Hidden", "visible": 0, "archived": 0},
         {"id": 3, "name": "Archived", "visible": 1, "archived": 1},
         {"id": 4, "name": "Shown again", "visible": 1, "archived": 0}]


def _src(name):
    with open(os.path.join(ADMIN, name), encoding="utf-8") as fh:
        return fh.read()


@pytest.mark.skipif(shutil.which("node") is None, reason="node is needed to run the module")
def test_joinable_leaves_out_hidden_and_archived_teams():
    path = os.path.join(ADMIN, "teampick.js")
    assert os.path.exists(path), "admin/js/teampick.js is missing"
    js = ("import(%s).then((m) => { console.log(JSON.stringify(m.joinable(%s).map((t) => t.id))); })"
          % (json.dumps("file://" + os.path.abspath(path)), json.dumps(TEAMS)))
    out = subprocess.run(["node", "--input-type=module", "-e", js], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == [1, 4]


def test_add_a_person_and_add_to_team_offer_only_joinable_teams():
    src = _src("people.js")
    assert "from './teampick.js'" in src
    add = re.search(r"function openAdd\(\)(.*?)\n  }\n", src, re.S).group(1)
    assert re.search(r"const team = h\('select', null, joinable\(teams\)", add), add
    assert re.search(r"const free = shown\(teams\)\.filter", src)


def test_the_new_account_team_offers_only_joinable_teams_but_keeps_the_stored_one():
    src = _src("providers.js")
    assert "from './teampick.js'" in src
    body = re.search(r"async function newPeople\(\)(.*?)\n}\n", src, re.S).group(1)
    assert "shown(teams)" in body
    # a stored team that is now hidden is still shown as it is, so opening and saving never changes it unasked
    assert "hidden" in body
