# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server, and the Admin program's own scripts under node (no network)
"""The Admin program's screens for John Jones's decisions on Home 1380 (2026-12-10): work list D.3203 (#110 R30, q731),
D.3204 (#110 R33, q732), D.3205 and D.3206 (#110 R32, q733, q734), D.3213 (#110 R34, q740) and D.3215 (#110 R35, q741).

People: the three rights, each with its published name on the control and generic words on screen; the first two say
which Security setting they go with and link there; the warning before the last active holder's right is removed while
its setting is on (and when the number is unknown); the organization ID, saying what it does; the team owner column and
its button on Show teams, saying it is a label only; the usage report button. Teams: the organization ID. Security: the
warning before a right's setting is turned on while nobody active holds the right. Mail: Email everyone, in the
platform's two steps.

The scripts' functions are run under node from a copy of the real admin/js; the routes they call are called here as the
screens call them, so a value saved through one shows through the other."""
import json
import os
import shutil
import subprocess

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = os.path.join(HERE, "admin", "js")


def _src(name):
    with open(os.path.join(JS, name), encoding="utf-8") as fh:
        return fh.read()


def _node(tmp_path, body):
    d = tmp_path / ("js%d" % len(list(tmp_path.iterdir())))
    shutil.copytree(JS, d)
    (d / "package.json").write_text('{"type": "module"}')
    (d / "run.mjs").write_text(body)
    out = subprocess.run(["node", str(d / "run.mjs")], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


# ------------------------------------------------------------------------------------------------ People: rights
def test_people_offers_the_three_rights_with_their_published_names_and_settings(tmp_path):
    got = _node(tmp_path, """
import { RIGHTS } from './people.js';
console.log(JSON.stringify(RIGHTS));""")
    assert [(r["name"], r["setting"]) for r in got] == [
        ("can_manage_inventory_locations", "inventory_require_edit_rights"),
        ("can_manage_compounds", "compounds_require_edit_rights"),
        ("can_manage_users2teams", None)]
    for r in got:     # generic words on screen (A12): the published name is only on the control
        assert r["name"] not in r["label"] + r["hint"] and "compound" not in (r["label"] + r["hint"]).lower()
    # R30 (1), A32: each of the first two has the same name as its Security setting, and the setting is that one
    settings = _src("settings.js")
    for r in got[:2]:
        assert "{ name: '%s', label: '%s'," % (r["setting"], r["label"]) in settings
        assert "the %s setting on Security" % r["label"] in r["hint"]
    src = _src("people.js")
    assert "h('a', { href: '#security' }, 'Security')" in src
    assert "send[r.name] = boxes[i].checked ? 1 : 0" in src and "name: r.name" in src


def test_the_last_holders_warning_counts_only_active_people_and_warns_when_unknown(tmp_path):
    got = _node(tmp_path, """
import { RIGHTS, otherHolders, lastHolderWarning, isActive } from './people.js';
const today = '2026-12-11';
const users = [
  { userid: 1, can_manage_compounds: 1, validated: 1, archived: 0, valid_until: null },
  { userid: 2, can_manage_compounds: 1, validated: 1, archived: 1 },
  { userid: 3, can_manage_compounds: 1, validated: 0, archived: 0 },
  { userid: 4, can_manage_compounds: 1, validated: 1, archived: 0, valid_until: '2026-12-10' },
  { userid: 5, can_manage_compounds: 1, validated: 1, archived: 0, valid_until: '2026-12-11 00:00:00' },
  { userid: 6, can_manage_compounds: 0, validated: 1, archived: 0 },
];
const r = RIGHTS[1];
console.log(JSON.stringify({
  others1: otherHolders(users, r.name, 1, today), others5: otherHolders(users, r.name, 5, today),
  unknown: otherHolders(null, r.name, 1, today),
  activeToday: isActive(users[4], today), expired: isActive(users[3], today),
  warnLast: lastHolderWarning(r, true, 0), warnUnknown: lastHolderWarning(r, true, null),
  noWarnOthers: lastHolderWarning(r, true, 1), noWarnOff: lastHolderWarning(r, false, 0),
  noWarnMemberships: lastHolderWarning(RIGHTS[2], true, 0),
}));""")
    assert (got["others1"], got["others5"], got["unknown"]) == (1, 1, None)    # 2, 3, 4 are not active; 6 lacks it
    assert got["activeToday"] is True and got["expired"] is False
    assert "last active person with the right to change catalog records" in got["warnLast"]
    assert "could not be read" in got["warnUnknown"]
    assert got["noWarnOthers"] is None and got["noWarnOff"] is None and got["noWarnMemberships"] is None
    src = _src("people.js")
    assert "if (removed.length && !(await removeRightsAgreed(u, removed))) { say('Nothing has changed.'); return; }" in src


def test_security_warns_before_a_rights_setting_is_turned_on_with_no_active_holder(tmp_path):
    got = _node(tmp_path, """
import { rightsSettingsAgreed, noHolderWarning } from './settings.js';
const asked = [];
const ask = (yes) => async (w) => { asked.push(w); return yes; };
const none = async () => [{ userid: 9, can_manage_inventory_locations: 1, validated: 1, archived: 1 }];
const one = async () => [{ userid: 9, can_manage_inventory_locations: 1, validated: 1, archived: 0 }];
const broken = async () => { throw new Error('no'); };
const on = { inventory_require_edit_rights: '1' };
const out = {
  refused: await rightsSettingsAgreed(on, ask(false), none),
  agreed: await rightsSettingsAgreed(on, ask(true), none),
  unknown: await rightsSettingsAgreed(on, ask(false), broken),
  held: await rightsSettingsAgreed(on, ask(false), one),
  off: await rightsSettingsAgreed({ inventory_require_edit_rights: '0' }, ask(false), none),
  other: await rightsSettingsAgreed({ announcement: 'x' }, ask(false), none),
  words: noHolderWarning('compounds_require_edit_rights', 0),
};
out.asked = asked.length;
console.log(JSON.stringify(out));""")
    assert (got["refused"], got["agreed"], got["unknown"]) == (False, True, False)
    assert (got["held"], got["off"], got["other"]) == (True, True, True)
    assert got["asked"] == 3 and "catalog records" in got["words"] and "on People" in got["words"]
    src = _src("settings.js")
    assert "if (before && !(await before(send, conf))) { say('Nothing has changed.'); return; }" in src
    assert "rightsSettingsAgreed(send," in src


def test_a_right_given_on_people_reads_back_through_the_api_and_the_reverse(client, world):
    """Two ways in, one record (A32): the screen's PATCH and a direct API change show the same saved value."""
    uid, h = world.users["bob"], world.h("sys")
    for name in ("can_manage_inventory_locations", "can_manage_compounds", "can_manage_users2teams"):
        back = client.patch("/api/v2/users/%d" % uid, json={name: 1}, headers=h).json()       # as openEdit sends it
        assert back[name] == 1
        listed = {u["userid"]: u for u in client.get("/api/v2/users?limit=-1", headers=h).json()}
        assert listed[uid][name] == 1                                                         # what People draws
        client.patch("/api/v2/users/%d" % uid, json={name: 0}, headers=h)
        assert client.get("/api/v2/users/%d" % uid, headers=h).json()[name] == 0
        for who in ("admin", "bob"):                                                         # never theirs to give
            assert client.patch("/api/v2/users/%d" % uid, json={name: 1}, headers=world.h(who)).status_code == 403


# ------------------------------------------------------------------------------------- People and Teams: orgid, owner
def test_people_and_teams_show_and_change_the_organization_id_and_say_what_it_does(tmp_path, client, world):
    got = _node(tmp_path, """
import { ORGID_HINT, OWNER_HINT, ownerText } from './people.js';
import { TEAM_ORGID_HINT } from './teams.js';
console.log(JSON.stringify({ person: ORGID_HINT, team: TEAM_ORGID_HINT, owner: OWNER_HINT,
  yes: ownerText({ is_owner: 1 }), no: ownerText({ is_owner: 0 }) }));""")
    assert "does not use it for sign-in or access" in got["person"]
    assert "does not use it for sign-in, team membership or access" in got["team"]
    assert "label only" in got["owner"] and "gives no rights" in got["owner"]
    assert (got["yes"], got["no"]) == ("Owner", "")
    assert "field('Organization ID', org, ORGID_HINT)" in _src("people.js")
    assert "if (org.value.trim() !== (u.orgid || '')) send.orgid = org.value.trim();" in _src("people.js")
    assert "field('Organization ID', org, TEAM_ORGID_HINT)" in _src("teams.js")
    assert "if (org.value.trim() !== (t.orgid || '')) send.orgid = org.value.trim();" in _src("teams.js")
    h = world.h("sys")
    uid, tid = world.users["bob"], world.teams["B"]
    assert client.patch("/api/v2/users/%d" % uid, json={"orgid": "E-1380"}, headers=h).json()["orgid"] == "E-1380"
    assert client.patch("/api/v2/teams/%d" % tid, json={"orgid": "G-1380"}, headers=h).json()["orgid"] == "G-1380"
    assert {t["id"]: t for t in client.get("/api/v2/oap/teams", headers=h).json()}[tid]["orgid"] == "G-1380"
    assert client.patch("/api/v2/users/%d" % uid, json={"orgid": "x"}, headers=world.h("admin")).status_code == 403
    assert client.patch("/api/v2/teams/%d" % tid, json={"orgid": "x"}, headers=world.h("admin")).status_code == 403
    client.patch("/api/v2/users/%d" % uid, json={"orgid": ""}, headers=h)
    assert client.get("/api/v2/users/%d" % uid, headers=h).json()["orgid"] is None


def test_show_teams_shows_and_changes_the_team_owner(client, world):
    src = _src("people.js")
    assert "{ title: 'Team owner', cell: (t) => ownerText(t) }" in src
    assert "flag(t, 'is_owner', t.is_owner ? 0 : 1," in src
    uid, A, h = world.users["alice"], world.teams["A"], world.h("sys")
    body = {"action": "patchuser2team", "team": A, "target": "is_owner", "content": 1}
    r = client.patch("/api/v2/users/%d" % uid, json=body, headers=h)
    assert {t["id"]: t for t in r.json()["teams"]}[A]["is_owner"] == 1
    r = client.patch("/api/v2/users/%d" % uid, json=dict(body, content=0), headers=h)
    assert {t["id"]: t for t in r.json()["teams"]}[A]["is_owner"] == 0


# ---------------------------------------------------------------------------------------------- People: usage report
def test_people_saves_the_site_wide_usage_report(tmp_path, client, world):
    got = _node(tmp_path, """
import { REPORT_PATH, REPORT_NAME } from './people.js';
console.log(JSON.stringify({ path: REPORT_PATH, name: REPORT_NAME }));""")
    assert got == {"path": "/reports?format=csv&scope=instance", "name": "usage-report.csv"}
    assert "button('Save usage report', () => saveReport())" in _src("people.js")
    r = client.get("/api/v2" + got["path"], headers=world.h("sys"))
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    lines = r.text.lstrip("﻿").splitlines()
    assert lines[0].startswith("userid,") and len(lines) > len(world.users)       # every person in every team
    assert client.get("/api/v2" + got["path"], headers=world.h("admin")).status_code == 403


# ---------------------------------------------------------------------------------------------- Mail: email everyone
def test_mail_emails_everyone_in_the_platforms_two_steps(tmp_path):
    got = _node(tmp_path, """
import { sendToEveryone, recipientsWords } from './settings.js';
import { ApiError } from './api.js';
const sent = [];
const post = async (b) => {
  sent.push(b);
  if (b.confirm_recipients === undefined) {
    throw new ApiError(409, 'This email goes to 7 people.', new Map([['x-oap-recipients', '7']]));
  }
  return { recipients: b.confirm_recipients };
};
const yes = await sendToEveryone({ subject: 's', text: 't' }, async (n) => n === 7, post);
const no = await sendToEveryone({ subject: 's', text: 't' }, async () => false, post);
let other = null;
try { await sendToEveryone({ subject: 's', text: 't' }, async () => true, async () => { throw new ApiError(400, 'No mail server'); }); }
catch (e) { other = e.message; }
console.log(JSON.stringify({ yes, no, other, sent, one: recipientsWords(1), many: recipientsWords(7) }));""")
    assert got["yes"] == {"recipients": 7} and got["no"] is None and got["other"] == "No mail server"
    assert got["sent"] == [{"subject": "s", "text": "t"}, {"subject": "s", "text": "t", "confirm_recipients": 7},
                           {"subject": "s", "text": "t"}]
    assert got["one"].startswith("It goes to 1 person") and got["many"].startswith("It goes to 7 people")
    src = _src("settings.js")
    assert "call('POST', '/oap/mail/everyone', b)" in src and "form, test, everyoneForm());" in src
    assert "'Email everyone')" in src and "write: true }, 'Email everyone')" in src     # held on a read-only installation


# ---------------------------------------------------------------------- #103 R123: records only, read by nothing else
def test_sign_in_and_permissions_never_read_the_organization_id_or_the_owner_flag():
    """A146: in the sign-in, permission and request code, orgid is read only by the sign-in identifier check
    (binding.preflight), and is_owner is only written (a new account's membership starts as not owner)."""
    import re
    oap = os.path.join(HERE, "oap")
    found = []
    for sub in ("auth", "perms", "api"):
        for dirpath, _dirs, files in os.walk(os.path.join(oap, sub)):
            for f in files:
                if f.endswith(".py"):
                    path = os.path.join(dirpath, f)
                    for n, line in enumerate(open(path, encoding="utf-8"), 1):
                        if re.search(r"\borgid\b|\bis_owner\b", line):
                            found.append((os.path.relpath(path, oap), line.strip()))
    readers = [(p, l) for p, l in found if not (p == "auth/signup.py" and "INSERT INTO oap.memberships" in l)]
    assert readers and all(p == "auth/binding.py" for p, _l in readers), readers
    assert "def preflight(tx):" in open(os.path.join(oap, "auth", "binding.py"), encoding="utf-8").read()
