# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server, and the Admin program's own scripts under node (no network)
"""#110 R25: the Admin program's account and session screens show what the platform enforces (#103 R42, R93 (4a),
R96 (1), R113).

(1) Security offers no admin_validate switch (John Jones, 2026-12-03, question 568: approved at first sign-in); People
shows an account waiting for approval and offers Approve and Refuse (with a reason), never on the person's own row. (2) People shows each end date as the end of that day in the
installation's zone and says which, sets and clears it for others only, and Overview lists the accounts warned 30 and
7 days before. (4) Security shows both session limits with no maximum and no floor of its own, and sends a change in
the platform's two steps, saying how many open sessions it affects. (6) People lists any person's sessions and ends
one or all with a reason, by buttons a read-only installation never holds.

The scripts' functions are run under node from a copy of the real admin/js; the routes they call are called here as
the screens call them."""
import json
import os
import re
import shutil
import subprocess

import pytest

from oap.auth import apikeys, sessions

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


# ------------------------------------------------------------------------------------------ (1) and (2) People
def test_people_shows_waiting_accounts_and_end_dates_in_the_named_zone(tmp_path):
    got = _node(tmp_path, """
import { endDateText, statusText, ownAccount } from './people.js';
console.log(JSON.stringify({
  ends: endDateText('2027-01-31', 'America/Chicago'), endsIso: endDateText('2027-01-31T00:00:00Z', 'America/Chicago'),
  utc: endDateText('2027-01-31', null), none: endDateText(null, 'UTC'),
  waiting: statusText({ validated: 0, archived: 0 }), active: statusText({ validated: 1, archived: 0 }),
  archived: statusText({ validated: 0, archived: 1 }),
  own: ownAccount({ userid: 7 }, { userid: 7 }), other: ownAccount({ userid: 8 }, { userid: 7 }),
}));""")
    assert got["ends"] == got["endsIso"] == "End of 2027-01-31 (America/Chicago)"
    assert got["utc"] == "End of 2027-01-31 (UTC)"
    assert got["none"] == "No end date"
    assert (got["waiting"], got["active"], got["archived"]) == ("Waiting for approval", "Active", "Archived")
    assert got["own"] is True and got["other"] is False


def test_people_offers_approve_refuse_and_end_date_never_on_the_persons_own_row():
    src = _src("people.js")
    for word in ("Approve", "Refuse"):
        line = next(x for x in src.splitlines() if "rowButton('%s'" % word in x)
        before = src[:src.index(line)].splitlines()[-1]
        assert "!ownAccount(u, ctx.session)" in before, word
        assert "write: true" in line                                    # a change: held on a read-only installation
    assert "const ends = own ? null : h('input', { type: 'date'" in src
    assert "if (ends && ends.value !== was) send.valid_until = ends.value;" in src
    assert "call('POST', `/oap/users/${u.userid}/refuse`" in src and "reason: 'Reason'" in src
    assert "{ action: 'validate' }" in src


def test_overview_lists_the_accounts_warned_of_an_end_date(tmp_path):
    got = _node(tmp_path, """
import { endingLines } from './overview.js';
console.log(JSON.stringify(endingLines([
  { email: 'a@x.test', valid_until: '2027-01-08', zone: 'America/Chicago', days_left: 7, warned_days: 7 },
  { email: 'b@x.test', valid_until: '2027-01-31', zone: 'UTC', days_left: 1, warned_days: 7 }])));""")
    assert got == ["a@x.test: ends at the end of 2027-01-08 (America/Chicago), 7 days left",
                   "b@x.test: ends at the end of 2027-01-31 (UTC), 1 day left"]
    assert "endingPanel(health.accounts_ending)" in _src("overview.js")


def test_security_offers_no_approval_switch_as_john_decided():
    """John Jones, 2026-12-03 (task 1214, question 568): accounts are approved at first sign-in, so #110 R25 (1)'s switch
    is not offered; admin_validate keeps the setup record's value."""
    src = _src("settings.js")
    assert "name: 'admin_validate'" not in src and "question 568" in src


# ------------------------------------------------------------------------------------------- (4) session limits
def test_a_limit_change_is_sent_in_two_steps_with_the_number_of_open_sessions(tmp_path):
    got = _node(tmp_path, """
import { ApiError } from './api.js';
import { changeLimits, openSessionsWords } from './settings.js';
const sent = [];
const patch = async (body) => {
  sent.push(body);
  if (!('confirm_open_sessions' in body)) {
    throw new ApiError(409, 'Confirm the change: it applies to 3 open session(s) at their next request.',
      new Map([['x-oap-open-sessions', '3']]));
  }
  return { autologout_time: body.autologout_time };
};
const asked = [];
const yes = await changeLimits({ autologout_time: '30' }, async (n) => { asked.push(n); return true; }, patch);
const no = await changeLimits({ autologout_time: '40' }, async (n) => { asked.push(n); return false; }, patch);
let plain = null;
try {
  await changeLimits({ autologout_time: '2' }, async () => true, async () => { throw new ApiError(400, 'The idle limit must be at least 5 minutes.'); });
} catch (e) { plain = e.message; }
console.log(JSON.stringify({ sent, asked, yes, no, plain, one: openSessionsWords(1), many: openSessionsWords(3) }));""")
    assert got["sent"] == [{"autologout_time": "30"}, {"autologout_time": "30", "confirm_open_sessions": 3},
                           {"autologout_time": "40"}]                  # a no sends nothing more
    assert got["asked"] == [3, 3] and got["yes"] == {"autologout_time": "30"} and got["no"] is None
    assert got["plain"] == "The idle limit must be at least 5 minutes."   # the platform's own message
    assert "1 open session" in got["one"] and "3 open sessions" in got["many"]


def test_the_limit_fields_set_no_maximum_and_no_floor_of_their_own():
    src = _src("settings.js")
    form = src[src.index("function limitsForm"):src.index("export async function security")]
    for name in ("autologout_time", "cookie_validity_time"):
        box = re.search(r"h\('input', \{[^}]*name: '%s'[^}]*\}\)" % name, form).group(0)
        assert "max" not in box and "min" not in box, box
    assert "no maximum" in form and "15" in form and "720" in form


def test_the_platform_answers_a_limit_change_as_the_screen_reads_it(client, world, pool):
    """The 409 carries X-OAP-Open-Sessions, the header changeLimits reads, and the same change with that number applies."""
    h = {"Authorization": world.keys["sys"]}
    try:
        first = client.patch("/api/v2/config", json={"autologout_time": "16"}, headers=h)
        assert first.status_code == 409, first.text
        n = int(first.headers["x-oap-open-sessions"])
        second = client.patch("/api/v2/config", json={"autologout_time": "16", "confirm_open_sessions": n}, headers=h)
        assert second.status_code == 200 and str(second.json()["autologout_time"]) == "16"
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = 'autologout_time'")
        sessions._LIMITS.update(v=None)


# ------------------------------------------------------------------------------------------------- (6) sessions
def test_the_sessions_panel_uses_the_administrator_routes_with_a_reason_and_is_never_held():
    src = _src("people.js")
    part = src[src.index("async function openSessions"):src.index("function openAdd")]
    assert "call('GET', `/oap/users/${u.userid}/sessions`)" in part                                   # X-90
    assert "call('DELETE', `/oap/users/${u.userid}/sessions/${encodeURIComponent(s.handle)}`" in part  # X-91
    assert "call('DELETE', `/oap/users/${u.userid}/sessions`" in part                                 # X-45
    assert part.count("reason: 'Reason'") == 2
    assert "write: true" not in part                         # ending sessions works on a read-only installation


def test_the_routes_the_sessions_panel_calls_list_and_end_with_the_reason_audited(client, world, pool, cfg):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users["bea"], world.teams["B"])
    h = {"Authorization": world.keys["sys"]}
    uid = world.users["bea"]
    listed = client.get("/api/v2/oap/users/%d/sessions" % uid, headers=h)
    assert listed.status_code == 200, listed.text
    mine = [s for s in listed.json() if s["handle"] == sessions.handle(sessions.hash_cookie(cookie))]
    assert len(mine) == 1 and set(mine[0]) >= {"handle", "created_at", "last_seen_at", "expires_at", "user_agent"}
    ended = client.request("DELETE", "/api/v2/oap/users/%d/sessions/%s" % (uid, mine[0]["handle"]),
                           json={"reason": "lost laptop"}, headers=h)
    assert ended.status_code == 200 and ended.json()["ended"] >= 1, ended.text
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).status_code == 401
    with pool.tx(readonly=True) as tx:
        row = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'auth.signout' ORDER BY id DESC LIMIT 1")
    detail = row["detail"] if isinstance(row["detail"], dict) else json.loads(row["detail"])
    assert detail["reason"] == "lost laptop" and detail["by"] == "sysadmin"


def test_the_people_list_carries_what_the_screen_shows(client, world):
    r = client.get("/api/v2/users?limit=100", headers={"Authorization": world.keys["sys"]})
    assert r.status_code == 200
    assert all({"validated", "valid_until", "archived", "userid"} <= set(u) for u in r.json())
    assert client.get("/api/v2/info", headers={"Authorization": world.keys["sys"]}).json()["timezone"]


@pytest.mark.parametrize("name", ["people.js", "settings.js", "overview.js", "ui.js", "api.js"])
def test_each_changed_script_is_valid(name):
    out = subprocess.run(["node", "--input-type=module", "--check"], input=_src(name), capture_output=True, text=True,
                         timeout=60)
    assert out.returncode == 0, out.stderr
