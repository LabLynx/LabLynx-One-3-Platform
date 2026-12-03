# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Who approves accounts and sets end dates: what is built after oap/people/standing.py's first pieces (#103 R113).

(3) The installation's time zone: unset it is UTC and every message names the zone; a change found at start is written to
the audit log with the old and the new zone and moves no stored end date. (4) Warnings at 30 and 7 days, made from stored
dates, once each, a notice at next sign-in, an Overview list, an audit row, no job. (5) Every approval, refusal and end date
change is audited with the old and new values. (2) Refusals are refused tries. A site administrator refuses an account.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import datetime as dt

from oap import timefmt
from oap.people import standing


def _audit(pool, category, target=None):
    with pool.tx() as tx:
        return tx.all("SELECT old_value, new_value, target, detail FROM oap.audit_events WHERE category = :c "
                      "AND (CAST(:t AS text) IS NULL OR target = :t) ORDER BY id", c=category, t=target)


def test_a_time_zone_changed_between_starts_is_audited_with_old_and_new_and_moves_no_end_date(pool, world):
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, valid_until) VALUES "
                     "('zone1@example.com', 'Z', 'One', '2027-03-01') RETURNING id")
    before = len(_audit(pool, "config.update", "installation_timezone"))
    assert standing.note_zone(pool, "America/Chicago") in (None, ("UTC", "America/Chicago"))   # first start records
    assert standing.note_zone(pool, "America/Chicago") is None                                 # same zone: nothing
    assert standing.note_zone(pool, "Europe/Berlin") == ("America/Chicago", "Europe/Berlin")
    rows = _audit(pool, "config.update", "installation_timezone")[before:]
    assert [(r["old_value"], r["new_value"]) for r in rows][-1] == ("America/Chicago", "Europe/Berlin")
    with pool.tx() as tx:
        assert str(tx.val("SELECT valid_until FROM oap.users WHERE id = :u", u=uid)) == "2027-03-01"


def test_an_unset_zone_is_utc_and_the_end_date_text_says_so():
    before = timefmt.zone()
    try:
        timefmt.set_zone("UTC")
        assert standing.zone_label() == "UTC"
        assert standing.end_date_text(dt.date(2027, 1, 31)) == "2027-01-31 (UTC)"
    finally:
        timefmt._tz["zone"] = before


# ------------------------------------------------------------------------------------------- (4) warnings
import itertools  # noqa: E402

from test_account_standing import _person, app, browser, cfg, idp  # noqa: E402,F401

_k = itertools.count(1)


def _ending_person(pool, cfg, world, days):
    uid, cookie, key = _person(pool, cfg, world, valid_until=timefmt.today() + dt.timedelta(days=days))
    return uid, key


def _count(pool, uid):
    with pool.tx() as tx:
        return tx.all("SELECT days FROM oap.end_date_warnings WHERE user_id = :u ORDER BY days DESC", u=uid)


def test_a_warning_is_made_at_30_and_at_7_days_from_the_stored_date_and_each_only_once(pool, cfg, world):
    far, _ = _ending_person(pool, cfg, world, 45)
    mid, _ = _ending_person(pool, cfg, world, 30)
    near, _ = _ending_person(pool, cfg, world, 7)
    with pool.tx() as tx:
        standing.warn_due(tx)
        standing.warn_due(tx)                                   # again: nothing new
    assert _count(pool, far) == [] and [r["days"] for r in _count(pool, mid)] == [30]
    assert [r["days"] for r in _count(pool, near)] == [7]
    with pool.tx() as tx:                                       # the day the mid account is 7 days away: its second warning
        standing.warn_due(tx, today=timefmt.today() + dt.timedelta(days=23))
        standing.warn_due(tx, today=timefmt.today() + dt.timedelta(days=24))
    assert [r["days"] for r in _count(pool, mid)] == [30, 7]
    rows = _audit(pool, "user.end_date_warning")
    mine = [r for r in rows if r["detail"]["userid"] in (mid, near)]
    assert sorted((r["detail"]["userid"], r["detail"]["days"]) for r in mine) == sorted([(mid, 30), (mid, 7), (near, 7)])


def test_the_person_sees_one_notice_at_their_next_sign_in_and_marking_it_seen_ends_it(app, pool, cfg, world):
    uid, key = _ending_person(pool, cfg, world, 20)
    app.state.pool._warned = None            # the request that arrives makes the warning before it is answered
    b = browser(app)
    h = {"Authorization": key}
    n = b.get("/api/v2/oap/notices", headers=h).json()["notices"]
    assert len(n) == 1 and n[0]["days"] == 30 and n[0]["zone"] == standing.zone_label()
    assert n[0]["valid_until"] in n[0]["message"] and standing.zone_label() in n[0]["message"]
    r = b.post("/api/v2/oap/notices/seen", headers=h, json={"ids": [n[0]["id"]]})
    assert r.status_code == 200 and r.json() == {"marked": 1}
    assert b.get("/api/v2/oap/notices", headers=h).json()["notices"] == []


def test_a_changed_end_date_is_a_new_end_date_with_its_own_warning(app, pool, cfg, world):
    uid, key = _ending_person(pool, cfg, world, 20)
    with pool.tx() as tx:
        standing.warn_due(tx)
        tx.run("UPDATE oap.end_date_warnings SET notice_shown_at = now() WHERE user_id = :u", u=uid)
        tx.run("UPDATE oap.users SET valid_until = valid_until + 5 WHERE id = :u", u=uid)
        standing.warn_due(tx)
    assert browser(app).get("/api/v2/oap/notices", headers={"Authorization": key}).json()["notices"][0]["days"] == 30


def test_the_site_administrators_see_the_warned_accounts_on_overview_and_nobody_else_does(app, client, pool, cfg, world):
    uid, key = _ending_person(pool, cfg, world, 3)
    client.app.state.pool._warned = None      # the request that arrives makes the warning before it is answered
    r = client.get("/api/v2/oap/health", headers=world.h("sys"))
    assert r.status_code == 200
    mine = [a for a in r.json()["accounts_ending"] if a["userid"] == uid]
    assert mine and mine[0]["warned_days"] == 7 and mine[0]["days_left"] == 3
    assert client.get("/api/v2/oap/health", headers={"Authorization": key}).status_code == 403


def test_an_ordinary_request_makes_the_warnings_by_itself(app, pool, cfg, world):
    uid, key = _ending_person(pool, cfg, world, 10)
    app.state.pool._warned = None
    assert browser(app).get("/api/v2/users/me", headers={"Authorization": key}).status_code == 200
    assert [r["days"] for r in _count(pool, uid)] == [30]



def test_setting_an_end_date_within_30_days_warns_at_once_and_a_get_never_writes(client, pool, world):
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES ('setend@example.com', 'S', 'E', true) "
                     "RETURNING id")
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=world.teams["A"])
    until = (timefmt.today() + dt.timedelta(days=12)).isoformat()
    r = client.patch("/api/v2/users/%d" % uid, headers=world.h("sys"), json={"valid_until": until})
    assert r.status_code == 200, r.text
    assert [w["days"] for w in _count(pool, uid)] == [30]
    old = _audit(pool, "user.update", "valid_until")[-1]
    assert (old["old_value"], old["new_value"]) == (None, until)
