# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - changes users through the Compatibility API (Charter Article 8), whose field names keep the earlier product's
"""Account approval and end dates (#103 R93 (4a), R113): every sign-in and every request that uses a session or an API key
checks, from the database, that the person is approved and not past an end date; an end date is the end of that day in
the installation's time zone; the person is told only that they can't sign in; while admin_validate is on every new
account waits; only a site administrator approves or sets end dates, never for their own account.
Runs against this file's own scratch database and the local test identity provider; touches no live system."""
import datetime as dt
import itertools
import os
import sys
from zoneinfo import ZoneInfo

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import timefmt  # noqa: E402
from oap.auth import apikeys, sessions  # noqa: E402
from oap.people import standing  # noqa: E402
from test_signup import open_site, put, sign_in, session_user  # noqa: E402,F401
from test_sso import app, browser, cfg, idp  # noqa: E402,F401

_n = itertools.count(1)


def _person(pool, cfg, world, validated=True, valid_until=None):
    """A new person in team B with a session cookie and an API key: (id, cookie, key)."""
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, valid_until) "
                     "VALUES (:e, 'Stand', 'Ing', :v, :vu) RETURNING id", e="standing%d@example.com" % next(_n),
                     v=validated, vu=valid_until)
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=world.teams["B"])
        cookie = sessions.create(tx, pepper, uid, world.teams["B"])
        _kid, key = apikeys.create(tx, pepper, uid, world.teams["B"], "standing", can_write=True)
    return uid, cookie, key


def _set(pool, uid, **cols):
    with pool.tx() as tx:
        for k, v in cols.items():
            tx.run("UPDATE oap.users SET %s = :v WHERE id = :u" % {"validated": "validated",
                                                                    "valid_until": "valid_until"}[k], v=v, u=uid)


def _session(app, cookie):
    b = browser(app)
    b.cookies.set(sessions.COOKIE, cookie)
    return b.get("/api/v2/oap/session")


@pytest.fixture
def zone():
    before = timefmt.zone()
    yield
    timefmt._tz["zone"] = before


# ------------------------------------------------------------------------------------------- every request
def test_a_session_ends_at_its_next_request_once_the_account_waits_for_approval_and_stays_ended(app, pool, cfg, world):
    uid, cookie, _key = _person(pool, cfg, world)
    assert _session(app, cookie).status_code == 200
    _set(pool, uid, validated=False)
    r = _session(app, cookie)
    assert r.status_code == 401 and r.headers.get("x-oap-session") == "ended"
    _set(pool, uid, validated=True)          # approved again: the ended session stays ended; a new sign-in is needed
    assert _session(app, cookie).status_code == 401


def test_an_api_key_of_a_person_waiting_for_approval_is_refused(app, pool, cfg, world):
    uid, _cookie, key = _person(pool, cfg, world)
    b = browser(app)
    assert b.get("/api/v2/users/me", headers={"Authorization": key}).status_code == 200
    _set(pool, uid, validated=False)
    assert b.get("/api/v2/users/me", headers={"Authorization": key}).status_code == 401


def test_an_account_works_through_its_end_date_and_is_refused_from_the_next_day(app, pool, cfg, world):
    today = timefmt.today()
    uid, cookie, key = _person(pool, cfg, world, valid_until=today)
    assert _session(app, cookie).status_code == 200
    assert browser(app).get("/api/v2/users/me", headers={"Authorization": key}).status_code == 200
    _set(pool, uid, valid_until=today - dt.timedelta(days=1))
    assert browser(app).get("/api/v2/users/me", headers={"Authorization": key}).status_code == 401
    assert _session(app, cookie).status_code == 401


def test_the_end_of_the_day_is_read_in_the_installations_time_zone(app, pool, cfg, world, zone):
    # UTC-12 and UTC+14 are always on different dates: the day that is still today at UTC-12 is already over at UTC+14
    west = dt.datetime.now(ZoneInfo("Etc/GMT+12")).date()
    _uid, _cookie, key = _person(pool, cfg, world, valid_until=west)
    timefmt.set_zone("Etc/GMT+12")
    assert browser(app).get("/api/v2/users/me", headers={"Authorization": key}).status_code == 200
    timefmt.set_zone("Etc/GMT-14")
    assert browser(app).get("/api/v2/users/me", headers={"Authorization": key}).status_code == 401


def test_in_standing_is_approved_and_on_or_before_the_end_date():
    d = dt.date(2026, 12, 3)
    assert standing.in_standing(True, None, today=d)
    assert standing.in_standing(True, d, today=d)
    assert not standing.in_standing(True, d, today=d + dt.timedelta(days=1))
    assert not standing.in_standing(False, None, today=d)


# ------------------------------------------------------------------------------------------- sign-in
def test_signing_in_to_a_waiting_or_ended_account_says_only_that_they_cant_sign_in_and_opens_no_session(
        app, idp, open_site, pool):
    answers = []
    for cols in ({"validated": False}, {"valid_until": timefmt.today() - dt.timedelta(days=1)}):
        email = "ended%d@signup.test" % next(_n)
        b, r = sign_in(app, idp, email, uid="u-" + email)
        assert r.status_code == 302, r.text           # made and signed in while the site doesn't ask for approval
        with pool.tx() as tx:
            uid = tx.val("SELECT id FROM oap.users WHERE email = :e", e=email)
            tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE user_id = :u", u=uid)
        _set(pool, uid, **cols)
        b, r = sign_in(app, idp, email, uid="u-" + email)
        assert r.status_code == 403
        assert session_user(b) is None
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT count(*) FROM oap.sessions WHERE user_id = :u AND revoked_at IS NULL", u=uid) == 0
        answers.append(r.json()["message"])
    assert answers == [standing.CANT_SIGN_IN] * 2     # one message: never which reason


def test_with_admin_validate_on_a_sign_in_makes_an_account_that_waits_and_opens_no_session(app, idp, open_site, pool):
    put(pool, "admin_validate", "1")
    try:
        email = "waits%d@signup.test" % next(_n)
        b, r = sign_in(app, idp, email, uid="u-" + email)
        assert r.status_code == 403 and r.json()["message"] == standing.CANT_SIGN_IN
        assert session_user(b) is None
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT validated FROM oap.users WHERE email = :e", e=email) is False
    finally:
        put(pool, "admin_validate", None)
    email = "free%d@signup.test" % next(_n)
    _b, r = sign_in(app, idp, email, uid="u-" + email)
    assert r.status_code == 302


def test_with_admin_validate_on_an_account_a_site_administrator_makes_waits_too(client, pool, world):
    put(pool, "admin_validate", "1")
    try:
        r = client.post("/api/v2/users", json={"email": "made%d@example.com" % next(_n), "team": world.teams["A"]},
                        headers=world.h("sys"))
        assert r.status_code == 201, r.text
        uid = int(r.headers["location"].rstrip("/").split("/")[-1])
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT validated FROM oap.users WHERE id = :u", u=uid) is False
    finally:
        put(pool, "admin_validate", None)


def test_turning_admin_validate_on_makes_no_existing_account_wait(app, pool, cfg, world):
    _uid, cookie, _key = _person(pool, cfg, world)
    put(pool, "admin_validate", "1")
    try:
        assert _session(app, cookie).status_code == 200
    finally:
        put(pool, "admin_validate", None)


# ------------------------------------------------------------------------------------------- who approves
def test_a_team_administrator_cannot_approve_an_account(client, pool, cfg, world):
    uid, _c, _k = _person(pool, cfg, world, validated=False)
    with pool.tx() as tx:     # in a team the team administrator administers
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=world.teams["A"])
    r = client.patch("/api/v2/users/%d" % uid, json={"action": "validate"}, headers=world.h("admin"))
    assert r.status_code == 403
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT validated FROM oap.users WHERE id = :u", u=uid) is False
    r = client.patch("/api/v2/users/%d" % uid, json={"action": "validate"}, headers=world.h("sys"))
    assert r.status_code == 200 and r.json()["validated"] == 1


def test_nobody_approves_their_own_account_or_sets_their_own_end_date(client, pool, world):
    me = world.users["sys"]
    h = world.h("sys")
    assert client.patch("/api/v2/users/%d" % me, json={"valid_until": "2099-01-01"}, headers=h).status_code == 403
    assert client.patch("/api/v2/users/%d" % me, json={"validated": 0}, headers=h).status_code == 403
    assert client.patch("/api/v2/users/%d" % me, json={"action": "validate"}, headers=h).status_code == 403
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT valid_until FROM oap.users WHERE id = :u", u=me) is None
    # sending the value it already has changes nothing and is not refused
    assert client.patch("/api/v2/users/%d" % me, json={"validated": 1}, headers=h).status_code == 200


def test_a_site_administrator_sets_another_persons_end_date(client, pool, cfg, world):
    uid, _c, _k = _person(pool, cfg, world)
    r = client.patch("/api/v2/users/%d" % uid, json={"valid_until": "2099-01-01"}, headers=world.h("sys"))
    assert r.status_code == 200


def test_an_installation_with_no_time_zone_set_reads_end_dates_in_utc_not_chicago():
    from oap import settings as settings_mod
    assert settings_mod.Settings(database_url="postgresql:///x").timezone == "UTC"
    import importlib
    fresh = importlib.reload(timefmt)           # the module's own starting zone, before any set_zone
    try:
        assert fresh.zone().key == "UTC"
        assert fresh.out(dt.datetime(2026, 12, 3, 3, 0, tzinfo=dt.timezone.utc)) == "2026-12-03 03:00:00"
    finally:
        fresh.set_zone("America/Chicago")
