# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Free sign-up (#152 R3, plan line T3) against the real scratch database, end to end through HTTP and the local test
identity provider (tests/saml_idp_local.py). Nothing here reaches a live site.

  * two fresh people get two different teams, each the owner and administrator of their own, whose only app is the
    free app: the session and /team-apps answer [FREE_APP], and an application's ticket is refused for that team;
  * a sign-up forced to fail midway (a real database error at the app-list write, and an error at the last audit write)
    leaves no account, team, membership, app list or audit row;
  * with free_signup off the fixed team is used exactly as before (test_signup.py proves the rest unchanged).
"""
import itertools
import json
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.auth import apikeys, signup  # noqa: E402
from oap.packages import tickets as T  # noqa: E402
from test_signup import account, open_site, put, session_user, sign_in  # noqa: E402,F401
from test_sso import app, cfg, idp  # noqa: E402,F401
from test_packages_api import ready  # noqa: E402

FREE_APP = "lab-app"       # an app id the tests' site offers free


@pytest.fixture(autouse=True)
def _free_apps_named(pool):
    """The site names the app a new Free team may use (free_signup_apps): the Platform names no product of its own."""
    put(pool, "free_signup_apps", FREE_APP)
    yield
    put(pool, "free_signup_apps", None)

_n = itertools.count(1)
START = "/api/v2/oap/application-tickets/start"


def failed_sign_in(app, idp, email):
    """A sign-in whose transaction failed: the server answers 500 (or, with exceptions passed through, raises). The text
    of the failure, for the test to check it is the forced one."""
    try:
        _b, r = sign_in(app, idp, email)
    except Exception as e:                                          # noqa: BLE001
        return str(e)
    assert r.status_code >= 500, (r.status_code, r.text)
    return r.text


def new_email():
    return "free%d@signup-team.test" % next(_n)


@pytest.fixture
def free_site(pool, open_site):
    put(pool, "free_signup", "on")
    yield open_site
    put(pool, "free_signup", None)


def rows_for(pool, email):
    """Everything a sign-up for this address could have written."""
    with pool.tx(readonly=True) as tx:
        uid = tx.val("SELECT id FROM oap.users WHERE email = :e", e=email)
        team = tx.val("SELECT id FROM oap.teams WHERE name = :n", n="Team of " + email)
        return {
            "users": tx.val("SELECT count(*) FROM oap.users WHERE email = :e", e=email),
            "teams": tx.val("SELECT count(*) FROM oap.teams WHERE name LIKE :n", n="Team of " + email + "%"),
            "memberships": tx.val("SELECT count(*) FROM oap.memberships WHERE user_id = :u", u=uid) if uid else 0,
            "apps": tx.val("SELECT count(*) FROM oap.site_config WHERE name = :n", n="team_apps_%d" % team) if team else 0,
            "audit": tx.val("SELECT count(*) FROM oap.audit_events WHERE category IN ('user.create', 'team.create', "
                            "'membership.add') AND (new_value = :e OR new_value = :n OR detail->>'userid' = :u)",
                            e=email, n="Team of " + email, u=str(uid or -1)),
        }


NOTHING = {"users": 0, "teams": 0, "memberships": 0, "apps": 0, "audit": 0}


def test_two_fresh_people_get_two_teams_each_owner_with_only_the_free_app(app, idp, free_site, pool):
    made = []
    for email in (new_email(), new_email()):
        b, r = sign_in(app, idp, email)
        assert r.status_code == 302, r.text
        acct = account(pool, email)
        assert acct is not None and session_user(b) == acct["id"]
        assert len(acct["teams"]) == 1
        m = acct["teams"][0]
        assert m["is_admin"] and m["is_owner"] and not m["is_archived"]
        assert not acct["is_sysadmin"] and acct["keys"] == 0
        team = m["team_id"]
        assert team not in free_site.teams.values()                 # not the fixed team, nor any team that existed
        s = b.get("/api/v2/oap/session").json()
        assert s["team"] == team and s["apps"] == [FREE_APP] and s["teams"][0]["is_admin"] == 1
        ta = b.get("/api/v2/oap/team-apps").json()
        assert ta == {"teams": {str(team): [FREE_APP]}, "ai": {str(team): "off"},
                      "plans": {str(team): ta["plans"][str(team)]},
                      "installed": ta["installed"]}  # own team only; "installed" names the installation's apps (LVF6m)
        assert isinstance(ta["installed"], list)
        with pool.tx(readonly=True) as tx:
            assert signup.team_apps(tx, team) == [FREE_APP]
            cats = [r["category"] for r in tx.all("SELECT category FROM oap.audit_events WHERE team_id = :t "
                                                     "AND category IN ('user.create', 'team.create', 'membership.add') "
                                                     "ORDER BY id", t=team)]
        assert cats == ["user.create", "team.create", "membership.add"]
        made.append((email, acct["id"], team, b))
    assert made[0][2] != made[1][2] and made[0][1] != made[1][1]
    with pool.tx(readonly=True) as tx:                              # neither is a member of the other's team
        assert tx.val("SELECT count(*) FROM oap.memberships WHERE team_id = :t", t=made[0][2]) == 1
        assert tx.val("SELECT count(*) FROM oap.memberships WHERE team_id = :t", t=made[1][2]) == 1
        assert signup.team_apps(tx, free_site.teams["A"]) is None    # a team made before keeps every app


def test_an_application_is_refused_for_a_free_team_and_allowed_elsewhere(app, idp, free_site, pool, client,
                                                                                    world, tmp_path):
    web = tmp_path / "web.json"
    web.write_text(json.dumps({"apps_domain": "example.test", "host_prefix": "", "platform_host": "lab.other.test"}))
    was = client.app.state.settings.web_settings_file
    client.app.state.settings.web_settings_file = str(web)
    app.state.settings.web_settings_file = str(web)
    try:
        ready(client, world, "free-other-app", permissions=("api:identity.read",))
        email = new_email()
        b, r = sign_in(app, idp, email)
        assert r.status_code == 302, r.text
        refused = b.get(START, params={"app": "free-other-app", "state": "x"})
        assert refused.status_code == 403 and "not switched on for your team" in refused.text
        # the same application for a person in a team with no list is sent on with a ticket
        from oap.auth import sessions
        with pool.tx() as tx:
            cookie = sessions.create(tx, apikeys.read_pepper(cfg_of(app).api_key_pepper_file), world.users["alice"],
                                     world.teams["A"])
        ok = b.get(START, params={"app": "free-other-app", "state": "x"},
                   headers={"Cookie": "oap_session=" + cookie})
        assert ok.status_code == 302 and "ticket=" in ok.headers["location"], ok.text
    finally:
        client.app.state.settings.web_settings_file = was
        app.state.settings.web_settings_file = was


def cfg_of(app):
    return app.state.settings


def test_an_applications_session_reaches_no_free_team(app, idp, free_site, pool, world):
    """open_session's team reach leaves out a team whose app list does not name the application."""
    email = new_email()
    _b, r = sign_in(app, idp, email)
    assert r.status_code == 302, r.text
    acct = account(pool, email)
    own = acct["teams"][0]["team_id"]

    class Undo(Exception):
        pass
    try:
        with pool.tx() as tx:
            tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, false, false)",
                   u=acct["id"], t=world.teams["A"])
            kid, _key = apikeys.create(tx, apikeys.read_pepper(cfg_of(app).api_key_pepper_file), world.users["sys"],
                                       world.teams["A"], "reach check", can_write=True)
            sid = bytes(tx.val("SELECT id_hash FROM oap.sessions WHERE user_id = :u AND revoked_at IS NULL "
                               "ORDER BY created_at DESC LIMIT 1", u=acct["id"]))     # the sign-in's own session
            key = types.SimpleNamespace(api_key_id=kid, team_id=world.teams["A"],
                                        limit={"role": "application", "app": "free-other-app", "act_for_scope": "site"})
            claims = {"session": sid.hex(), "user": acct["id"]}
            opened = T.open_session(tx, key, claims)
            assert opened is not None and opened[2] == [world.teams["A"]]
            key.limit["app"] = FREE_APP
            assert T.open_session(tx, key, claims)[2] == sorted([own, world.teams["A"]])
            raise Undo()
    except Undo:
        pass


def test_a_real_database_error_midway_leaves_nothing(app, idp, free_site, pool):
    """The app-list row for the team about to be made is already there, so its INSERT fails in the database after the
    account and the team are written: the whole sign-up must be gone."""
    email = new_email()
    with pool.tx() as tx:
        nxt = tx.val("SELECT last_value + 1 FROM oap.teams_id_seq")
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, 'blocker')", n="team_apps_%d" % nxt)
    try:
        failed_sign_in(app, idp, email)
        assert rows_for(pool, email) == NOTHING
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT count(*) FROM oap.teams WHERE id = :t", t=nxt) == 0
    finally:
        put(pool, "team_apps_%d" % nxt, None)
    # the blocker was the only thing wrong: without it the same address signs up and gets its team
    _b, r = sign_in(app, idp, email)
    assert r.status_code == 302, r.text
    after = rows_for(pool, email)
    assert after["users"] == 1 and after["teams"] == 1 and after["memberships"] == 1 and after["apps"] == 1


@pytest.mark.parametrize("where", ["user.create", "team.create", "membership.add"])
def test_a_failure_at_an_audit_write_leaves_nothing(app, idp, free_site, pool, monkeypatch, where):
    real, calls = signup.audit.write, []

    def write(tx, actor, category, **kw):
        if category == where:
            calls.append(category)
            raise RuntimeError("forced failure at " + where)
        return real(tx, actor, category, **kw)
    monkeypatch.setattr(signup.audit, "write", write)
    email = new_email()
    failed_sign_in(app, idp, email)
    assert calls == [where]                                          # the forced failure did happen
    assert rows_for(pool, email) == NOTHING


def test_with_free_signup_off_the_fixed_team_is_used_and_no_team_is_made(app, idp, open_site, pool):
    email = new_email()
    _b, r = sign_in(app, idp, email)
    assert r.status_code == 302, r.text
    acct = account(pool, email)
    assert acct["teams"] == [{"team_id": open_site.teams["B"], "is_admin": False, "is_owner": False, "is_archived": False}]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.teams WHERE name LIKE :n", n="Team of " + email + "%") == 0
        assert signup.team_apps(tx, open_site.teams["B"]) is None
