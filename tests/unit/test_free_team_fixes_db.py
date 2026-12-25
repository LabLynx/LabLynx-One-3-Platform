# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Four defects found in the #152 live run (work list D.5771, D.5772 Platform side, D.5773, D.5776), proved against the
real scratch database through HTTP and the local test identity provider. Each test failed before the change.

  * D.5771: free_signup_apps names the application by its own key (lablynx-one is the key of the application a Free team
    uses on the demo): a new person's ticket for it is sent on, not refused as "not switched on for your team", and any
    other application is still refused. (The word the live run typed, which is a product's name, cannot be accepted
    here: this repository names no product, test_neutral_vocabulary. The site setting is changed to the key instead.)
    A list typed in capitals or with spaces reads the same;
  * D.5772: a site administrator, and no one else, changes one team's app list (the setting team_apps_<team id>);
  * D.5773: GET /api/v2/oap/team-apps names each Free team's plan ("Teams, Free") with its storage limit and use, to a
    member for their own team only; a team with no storage limit (Enterprise) is not named;
  * D.5776: a new Free team is made not visible, so another person's team list does not offer it; the refusal of a taken
    team name does not say that another team has that name.
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.auth import signup  # noqa: E402
from test_signup import account, open_site, put, sign_in  # noqa: E402,F401
from test_sso import app, cfg, idp  # noqa: E402,F401
from test_packages_api import ready  # noqa: E402
from test_signup_team_db import free_site, new_email, START  # noqa: E402,F401

APP_KEY = "lablynx-one"          # the application key a Free team uses on the demo


@pytest.fixture(autouse=True)
def _free_app_setting(pool):
    put(pool, "free_signup_apps", " Lablynx-One ")   # typed with a capital and spaces; stored as given
    yield
    put(pool, "free_signup_apps", None)


def _web(tmp_path, client, app):
    web = tmp_path / "web.json"
    web.write_text(json.dumps({"apps_domain": "example.test", "host_prefix": "", "platform_host": "lab.other.test"}))
    was = client.app.state.settings.web_settings_file
    client.app.state.settings.web_settings_file = str(web)
    app.state.settings.web_settings_file = str(web)
    return was


def test_the_setting_names_the_applications_own_key(app, idp, free_site, pool, client, world, tmp_path):
    """D.5771: free_signup_apps names lablynx-one; the new person's team may use that application and no other."""
    was = _web(tmp_path, client, app)
    try:
        ready(client, world, APP_KEY, permissions=("api:identity.read",))
        ready(client, world, "other-app", permissions=("api:identity.read",))
        email = new_email()
        b, r = sign_in(app, idp, email)
        assert r.status_code == 302, r.text
        team = account(pool, email)["teams"][0]["team_id"]
        with pool.tx(readonly=True) as tx:
            assert signup.team_apps(tx, team) == [APP_KEY]
            assert signup.may_use(tx, team, APP_KEY) and signup.may_use(tx, team, "Lablynx-One")
            assert not signup.may_use(tx, team, "other-app")
        ok = b.get(START, params={"app": APP_KEY, "state": "x"})
        assert ok.status_code == 302 and "ticket=" in ok.headers["location"], ok.text
        no = b.get(START, params={"app": "other-app", "state": "x"})
        assert no.status_code == 403 and "not switched on for your team" in no.text
        assert b.get("/api/v2/oap/session").json()["apps"] == [APP_KEY]
    finally:
        client.app.state.settings.web_settings_file = was
        app.state.settings.web_settings_file = was


def test_a_stored_list_reads_trimmed_lower_case_each_once(pool):
    """D.5771: a list stored with capitals, spaces and a repeat reads as plain app keys."""
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.teams (name, visible) VALUES ('alias-check team', false)")
        tid = tx.val("SELECT id FROM oap.teams WHERE name = 'alias-check team'")
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, ' Lablynx-One, lablynx-one ')", n="team_apps_%d" % tid)
    try:
        with pool.tx(readonly=True) as tx:
            assert signup.team_apps(tx, tid) == [APP_KEY]
            assert signup.all_team_apps(tx)[tid] == [APP_KEY]
            assert signup.may_use(tx, tid, APP_KEY)
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = :n", n="team_apps_%d" % tid)
            tx.run("DELETE FROM oap.teams WHERE id = :t", t=tid)


def test_team_apps_names_a_free_teams_plan_and_storage_and_no_enterprise_team(app, idp, free_site, pool, client, world):
    """D.5773 (#152 R1, R8)."""
    b, r = sign_in(app, idp, new_email())
    assert r.status_code == 302, r.text
    team = account(pool, _email_of(pool, b))["teams"][0]["team_id"]
    got = b.get("/api/v2/oap/team-apps").json()["plans"]
    assert list(got) == [str(team)]                                    # their own team only
    plan = got[str(team)]
    assert plan["plan"] == "Teams, Free" and plan["storage_limit"] == "10 GB"      # the owner's pool (John 12-25)
    assert plan["storage_limit_bytes"] == 10 * 1024 ** 3 and plan["storage_used_bytes"] == 0
    assert plan["storage_scope"] == "owner"
    site = client.get("/api/v2/oap/team-apps", headers=world.h("sys_site")).json()["plans"]
    assert str(team) in site and all(str(t) not in site for t in world.teams.values())   # no Enterprise team is named
    assert client.get("/api/v2/oap/team-apps", headers=world.h("alice")).json()["plans"] == {}


def _email_of(pool, b):
    uid = b.get("/api/v2/oap/session").json()["userid"]
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT email FROM oap.users WHERE id = :u", u=uid)


def test_a_new_free_team_is_not_visible_to_other_teams(app, idp, free_site, pool):
    """D.5776 (#152 R6): visible is false at creation, and another person's team list does not offer it."""
    b1, r1 = sign_in(app, idp, new_email())
    b2, r2 = sign_in(app, idp, new_email())
    assert r1.status_code == 302 and r2.status_code == 302
    t1 = b1.get("/api/v2/oap/session").json()["team"]
    t2 = b2.get("/api/v2/oap/session").json()["team"]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT visible FROM oap.teams WHERE id = :t", t=t1) is False
    assert t1 not in [t["id"] for t in b2.get("/api/v2/teams").json()]
    assert t2 in [t["id"] for t in b2.get("/api/v2/teams").json()]      # a person still sees their own team


def test_a_taken_team_name_is_refused_without_saying_another_team_has_it(app, idp, free_site, pool):
    """D.5776: the same plain words whether the name is taken or not-allowed; never "Another team is already named"."""
    b1, _ = sign_in(app, idp, new_email())
    b2, _ = sign_in(app, idp, new_email())
    t1 = b1.get("/api/v2/oap/session").json()["team"]
    t2 = b2.get("/api/v2/oap/session").json()["team"]
    assert b1.patch("/api/v2/teams/%d" % t1, json={"name": "Unique Lab D5776"},
                    headers={"X-CSRF-Token": b1.get("/api/v2/oap/session").json()["csrf_token"]}).status_code == 200
    r = b2.patch("/api/v2/teams/%d" % t2, json={"name": "unique lab d5776"},
                 headers={"X-CSRF-Token": b2.get("/api/v2/oap/session").json()["csrf_token"]})
    assert r.status_code == 400 and r.json()["message"] == "Choose a different name."
    assert "already" not in r.text and "Another team" not in r.text and "Unique" not in r.text


def test_only_a_site_administrator_widens_a_free_teams_app_list(app, idp, free_site, pool, client, world):
    """D.5772: the team's owner has no route to its list; a site administrator changes it with the team's own setting,
    and the answer then names the new list (Core reads it, and switches the apps on)."""
    b, r = sign_in(app, idp, new_email())
    assert r.status_code == 302, r.text
    team = b.get("/api/v2/oap/session").json()["team"]
    csrf = b.get("/api/v2/oap/session").json()["csrf_token"]
    name = "team_apps_%d" % team
    assert b.patch("/api/v2/config", json={name: "lablynx-one,labvista"}, headers={"X-CSRF-Token": csrf}).status_code in (401, 403)
    assert client.patch("/api/v2/config", json={name: "bad app!"}, headers=world.h("sys")).status_code == 400
    assert client.patch("/api/v2/config", json={name: ""}, headers=world.h("sys")).status_code == 400
    r = client.patch("/api/v2/config", json={name: "Lablynx-One, labvista"}, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    assert b.get("/api/v2/oap/team-apps").json()["teams"] == {str(team): ["lablynx-one", "labvista"]}
    assert client.patch("/api/v2/config", json={"team_apps_999999999": "lablynx-one"}, headers=world.h("sys")).status_code == 400
