# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - reads and changes site settings through the Compatibility API (Charter Article 8), whose setting names keep the earlier product's
"""A person with no account who signs in gets a minimal one when the site allows it, end to end through
HTTP against the local test identity provider (tests/saml_idp_local.py). Nothing is sent to a real
identity provider. Each test starts with saml_user_default 1, saml_team_default naming team B, binding
off and the identifier read from the 'uid' attribute."""
import itertools
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.auth import binding as B, signup  # noqa: E402
from test_sso import ACS, SP_ENTITY, app, browser, cfg, idp, start  # noqa: E402,F401

_n = itertools.count(1)


def new_email():
    return "newcomer%d@signup.test" % next(_n)


def sign_in(app, idp, email, uid=None, first=None, last=None):
    b = browser(app)
    _r, _loc, _q, req = start(b)
    attrs = {k: v for k, v in (("uid", uid), ("firstname", first), ("lastname", last)) if v}
    r = b.post("/auth/saml/acs", data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                   in_response_to=req.get("ID"), email=email,
                                                                   attributes=attrs or None),
                                       "RelayState": req.get("ID")})
    return b, r


def session_user(b):
    s = b.get("/api/v2/oap/session")
    return s.json()["userid"] if s.status_code == 200 else None


def put(pool, name, value):
    with pool.tx() as tx:
        if value is None:
            tx.run("DELETE FROM oap.site_config WHERE name = :n", n=name)
        else:
            tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v) ON CONFLICT (name) DO UPDATE "
                   "SET value = EXCLUDED.value", n=name, v=value)


def account(pool, email):
    with pool.tx(readonly=True) as tx:
        u = tx.one("SELECT id, firstname, lastname, is_sysadmin, write_exempt, validated, can_manage_users2teams, "
                   "can_manage_compounds, can_manage_inventory_locations FROM oap.users WHERE email = :e", e=email)
        if u is None:
            return None
        u = dict(u)
        u["teams"] = [dict(r) for r in tx.all("SELECT team_id, is_admin, is_owner, is_archived FROM oap.memberships "
                                              "WHERE user_id = :u ORDER BY team_id", u=u["id"])]
        u["keys"] = tx.val("SELECT count(*) FROM oap.api_keys WHERE user_id = :u", u=u["id"])
        u["audit"] = [dict(r) for r in tx.all(
            "SELECT category, team_id, new_value, request_id, detail FROM oap.audit_events "
            "WHERE category IN ('user.create', 'membership.add') AND detail->>'userid' = :u ORDER BY id",
            u=str(u["id"]))]
        return u


def nothing_for(pool, email):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.users WHERE email = :e", e=email) == 0 and tx.val(
            "SELECT count(*) FROM oap.audit_events WHERE category = 'user.create' AND new_value = :e", e=email) == 0


LIMIT_NAMES = ("signup_limit_address_hour", "signup_limit_address_day", "signup_limit_domain_hour",
               "signup_limit_domain_day")


@pytest.fixture
def open_site(pool, world):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = ANY(:n)", n=sorted(B.NAMES))
        tx.run("DELETE FROM oap.user_identities")
        B.set_attribute(tx, "uid", world.users["sys"])
    put(pool, "saml_user_default", "1")
    put(pool, "saml_team_default", str(world.teams["B"]))
    put(pool, "read_only", "0")
    # #152 R7: the sign-up rate limits are off here, so these tests' many sign-ups from one test client never meet
    # them; tests/unit/test_free_limits_db.py proves the limits.
    for name in LIMIT_NAMES:
        put(pool, name, "0")
    yield world
    for name in LIMIT_NAMES:
        put(pool, name, None)
    put(pool, "read_only", "0")
    put(pool, "saml_user_default", None)
    put(pool, "saml_team_default", None)


def assert_minimal(acct, team_id):
    assert acct["teams"] == [{"team_id": team_id, "is_admin": False, "is_owner": False, "is_archived": False}]
    assert not acct["is_sysadmin"] and not acct["write_exempt"]
    assert not (acct["can_manage_users2teams"] or acct["can_manage_compounds"] or acct["can_manage_inventory_locations"])
    assert acct["keys"] == 0


# ------------------------------------------------------------------------------- the account
def test_an_unknown_person_gets_one_minimal_account_in_the_default_team(app, idp, open_site, pool):
    email = new_email()
    b, r = sign_in(app, idp, email, uid="u-" + email, last="Newcomer")     # the local provider sends firstname Test
    assert r.status_code == 302, r.text
    acct = account(pool, email)
    assert acct is not None and session_user(b) == acct["id"]
    assert (acct["firstname"], acct["lastname"]) == ("Test", "Newcomer")
    assert_minimal(acct, open_site.teams["B"])
    s = b.get("/api/v2/oap/session").json()
    assert s["team"] == open_site.teams["B"] and [t["id"] for t in s["teams"]] == [open_site.teams["B"]]
    assert s["is_sysadmin"] == 0 and s["teams"][0]["is_admin"] == 0


def test_the_audit_log_records_the_creation_and_its_team_with_the_sign_in(app, idp, open_site, pool):
    email = new_email()
    _b, r = sign_in(app, idp, email)
    assert r.status_code == 302, r.text
    acct = account(pool, email)
    got = [(a["category"], a["team_id"]) for a in acct["audit"]]
    assert got == [("user.create", open_site.teams["B"]), ("membership.add", open_site.teams["B"])]
    assert acct["audit"][0]["new_value"] == email and acct["audit"][0]["detail"]["by"] == "sign-in"
    with pool.tx(readonly=True) as tx:
        signin_rid = tx.val("SELECT request_id FROM oap.audit_events WHERE category = 'auth.signin' "
                            "AND actor_user_id = :u ORDER BY id LIMIT 1", u=acct["id"])
    assert signin_rid and all(a["request_id"] == signin_rid for a in acct["audit"])


def test_a_second_sign_in_creates_nothing_more(app, idp, open_site, pool):
    email = new_email()
    sign_in(app, idp, email, uid="u-" + email)
    first = account(pool, email)
    b, r = sign_in(app, idp, email, uid="u-" + email)
    assert r.status_code == 302, r.text
    again = account(pool, email)
    assert session_user(b) == first["id"]
    assert again["id"] == first["id"] and again["teams"] == first["teams"] and len(again["audit"]) == 2


def test_a_name_the_answer_does_not_carry_is_left_empty(app, idp, open_site, pool):
    email = new_email()
    _b, r = sign_in(app, idp, email)
    assert r.status_code == 302, r.text
    acct = account(pool, email)
    assert acct["lastname"] == ""


def test_read_only_does_not_refuse_the_creation(app, idp, open_site, pool):
    put(pool, "read_only", "1")
    email = new_email()
    b, r = sign_in(app, idp, email)
    assert r.status_code == 302, r.text
    acct = account(pool, email)
    assert acct is not None and session_user(b) == acct["id"]
    assert_minimal(acct, open_site.teams["B"])
    assert len(acct["audit"]) == 2
    _b, r = sign_in(app, idp, email)
    assert r.status_code == 302 and len(account(pool, email)["audit"]) == 2


# ------------------------------------------------------------------------------- refusals
@pytest.mark.parametrize("value", ["0", None])
def test_with_saml_user_default_off_the_person_is_refused_and_nothing_is_created(app, idp, open_site, pool, value):
    put(pool, "saml_user_default", value)
    email = new_email()
    b, r = sign_in(app, idp, email)
    assert r.status_code == 403, r.text
    assert "no LabLynx.One account" in r.text
    assert session_user(b) is None and nothing_for(pool, email)


@pytest.mark.parametrize("value", ["999999", "0", "-1", "", "Home team", None])
def test_a_team_setting_naming_no_team_is_refused_naming_the_setting(app, idp, open_site, pool, value):
    put(pool, "saml_team_default", value)
    email = new_email()
    b, r = sign_in(app, idp, email)
    assert r.status_code == 403, r.text
    assert "saml_team_default" in r.text
    assert session_user(b) is None and nothing_for(pool, email)


def test_an_archived_team_is_refused_naming_the_setting(app, idp, open_site, pool):
    with pool.tx() as tx:
        team = tx.val("INSERT INTO oap.teams (name) VALUES ('Archived signup team') RETURNING id")
        tx.run("INSERT INTO oap.team_archives (team_id, prior_visible, archived_by) VALUES (:t, true, :u)",
               t=team, u=open_site.users["sys"])
    put(pool, "saml_team_default", str(team))
    email = new_email()
    _b, r = sign_in(app, idp, email)
    assert r.status_code == 403 and "saml_team_default" in r.text
    assert nothing_for(pool, email)


@pytest.mark.parametrize("state", ["archived_at", "deleted_at"])
def test_an_archived_or_deleted_accounts_address_never_becomes_a_second_account(app, idp, open_site, pool, state):
    email = new_email()
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, 'Gone', 'Person', true) "
                     "RETURNING id", e=email)
        tx.run("UPDATE oap.users SET archived_at = CASE WHEN :s = 'archived_at' THEN now() END, "
               "deleted_at = CASE WHEN :s = 'deleted_at' THEN now() END WHERE id = :u", s=state, u=uid)
    b, r = sign_in(app, idp, email.upper())
    assert r.status_code == 403, r.text
    assert "archived or deleted" in r.text
    assert session_user(b) is None
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE email = :e", e=email) == 1
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'user.create' AND new_value = :e",
                      e=email) == 0


def test_a_team_the_provider_sends_has_no_effect(app, idp, open_site, pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.idps SET team_attr = 'team' WHERE id = :i", i=idp.id)
    try:
        email = new_email()
        b = browser(app)
        _r, _loc, _q, req = start(b)
        r = b.post("/auth/saml/acs", data={"SAMLResponse": idp.response(
            sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=req.get("ID"), email=email,
            attributes={"team": "Team A"}), "RelayState": req.get("ID")})
        assert r.status_code == 302, r.text
        assert_minimal(account(pool, email), open_site.teams["B"])
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.idps SET team_attr = NULL WHERE id = :i", i=idp.id)


# ------------------------------------------------------------------------------- the identifier
def test_with_binding_off_the_new_account_records_its_identifier(app, idp, open_site, pool):
    email = new_email()
    _b, r = sign_in(app, idp, email, uid="u-" + email)
    assert r.status_code == 302, r.text
    acct = account(pool, email)
    with pool.tx(readonly=True) as tx:
        assert B.bound(tx, acct["id"], idp.id) == ["u-" + email]


def test_with_binding_on_the_new_account_binds_at_that_sign_in(app, idp, open_site, pool):
    sign_in(app, idp, "sys@example.com", uid="u-sys")
    with pool.tx() as tx:
        B.record_preflight(tx, open_site.users["sys"])
        B.turn_on(tx, open_site.users["sys"])
    try:
        email = new_email()
        b, r = sign_in(app, idp, email, uid="u-" + email)
        assert r.status_code == 302, r.text
        acct = account(pool, email)
        assert session_user(b) == acct["id"]
        assert_minimal(acct, open_site.teams["B"])
        with pool.tx(readonly=True) as tx:
            assert B.bound(tx, acct["id"], idp.id) == ["u-" + email]
            assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'auth.bind' "
                          "AND detail->>'identifier' = :i", i="u-" + email) == 1
        # an answer with no identifier still makes nothing while binding is on
        other = new_email()
        _b, r = sign_in(app, idp, other)
        assert r.status_code == 403 and nothing_for(pool, other)
    finally:
        with pool.tx() as tx:
            B.turn_off(tx, open_site.users["sys"])


def test_an_identifier_held_by_another_account_makes_no_account(app, idp, open_site, pool):
    sign_in(app, idp, "alice@example.com", uid="u-alice-held")
    email = new_email()
    b, r = sign_in(app, idp, email, uid="u-alice-held")
    assert r.status_code == 403, r.text
    assert session_user(b) is None and nothing_for(pool, email)


# ------------------------------------------------------------------------------- the settings
def test_the_two_settings_read_back_through_the_site_settings_routes_and_are_audited(client, open_site, pool):
    h = open_site.h("sys")
    r = client.patch("/api/v2/config", json={"saml_user_default": "0", "saml_team_default": str(open_site.teams["A"])},
                     headers=h)
    assert r.status_code == 200, r.text
    got = client.get("/api/v2/config", headers=h).json()
    assert got["saml_user_default"] == "0" and got["saml_team_default"] == str(open_site.teams["A"])
    with pool.tx(readonly=True) as tx:
        targets = {r["target"] for r in tx.all("SELECT target FROM oap.audit_events WHERE category = 'config.update' "
                                               "AND target IN ('saml_user_default', 'saml_team_default')")}
        assert targets == {"saml_user_default", "saml_team_default"}
        assert not signup.allowed(tx) and signup.team(tx) == open_site.teams["A"]
