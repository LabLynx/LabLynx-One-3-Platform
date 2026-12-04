# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - reads and changes site settings through the Compatibility API (Charter Article 8), whose setting names keep the earlier product's
"""A new person who signs in gets a minimal account, judged by the Platform's own account rules (#103 R78, replacing "as the
earlier product does"; John Jones, Home task 1222, question 573).

Each sign-in below goes through the stand-in identity provider (tests/saml_idp_local.py) on a scratch installation, and each
assertion is written from R78's own sentences: the account takes the email address and the names when carried, is a member
of the team saml_team_default names and no other, is not an administrator, owner, write-exempt or key holder, and its
creation and team are in the audit log with the sign-in; an unknown address is refused and nothing is made when
saml_user_default is 0, when the named team does not exist, when the address belongs to an archived or deleted account, and
while the installation write lock is on; read-only does not refuse it; while admin_validate is on the account waits for
approval, opens no session and the person is told only that they can't sign in; every other saml_ setting, a team sent by
the provider among them, has no effect. Nothing is read from, or compared with, any other product."""
import pytest

from conftest import FAR_AHEAD, open_write_lock
from test_signup import (account, app, assert_minimal, browser, cfg, idp, new_email, nothing_for, open_site, put,  # noqa: F401
                         session_user, sign_in)


def test_the_account_takes_the_email_and_names_is_in_the_named_team_only_and_holds_no_rights(app, idp, open_site, pool):
    email = new_email()
    b, r = sign_in(app, idp, email, uid="u-" + email, last="Newcomer")           # the stand-in provider sends first name Test
    assert r.status_code == 302, r.text
    acct = account(pool, email)
    assert (acct["firstname"], acct["lastname"]) == ("Test", "Newcomer")
    assert_minimal(acct, open_site.teams["B"])
    assert session_user(b) == acct["id"]
    assert acct["validated"] is True                                       # no approval is asked for while admin_validate is off


def test_the_creation_and_its_team_are_in_the_audit_log_with_the_sign_in(app, idp, open_site, pool):
    email = new_email()
    sign_in(app, idp, email)
    acct = account(pool, email)
    assert [(a["category"], a["team_id"]) for a in acct["audit"]] == [("user.create", open_site.teams["B"]),
                                                                     ("membership.add", open_site.teams["B"])]
    with pool.tx(readonly=True) as tx:
        rid = tx.val("SELECT request_id FROM oap.audit_events WHERE category = 'auth.signin' AND actor_user_id = :u "
                     "ORDER BY id LIMIT 1", u=acct["id"])
    assert rid and all(a["request_id"] == rid for a in acct["audit"])


def test_a_second_sign_in_makes_no_second_account(app, idp, open_site, pool):
    email = new_email()
    sign_in(app, idp, email, uid="u-" + email)
    first = account(pool, email)
    b, r = sign_in(app, idp, email, uid="u-" + email)
    assert r.status_code == 302 and session_user(b) == first["id"]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE email = :e", e=email) == 1


@pytest.mark.parametrize("value", ("0", None, ""))
def test_with_saml_user_default_not_1_an_unknown_address_is_refused_and_nothing_is_made(app, idp, open_site, pool, value):
    put(pool, "saml_user_default", value)
    email = new_email()
    b, r = sign_in(app, idp, email)
    assert r.status_code == 403 and session_user(b) is None and nothing_for(pool, email)


@pytest.mark.parametrize("value", ("999999", "abc", None))
def test_a_team_setting_that_names_no_team_refuses_sign_in_naming_the_setting_and_makes_nothing(app, idp, open_site, pool, value):
    put(pool, "saml_team_default", value)
    email = new_email()
    b, r = sign_in(app, idp, email)
    assert r.status_code == 403 and "saml_team_default" in r.json()["message"]
    assert session_user(b) is None and nothing_for(pool, email)


@pytest.mark.parametrize("state", ("archived_at", "deleted_at"))
def test_an_address_of_an_archived_or_deleted_account_never_becomes_a_second_account(app, idp, open_site, pool, state):
    email = new_email()
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.users (email, firstname, lastname, validated, %s) VALUES (:e, 'Old', 'Account', true, now())" % state,
               e=email)
    b, r = sign_in(app, idp, email)
    assert r.status_code == 403 and session_user(b) is None
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE email = :e", e=email) == 1


def test_read_only_does_not_refuse_the_creation(app, idp, open_site, pool):
    put(pool, "read_only", "1")
    email = new_email()
    b, r = sign_in(app, idp, email)
    assert r.status_code == 302 and account(pool, email) is not None and session_user(b) is not None


def test_a_team_sent_by_the_provider_has_no_effect(app, idp, open_site, pool):
    email = new_email()
    b = browser(app)
    from test_sso import ACS as _acs, SP_ENTITY as _sp, start
    _r, _l, _q, req = start(b)
    r = b.post("/auth/saml/acs", data={"SAMLResponse": idp.response(
        sp_entity=_sp, acs_url=_acs, in_response_to=req.get("ID"), email=email,
        attributes={"team": str(open_site.teams["A"]), "teams": "A", "role": "admin"}), "RelayState": req.get("ID")})
    assert r.status_code == 302
    assert_minimal(account(pool, email), open_site.teams["B"])


def test_while_admin_validate_is_on_the_account_waits_opens_no_session_and_the_person_is_told_only_they_cant_sign_in(
        app, idp, open_site, pool):
    put(pool, "admin_validate", "1")
    try:
        email = new_email()
        b, r = sign_in(app, idp, email)
        assert r.status_code == 403 and session_user(b) is None
        said = r.json()["message"].lower()
        assert "can't sign in" in said and "approv" not in said and "waiting" not in said and "pending" not in said
        acct = account(pool, email)
        assert acct is not None and acct["validated"] is False            # made, and waiting
        assert_minimal(acct, open_site.teams["B"])
    finally:
        put(pool, "admin_validate", None)


def test_while_the_installation_write_lock_is_on_no_account_is_made_and_the_refusal_is_plain(app, idp, open_site, pool, cfg):
    open_write_lock(cfg, until="2000-01-01T00:00:00Z")              # the lock is on: writes were allowed only until the past
    try:
        email = new_email()
        b, r = sign_in(app, idp, email)
        assert r.status_code in (403, 423) and session_user(b) is None and nothing_for(pool, email)
        assert "no LabLynx.One account" in r.json()["message"]
    finally:
        open_write_lock(cfg, until=FAR_AHEAD)
    b, r = sign_in(app, idp, new_email())                              # the lock ended: the same sign-in makes the account
    assert r.status_code == 302
