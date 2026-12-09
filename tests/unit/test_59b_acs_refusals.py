# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Every refusal at the ACS is logged with its reason, and a browser is answered with a page (D.4161, D.4163).

Release step 5.9b's live sign-in was refused at /auth/saml/acs with a bare 403: the server log held the request line and
nothing else, because four of the ACS's refusals wrote no oap.security line. Each test below drives one of those four
through HTTP against the stand-in identity provider (tests/saml_idp_local.py) and requires (1) one oap.security warning,
event auth.signin.refused, whose detail names the reason in words and carries no credential; (2) for a browser's form post
(Accept: text/html), a page under the page policy (#103 R101) with the refusal's own words, a way on and no script; and
(3) for a program, the JSON answer it always had. Nothing is sent to a real identity provider."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from conftest import FAR_AHEAD, open_write_lock  # noqa: E402
from oap import pagepolicy  # noqa: E402
from oap.auth import binding as B, saml  # noqa: E402
from test_sso import ACS, SP_ENTITY, app, browser, cfg, idp, start  # noqa: E402,F401

PAGE = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}      # what a browser's form post sends


def _post(app, idp, page, **kw):
    b = browser(app)
    _r, _l, _q, req = start(b)
    xml_b64 = idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=req.get("ID"), **kw)
    return b.post("/auth/saml/acs", data={"SAMLResponse": xml_b64, "RelayState": req.get("ID")},
                  headers=PAGE if page else {})


def _refusal_lines(logs):
    return [getattr(r, "oap", {}) for r in logs.records
            if r.name == "oap.security" and getattr(r, "oap", {}).get("event") == "auth.signin.refused"]


def refused(app, idp, logs, reason, words, **kw):
    """The refusal, both ways: logged with its reason every time; a page for a browser, JSON for a program."""
    with logs.at_level("WARNING", "oap.security"):
        before = len(_refusal_lines(logs))
        r = _post(app, idp, page=False, **kw)
        got = _refusal_lines(logs)[before:]
    assert r.status_code == 403, r.text
    assert r.headers["content-type"].startswith("application/json") and words in r.json()["message"], r.text
    assert len(got) == 1, got
    assert reason in got[0]["detail"], got
    assert got[0]["request_id"]
    with logs.at_level("WARNING", "oap.security"):
        before = len(_refusal_lines(logs))
        p = _post(app, idp, page=True, **kw)
        again = _refusal_lines(logs)[before:]
    assert len(again) == 1 and reason in again[0]["detail"], again
    assert p.status_code == 403
    assert p.headers["content-type"].startswith("text/html")
    body = p.text
    assert words in body.replace("&#x27;", "'") and "Nothing was signed in." in body and 'href="/"' in body
    assert "<script" not in body.lower() and "oap_session" not in p.headers.get("set-cookie", "")
    csp = p.headers["content-security-policy"]
    assert pagepolicy.violations(csp) == [] and "form-action 'none'" in csp
    assert p.headers["cache-control"] == "no-store" and p.headers["referrer-policy"] == "no-referrer"
    assert again[0]["request_id"] in body                       # the reference on the page finds the log line
    return got[0]


@pytest.fixture
def fresh(pool, world):
    """Binding off, identifiers read from 'uid', and none remembered from earlier tests."""
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = ANY(:n)", n=sorted(B.NAMES))
        tx.run("DELETE FROM oap.user_identities")
        B.set_attribute(tx, "uid", world.users["sys"])
    return world


# ------------------------------------------------------------------------ the four refusals that were not logged
def test_a_provider_that_does_not_sign_the_person_in_is_logged_with_its_status(app, idp, logs):
    line = refused(app, idp, logs, "the identity provider did not sign the person in: " + saml.NO_PASSIVE,
                   "did not sign you in", status="urn:oasis:names:tc:SAML:2.0:status:Responder",
                   sub_status=saml.NO_PASSIVE)
    assert "Responder" not in line["detail"]                     # the more exact second-level status is the one named


def test_no_account_made_while_the_write_lock_is_on_is_logged_as_the_lock(app, idp, logs, pool, cfg):
    """Run 1323's most likely refusal: an address with no account, on an installation whose write lock is on."""
    open_write_lock(cfg, until="2000-01-01T00:00:00Z")
    try:
        line = refused(app, idp, logs, "no account made: There is no LabLynx.One account for this email address. "
                       "This installation is locked against changes", "no LabLynx.One account",
                       email="locked-out-59b@example.com")
    finally:
        open_write_lock(cfg, until=FAR_AHEAD)
    assert "locked-out-59b@example.com" not in json.dumps(line)       # the reason, not the person
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE email = 'locked-out-59b@example.com'") == 0


def test_no_account_made_because_the_site_makes_none_at_sign_in_is_logged_as_that(app, idp, logs):
    refused(app, idp, logs, "no account made: There is no LabLynx.One account for this email address. "
            "This site does not create accounts at sign-in", "no LabLynx.One account", email="nobody-59b@example.com")


def test_a_refused_sign_in_identity_is_logged_with_why(app, idp, logs, fresh, pool):
    with pool.tx() as tx:            # alice holds the identifier; bob's answer carries it
        tx.run("INSERT INTO oap.user_identities (user_id, idp_id, name_id, email_at_idp) "
               "VALUES (:u, :i, 'u-held-59b', 'alice@example.com')",
               u=fresh.users["alice"], i=idp.id)
    line = refused(app, idp, logs, "sign-in identity refused: the identifier is held by another account",
                   "belongs to another account", email="bob@example.com", attributes={"uid": "u-held-59b"})
    assert "account %s" % fresh.users["bob"] in line["detail"]
    assert "u-held-59b" not in line["detail"]                     # the identifier itself stays in the audit log only


def test_an_account_in_no_team_is_logged_as_that(app, idp, logs, pool):
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES ('teamless-59b@example.com', "
                     "'Nora', 'Teamless', true) RETURNING id")
    refused(app, idp, logs, "account %s is not a member of any team" % uid, "not a member of any team",
            email="teamless-59b@example.com")


# ------------------------------------------------------------------- the refusals that were logged keep their line
def test_an_account_waiting_for_approval_still_logs_and_gets_a_page(app, idp, logs, pool, world):
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES ('waiting-59b@example.com', "
                     "'Wai', 'Ting', false) RETURNING id")
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=world.teams["A"])
    refused(app, idp, logs, "account not approved or past its end date", "can't sign in",
            email="waiting-59b@example.com")


def test_a_signed_in_person_is_still_sent_on_not_given_a_page(app, idp):
    r = _post(app, idp, page=True)
    assert r.status_code == 302 and "oap_session" in r.headers.get("set-cookie", "")


def test_the_page_escapes_the_refusals_words(app):
    from types import SimpleNamespace
    from oap import errors
    from oap.api import sso
    req = SimpleNamespace(state=SimpleNamespace(request_id="r<1>"), app=app)
    p = sso._refused_page(req, errors.forbidden("<b>no</b>", "<i>hint</i>"))
    assert b"<b>" not in p.body and b"<i>" not in p.body and b"&lt;b&gt;no&lt;/b&gt;" in p.body
    assert b"r&lt;1&gt;" in p.body and req.state.refusal_message == "<b>no</b>"
