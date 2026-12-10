# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Sign-in rules (#103 R42, R76, R95 as revised in v41): the platform requires no multi-factor class and reuses the
provider's session (both proved in test_sso_reuse_d4711.py), every sign-in is started by the person, and an account is
matched by the identity provider's stable identifier once binding is on. End to end through HTTP against the local
test identity provider (tests/saml_idp_local.py); nothing is sent to a real provider."""
import dataclasses
import datetime as dt
import os
import sys
import time
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap import settings as settings_mod  # noqa: E402
from oap.auth import apikeys, saml, xmldsig  # noqa: E402
from oap.auth.saml import CODE_REDIRECT  # noqa: E402
from saml_idp_local import LocalIdP, make_keypair, write_keypair  # noqa: E402

BASE = "https://testserver"
SP_ENTITY = BASE + "/auth/saml/metadata"
ACS = BASE + "/auth/saml/acs"
NIST_MFA = "urn:oasis:names:tc:SAML:2.0:post:ac:classes:nist-800-63:3"
PASSWORD_TRANSPORT = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"


@pytest.fixture(scope="module")
def cfg(scratchdb, tmp_path_factory):
    t = tmp_path_factory.mktemp("signin")
    key, cert = make_keypair("LabLynx OAP test service provider")
    kp, cp = write_keypair(t, key, cert)
    c = settings_mod.Settings(database_url="postgresql:///%s" % scratchdb, api_key_pepper_file=str(t / "pepper"),
                              files_root=str(t / "files"), base_url=BASE, timezone="America/Chicago", pool_size=4,
                              rate_burst=0, saml_sp_key=kp, saml_sp_crt=cp)
    apikeys.make_pepper_file(c.api_key_pepper_file)
    return c


@pytest.fixture(scope="module")
def idp(pool, world):
    i = LocalIdP()
    with pool.tx() as tx:
        i.install(tx, binding=CODE_REDIRECT)
    return i


@pytest.fixture(scope="module")
def app(cfg, world, idp):
    from oap.main import create_app
    return create_app(cfg)


def browser(app):
    from fastapi.testclient import TestClient
    return TestClient(app, base_url=BASE, follow_redirects=False)


def start(b):
    r = b.get("/auth/saml/login")
    assert r.status_code == 302, r.text
    return xmldsig.parse(saml.inflate(parse_qs(urlparse(r.headers["location"]).query)["SAMLRequest"][0]))


def finish(b, idp, rid, **kw):
    kw.setdefault("email", "alice@example.com")
    return b.post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=rid, **kw),
                             "RelayState": rid})


def signed_in(b):
    return b.get("/api/v2/oap/session").status_code == 200


# ------------------------------------------------------------------------------------- multi-factor (R95 v41)
# D.4712 (John Jones, 2026-12-09 9:47 PM CST): "MFA is controlled in OpenSocial and the customer can and should determine
# if they want MFA or not. That is not an enforcement you can dictate." These tests asserted the platform's own refusal
# of a sign-in without a multi-factor class; they now assert it accepts one and records the class.
def test_the_platform_names_no_multi_factor_default():
    assert not hasattr(saml, "MFA_DEFAULT") and not hasattr(saml, "mfa_classes")
    assert settings_mod.Settings().saml_mfa_classes == ""


def test_a_sign_in_with_the_multi_factor_class_is_accepted(app, idp):
    b = browser(app)
    req = start(b)
    assert finish(b, idp, req.get("ID"), authn_class=NIST_MFA).status_code == 302
    assert signed_in(b)


@pytest.mark.parametrize("cls", [PASSWORD_TRANSPORT, "urn:oasis:names:tc:SAML:2.0:ac:classes:Password", ""])
def test_a_sign_in_without_the_multi_factor_class_is_accepted(app, idp, pool, cls):
    b = browser(app)
    req = start(b)
    r = finish(b, idp, req.get("ID"), authn_class=cls)
    assert r.status_code == 302, r.text
    assert signed_in(b)


def test_a_refused_sign_in_is_kept_as_a_refused_try(app, idp, pool):
    """#103 R108: a refused sign-in (here, an answer for another audience) is recorded as a refused try, by source
    address, never by who it named."""
    from oap.audit import refused
    with pool.tx(readonly=True) as tx:
        top = tx.val("SELECT coalesce(max(id), 0) FROM oap.refused_tries")
    b = browser(app)
    req = start(b)
    r = finish(b, idp, req.get("ID"), audience="https://other.invalid/metadata")
    assert r.status_code == 403, r.text
    with pool.tx(readonly=True) as tx:
        rows = [dict(x) for x in tx.all("SELECT * FROM oap.refused_tries WHERE id > :t ORDER BY id", t=top)]
    assert [x["kind"] for x in rows] == [refused.KIND_SIGNIN]
    assert rows[0]["who_kind"] == "source" and rows[0]["route"].startswith("POST /auth/saml/")


def test_the_old_multi_factor_setting_still_loads_and_refuses_nothing(cfg, idp, monkeypatch):
    """OAP_SAML_MFA_CLASSES has no effect since v41, but an environment that still sets it loads unchanged."""
    monkeypatch.setenv("OAP_SAML_MFA_CLASSES", "urn:a urn:b")
    assert settings_mod.load(env_file="/nonexistent").saml_mfa_classes == "urn:a urn:b"
    from oap.main import create_app
    a = create_app(dataclasses.replace(cfg, saml_mfa_classes="urn:example:mfa"))
    b = browser(a)
    req = start(b)
    assert finish(b, idp, req.get("ID"), authn_class=NIST_MFA).status_code == 302


# ------------------------------------------------------------------------------------- sign-in time (R42 v41)
# D.4711 (John Jones, 2026-12-09 9:45 PM CST): "the whole point of SSO is that you sign in one time and you can go from
# site to site without the need to login again." The two tests that asserted ForceAuthn and the refusal of the
# provider's earlier session now assert the opposite.
def test_the_request_does_not_force_a_new_sign_in(app):
    req = start(browser(app))
    assert req.get("ForceAuthn") is None and req.get("IsPassive") is None


def test_the_providers_earlier_sign_in_is_accepted(app, idp):
    b = browser(app)
    req = start(b)
    earlier = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)
    r = finish(b, idp, req.get("ID"), authn_instant=earlier)
    assert r.status_code == 302, r.text
    assert signed_in(b)


def test_a_missing_sign_in_time_is_refused(app, idp):
    b = browser(app)
    req = start(b)
    r = finish(b, idp, req.get("ID"), authn_instant=False)
    assert r.status_code == 403, r.text
    assert not signed_in(b)


def test_a_sign_in_time_more_than_sixty_seconds_ahead_is_refused_and_within_it_accepted(app, idp):
    b = browser(app)
    req = start(b)
    ahead = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=90)
    assert finish(b, idp, req.get("ID"), authn_instant=ahead).status_code == 403
    b = browser(app)
    req = start(b)
    ahead = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=45)
    assert finish(b, idp, req.get("ID"), authn_instant=ahead).status_code == 302


def test_an_answer_to_a_passive_request_left_in_a_cookie_is_refused(app, idp):
    """A request made before this rule (passive=1, in a pending cookie) is never finished."""
    req_id = saml.new_id()
    state = saml.pack_pending(app.state.pepper(), [
        {"rid": req_id, "next": "/", "passive": 1, "idp": idp.id, "at": int(time.time()) - 5,
         "exp": int(time.time()) + 600}])
    b = browser(app)
    r = b.post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=req_id),
                          "RelayState": req_id}, headers={"Cookie": "%s=%s" % (saml.REQ_COOKIE, state)})
    assert r.status_code == 403, r.text
    assert not signed_in(b)


def test_a_pending_request_without_its_sent_time_is_still_bounded_by_its_own_expiry(app, idp):
    """The sent time was read only to compare with the provider's sign-in time (v40's fresh sign-in). Without that
    comparison, an answer to a pending request missing it is accepted while the request is live, and refused once the
    request's own ten-minute expiry has passed."""
    req_id = saml.new_id()
    state = saml.pack_pending(app.state.pepper(), [
        {"rid": req_id, "next": "/", "passive": 0, "idp": idp.id, "exp": int(time.time()) + 600}])
    r = browser(app).post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                  in_response_to=req_id), "RelayState": req_id},
                          headers={"Cookie": "%s=%s" % (saml.REQ_COOKIE, state)})
    assert r.status_code == 302, r.text
    req_id = saml.new_id()
    state = saml.pack_pending(app.state.pepper(), [
        {"rid": req_id, "next": "/", "passive": 0, "idp": idp.id, "exp": int(time.time()) - 1}])
    r = browser(app).post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                  in_response_to=req_id), "RelayState": req_id},
                          headers={"Cookie": "%s=%s" % (saml.REQ_COOKIE, state)})
    assert r.status_code in (400, 403), r.text


# The provider's stable uid (R76): matching by the 'uid' attribute once binding is on is proved in
# test_signin_binding.py, which names 'uid' as the identifier in every test.
