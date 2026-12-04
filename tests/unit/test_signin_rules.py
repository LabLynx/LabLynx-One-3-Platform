# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Sign-in rules (#103 R42, R76, R95): every sign-in proves multi-factor, every sign-in is fresh, and an account is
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


# ------------------------------------------------------------------------------------- multi-factor (R95)
def test_the_default_accepted_class_is_the_nist_multi_factor_value():
    assert saml.MFA_DEFAULT == (NIST_MFA,)
    assert settings_mod.Settings().saml_mfa_classes == ""
    assert saml.mfa_classes(settings_mod.Settings()) == (NIST_MFA,)


def test_a_sign_in_with_the_multi_factor_class_is_accepted(app, idp):
    b = browser(app)
    req = start(b)
    assert finish(b, idp, req.get("ID"), authn_class=NIST_MFA).status_code == 302
    assert signed_in(b)


@pytest.mark.parametrize("cls", [PASSWORD_TRANSPORT, "urn:oasis:names:tc:SAML:2.0:ac:classes:Password", ""])
def test_a_sign_in_without_the_multi_factor_class_is_refused_and_makes_no_session(app, idp, pool, cls):
    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT count(*) FROM oap.sessions")
    b = browser(app)
    req = start(b)
    r = finish(b, idp, req.get("ID"), authn_class=cls)
    assert r.status_code == 403 and "multi-factor" in r.json()["message"], r.text
    assert not [h for h in r.headers.get_list("set-cookie") if "oap_session=" in h]
    assert not signed_in(b)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.sessions") == before


def test_a_sign_in_without_multi_factor_is_kept_as_a_refused_try(app, idp, pool):
    """#103 R95 (3): the refused sign-in is recorded as a refused try (R108), by source address, never by who it named."""
    from oap.audit import refused
    with pool.tx(readonly=True) as tx:
        top = tx.val("SELECT coalesce(max(id), 0) FROM oap.refused_tries")
    b = browser(app)
    req = start(b)
    r = finish(b, idp, req.get("ID"), authn_class=PASSWORD_TRANSPORT)
    assert r.status_code == 403 and "multi-factor" in r.json()["message"], r.text
    with pool.tx(readonly=True) as tx:
        rows = [dict(x) for x in tx.all("SELECT * FROM oap.refused_tries WHERE id > :t ORDER BY id", t=top)]
    assert [x["kind"] for x in rows] == [refused.KIND_SIGNIN]
    assert rows[0]["who_kind"] == "source" and rows[0]["route"].startswith("POST /auth/saml/")


def test_an_empty_setting_never_turns_the_check_off(cfg, idp):
    from oap.main import create_app
    a = create_app(dataclasses.replace(cfg, saml_mfa_classes="   "))
    b = browser(a)
    req = start(b)
    assert finish(b, idp, req.get("ID"), authn_class=PASSWORD_TRANSPORT).status_code == 403


def test_a_customer_list_replaces_the_default(cfg, idp):
    """Each installation lists the values its own provider sends for multi-factor; only those then count."""
    from oap.main import create_app
    a = create_app(dataclasses.replace(cfg, saml_mfa_classes="https://refeds.org/profile/mfa  urn:example:mfa"))
    b = browser(a)
    req = start(b)
    assert finish(b, idp, req.get("ID"), authn_class="urn:example:mfa").status_code == 302
    b = browser(a)
    req = start(b)
    assert finish(b, idp, req.get("ID"), authn_class=NIST_MFA).status_code == 403


def test_the_setting_is_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("OAP_SAML_MFA_CLASSES", "urn:a urn:b")
    assert saml.mfa_classes(settings_mod.load(env_file="/nonexistent")) == ("urn:a", "urn:b")


# ------------------------------------------------------------------------------------- fresh sign-in (R42)
def test_the_request_forces_a_fresh_sign_in(app):
    req = start(browser(app))
    assert req.get("ForceAuthn") == "true" and req.get("IsPassive") is None


def test_the_providers_earlier_sign_in_is_refused(app, idp):
    b = browser(app)
    req = start(b)
    earlier = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)
    r = finish(b, idp, req.get("ID"), authn_instant=earlier)
    assert r.status_code == 403 and "fresh" in r.json()["message"], r.text
    assert not signed_in(b)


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


def test_a_pending_request_without_its_sent_time_is_refused(app, idp):
    req_id = saml.new_id()
    state = saml.pack_pending(app.state.pepper(), [
        {"rid": req_id, "next": "/", "passive": 0, "idp": idp.id, "exp": int(time.time()) + 600}])
    r = browser(app).post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                  in_response_to=req_id), "RelayState": req_id},
                          headers={"Cookie": "%s=%s" % (saml.REQ_COOKIE, state)})
    assert r.status_code == 403, r.text


# The provider's stable uid (R76): matching by the 'uid' attribute once binding is on is proved in
# test_signin_binding.py, which names 'uid' as the identifier in every test.
