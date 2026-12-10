# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Single sign-on reuses the identity provider's session, and the platform does not decide whether a sign-in used more
than one factor (work list D.4711, D.4712; #103 R42, R95 as revised in v41).

John Jones, 2026-12-09 9:45 PM CST: "the whole point of SSO is that you sign in one time and you can go from site to site
without the need to login again." And 9:47 PM CST: "MFA is controlled in OpenSocial and the customer can and should
determine if they want MFA or not. That is not an enforcement you can dictate."

So, proved here end to end through HTTP against the local test identity provider (tests/saml_idp_local.py):

  * no request carries ForceAuthn, and none is passive;
  * an answer from the provider's earlier session (an AuthnInstant hours before our request) is accepted;
  * an answer whatever AuthnContextClassRef it carries, a password-only one included, is accepted, and the sign-in's
    audit entry records the class the provider reported, so the customer can see it;
  * on an installation with a setup record, a provider with no multi-factor values listed still signs people in;
  * every other check still refuses: a bad signature, another audience, a replay, an answer to another request, an
    expired answer, the provider's ended session (SessionNotOnOrAfter), a missing sign-in time and one more than 60
    seconds ahead of the server's clock."""
import dataclasses
import datetime as dt
import json
import os
import sys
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
PASSWORD = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"


@pytest.fixture(scope="module")
def cfg(scratchdb, tmp_path_factory):
    t = tmp_path_factory.mktemp("reuse")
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


def start(b, **params):
    r = b.get("/auth/saml/login", params=params or None)
    assert r.status_code == 302, r.text
    return xmldsig.parse(saml.inflate(parse_qs(urlparse(r.headers["location"]).query)["SAMLRequest"][0]))


def finish(b, idp, rid, **kw):
    kw.setdefault("email", "alice@example.com")
    return b.post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=rid, **kw),
                             "RelayState": rid})


def signed_in(b):
    return b.get("/api/v2/oap/session").status_code == 200


def _now():
    return dt.datetime.now(dt.timezone.utc)


# ------------------------------------------------------------------------------------------- no ForceAuthn
def test_no_request_carries_force_authn_and_none_is_passive(app):
    for params in ({}, {"next": "/new-ui/?tab=2"}):
        req = start(browser(app), **params)
        assert req.get("ForceAuthn") is None and req.get("IsPassive") is None
    text = saml.authn_request(saml.sp_from_settings(app.state.settings),
                              type("P", (), {"sso": (saml.BINDING_REDIRECT, "https://x.invalid/")})(), "_r1")
    assert "ForceAuthn" not in text and "IsPassive" not in text


# ------------------------------------------------------------------------------------------- session reuse
@pytest.mark.parametrize("ago", [dt.timedelta(minutes=5), dt.timedelta(hours=3)])
def test_an_answer_from_a_reused_provider_session_is_accepted(app, idp, ago):
    """A person already signed in to OpenSocial at another site opens this one: OpenSocial answers from that session, so
    its AuthnInstant is before our request. That is the point of single sign-on, and it is accepted."""
    b = browser(app)
    req = start(b)
    r = finish(b, idp, req.get("ID"), authn_instant=_now() - ago, authn_class=NIST_MFA)
    assert r.status_code == 302, r.text
    assert signed_in(b)


# ------------------------------------------------------------------------------------------- no MFA enforcement
@pytest.mark.parametrize("cls", [PASSWORD_TRANSPORT, PASSWORD, NIST_MFA, "urn:example:customer-own-class"])
def test_any_class_is_accepted_and_the_audit_entry_records_it(app, idp, pool, world, cls):
    b = browser(app)
    req = start(b)
    r = finish(b, idp, req.get("ID"), authn_class=cls, authn_instant=_now() - dt.timedelta(minutes=30))
    assert r.status_code == 302, r.text
    assert signed_in(b)
    with pool.tx(readonly=True) as tx:
        row = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'auth.signin' ORDER BY id DESC LIMIT 1")
    assert row["detail"]["authn_class"] == [cls], row["detail"]


def test_the_setting_that_used_to_name_the_multi_factor_values_refuses_nothing(cfg, idp, world):
    from oap.main import create_app
    a = create_app(dataclasses.replace(cfg, saml_mfa_classes="urn:example:only-this"))
    b = browser(a)
    req = start(b)
    assert finish(b, idp, req.get("ID"), authn_class=PASSWORD_TRANSPORT).status_code == 302


def test_with_a_setup_record_a_provider_with_no_listed_values_signs_people_in(cfg, idp, world, tmp_path):
    """The setup record may still carry multi-factor notes for a provider, but nothing requires them (#103 R95, v41)."""
    from unittest import mock
    from oap.main import create_app
    path = tmp_path / "setup-record.json"
    path.write_text(json.dumps({"installation": "d4711", "providers": [{"entityid": idp.entityid, "mfa_values": []}]}))
    c = settings_mod.Settings(**{**cfg.__dict__, "extra": dict(cfg.extra, OAP_SETUP_RECORD_FILE=str(path))})
    with mock.patch("oap.db.audit_account.start_check", lambda pool, cfg: []):
        a = create_app(c)
    b = browser(a)
    req = start(b)
    assert finish(b, idp, req.get("ID"), authn_class=PASSWORD_TRANSPORT).status_code == 302


def test_turning_a_provider_on_needs_no_listed_multi_factor_values():
    """R93 (3)'s check of the certificate stays; the multi-factor condition is gone."""
    import base64
    import hashlib
    from oap.people import setup_record as SR
    cert = base64.b64encode(b"d4711 certificate").decode()
    fp = hashlib.sha256(base64.b64decode(cert)).hexdigest()
    rec = {"providers": [{"entityid": "https://idp.d4711.invalid/", "mfa_values": []}]}
    body = {"check": {"way": "fingerprint", "confirmed_by": "checker@example.com",
                      "confirmed_at": _now().isoformat(), "fingerprint": fp}}
    got = SR.require_check(rec, None, body, "https://idp.d4711.invalid/", [cert], changer_email="admin@example.com")
    assert got["fingerprint"] == fp
    with pytest.raises(Exception) as e:                  # the certificate check itself still refuses
        SR.require_check(rec, None, dict(body, check=dict(body["check"], fingerprint="0" * 64)),
                         "https://idp.d4711.invalid/", [cert], changer_email="admin@example.com")
    assert "other values" in str(getattr(e.value, "message", e.value))


# ------------------------------------------------------------------------------------------- every other check stays
def _refused(b, r):
    assert r.status_code in (400, 403), r.text
    assert not signed_in(b)


def test_a_bad_signature_is_refused(app, idp):
    b = browser(app)
    req = start(b)
    _refused(b, finish(b, idp, req.get("ID"), key=make_keypair("someone else")[0]))


def test_another_audience_is_refused(app, idp):
    b = browser(app)
    req = start(b)
    _refused(b, finish(b, idp, req.get("ID"), audience="https://other.invalid/metadata"))


def test_an_answer_to_another_request_is_refused(app, idp):
    b = browser(app)
    start(b)
    _refused(b, finish(b, idp, saml.new_id()))


def test_a_replayed_answer_is_refused(app, idp):
    b = browser(app)
    req = start(b)
    resp = idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=req.get("ID"), email="alice@example.com",
                        authn_instant=_now() - dt.timedelta(hours=1))
    assert b.post(ACS, data={"SAMLResponse": resp, "RelayState": req.get("ID")}).status_code == 302
    b2 = browser(app)
    req2 = start(b2)
    r = b2.post(ACS, data={"SAMLResponse": resp, "RelayState": req2.get("ID")})
    _refused(b2, r)


def test_an_expired_answer_is_refused(app, idp):
    b = browser(app)
    req = start(b)
    _refused(b, finish(b, idp, req.get("ID"), now=_now() - dt.timedelta(minutes=30), lifetime=60))


def test_the_providers_ended_session_is_refused(app, idp):
    b = browser(app)
    req = start(b)
    r = finish(b, idp, req.get("ID"), authn_instant=_now() - dt.timedelta(hours=2),
               session_not_on_or_after=_now() - dt.timedelta(minutes=10))
    _refused(b, r)
    assert "session has ended" in r.json()["message"]


def test_a_missing_sign_in_time_is_refused(app, idp):
    b = browser(app)
    req = start(b)
    _refused(b, finish(b, idp, req.get("ID"), authn_instant=False))


def test_a_sign_in_time_more_than_sixty_seconds_ahead_is_refused(app, idp):
    b = browser(app)
    req = start(b)
    _refused(b, finish(b, idp, req.get("ID"), authn_instant=_now() + dt.timedelta(seconds=90)))
