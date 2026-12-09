# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A new, LOCKED release installation can be signed in to and given Core (work list D.4608; #103 R81, R93 (2)-(4), R94,
R115 (3)).

The chain, on an installation with a setup record whose write lock is on from the first start:

  1. the first start makes OAP_FIRST_ADMIN_EMAIL a site administrator (R81), registers the Host's key (R115 (3) (iii))
     and turns on the ONE provider the setup record names, its certificate being the one the record's check confirmed;
  2. that administrator signs in through that provider, with a multi-factor value the record lists (R95), while the lock
     stays on: the sign-in makes no account, it finds the one the start made;
  3. in that signed-in session the administrator uploads, approves and asks for a sealed Core package the Host's checked
     list names, which the lock lets through (R115 (3)), and asking for anything else is still refused;
  4. nothing else opens: a new API key is still refused under the lock.

Core's own check-in, with its write-lock credential, is what opens the lock; it has its own tests (test_write_lock.py).

The provider is the local test identity provider (tests/saml_idp_local.py), a stand-in: no real provider is contacted.
Runs against this file's own scratch database; touches no live system."""
import base64
import hashlib
import json
import os
import secrets
import sys
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conftest import write_lock_token  # noqa: E402
from oap import settings as settings_mod, start, writelock  # noqa: E402
from oap.auth import apikeys, saml, sessions, xmldsig  # noqa: E402
from saml_idp_local import LocalIdP, make_keypair, write_keypair  # noqa: E402
from test_packages_api import PACKAGES, WANTED, package  # noqa: E402

BASE = "https://testserver"
SP_ENTITY = BASE + "/auth/saml/metadata"
ACS = BASE + "/auth/saml/acs"
NIST_MFA = "urn:oasis:names:tc:SAML:2.0:post:ac:classes:nist-800-63:3"
ENTITY = "https://idp.customer-d4608.invalid/saml2/idp/metadata.php"
MD_URL = "https://idp.customer-d4608.invalid/saml2/idp/metadata.php?download"
FIRST_ADMIN = "first.admin@customer-d4608.invalid"
OAP_FP, STACK_FP = "a" * 64, "b" * 64
CORE, CORE_PERMS = "lxcore", ["api:entries.read", "api:entries.write"]
LIST = "/api/v2/oap/sealed-records/checked-list"


@pytest.fixture(scope="module", autouse=True)
def _setup_record_checked_elsewhere():
    """The record's completeness and the start-up refusal are tested in test_r93_handover.py (#103 R93 (2), (5)); this
    file uses a short record holding what the chain reads."""
    from oap.people import handover
    from oap.db import audit_account
    mp = pytest.MonkeyPatch()
    mp.setattr(handover, "start_check", lambda cfg: None)
    mp.setattr(audit_account, "start_check", lambda pool, cfg: [])
    yield
    mp.undo()


@pytest.fixture(scope="module")
def idp():
    return LocalIdP(ENTITY)


def _body(idp):
    return base64.b64encode(idp.cert.public_bytes(serialization.Encoding.DER)).decode()


@pytest.fixture(scope="module")
def locked_cfg(cfg, tmp_path_factory, idp):
    """The tests' installation, given a setup record, the provider's metadata address, the first administrator and the
    Host's key, and then LOCKED, as a new release installation is."""
    t = tmp_path_factory.mktemp("d4608")
    key, cert = make_keypair("LabLynx OAP test service provider")
    kp, cp = write_keypair(t, key, cert)
    der_fp = hashlib.sha256(idp.cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    record = {"installation": "d4608-locked",
              "setup_by": "setter@lablynx.invalid", "checked_by": "checker@lablynx.invalid",
              "provider": {"entityid": ENTITY, "check": {"way": "fingerprint", "confirmed_by": "checker@lablynx.invalid",
                                                         "confirmed_at": "2026-12-09T21:28:44Z", "fingerprint": der_fp}},
              "providers": [{"entityid": ENTITY, "mfa_values": [{"value": NIST_MFA, "meaning": "second factor entered"}],
                             "mfa_confirmation": "provider's letter, test binder"}],
              "first_admin": {"email": FIRST_ADMIN, "identity_confirmed_by": "contact@customer-d4608.invalid",
                              "identity_confirmed_at": "2026-12-09T00:00:00Z"},
              "first_records": {"oap": {"fingerprint": OAP_FP}, "stack": {"fingerprint": STACK_FP},
                                "approved_by": "checker@lablynx.invalid", "approved_at": "2026-12-09T00:00:00Z"}}
    path = t / "setup-record.json"
    path.write_text(json.dumps(record))
    c = settings_mod.Settings(**{**cfg.__dict__, "base_url": BASE, "saml_sp_key": kp, "saml_sp_crt": cp,
                                 "idp_metadata_url": MD_URL, "first_admin_email": FIRST_ADMIN,
                                 "host_key": secrets.token_hex(32),
                                 "extra": dict(cfg.extra, OAP_SETUP_RECORD_FILE=str(path))})
    # lock it now, as Core's credential would (a new installation starts locked, #103 R115 (1))
    from oap import db
    p = db.Pool(c.db_params(), size=1)
    try:
        num = writelock.parse_token(write_lock_token(cfg))[0]
        nonce = writelock.read_for_core(p, c, num)["number"]
        writelock.set_by_core(p, c, num, {"writes_until": "now", "number": nonce})
        assert writelock.is_locked(p, c)
    finally:
        p.close()
    return c


def _metadata(idp):
    return ('<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
            'xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s"><md:IDPSSODescriptor protocolSupportEnumeration='
            '"urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data>'
            '<ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
            '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/>'
            '</md:IDPSSODescriptor></md:EntityDescriptor>' % (ENTITY, _body(idp), idp.sso_url)).encode()


@pytest.fixture(scope="module")
def started(locked_cfg, pool, idp):
    """The first start, with the lock on. The provider's metadata is handed in."""
    done = start.run(locked_cfg, pool, lambda: apikeys.read_pepper(locked_cfg.api_key_pepper_file),
                     fetcher=lambda _url, allow_http=False: _metadata(idp))
    idp.id = done.get("record_provider")
    return done


@pytest.fixture(scope="module")
def app(locked_cfg, started):
    from oap.main import create_app
    return create_app(locked_cfg)


def _browser(app):
    from fastapi.testclient import TestClient
    return TestClient(app, base_url=BASE, follow_redirects=False)


def _sign_in(b, idp, email=FIRST_ADMIN, cls=NIST_MFA):
    r = b.get("/auth/saml/login?idp=%d" % idp.id)
    assert r.status_code == 302, r.text
    rid = xmldsig.parse(saml.inflate(parse_qs(urlparse(r.headers["location"]).query)["SAMLRequest"][0])).get("ID")
    return b.post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=rid,
                                                          email=email, authn_class=cls), "RelayState": rid})


def test_the_first_start_on_a_locked_installation_makes_the_administrator_and_turns_on_the_records_provider(
        started, pool, locked_cfg):
    assert started["first_admin"] and started["host_key"] and started.get("record_provider")
    with pool.tx(readonly=True) as tx:
        assert tx.one("SELECT entityid, enabled FROM oap.idps WHERE id = :i", i=started.get("record_provider")) == \
            {"entityid": ENTITY, "enabled": True}
        assert tx.val("SELECT is_sysadmin FROM oap.users WHERE email = :e", e=FIRST_ADMIN)
    assert writelock.is_locked(pool, locked_cfg)


@pytest.fixture(scope="module")
def admin_session(app, idp, pool, locked_cfg):
    b = _browser(app)
    with pool.tx(readonly=True) as tx:
        users = tx.val("SELECT count(*) FROM oap.users")
    r = _sign_in(b, idp)
    assert r.status_code == 302, r.text
    assert b.cookies.get(sessions.cookie_name(locked_cfg)), "no session cookie was set"
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.users") == users          # the sign-in made no account
    assert writelock.is_locked(pool, locked_cfg)
    token = b.get("/api/v2/oap/session").json()["csrf_token"]
    b.headers.update({"X-CSRF-Token": token, "Origin": BASE})
    return b


def test_the_first_administrator_signs_in_while_the_lock_is_on(admin_session, pool):
    me = admin_session.get("/api/v2/oap/session").json()
    with pool.tx(readonly=True) as tx:
        uid = tx.val("SELECT id FROM oap.users WHERE email = :e", e=FIRST_ADMIN)
    assert me["userid"] == uid and me["is_sysadmin"] == 1 and me["via"] == "session" and me["can_write"] == 1


def test_in_that_session_the_listed_core_package_is_uploaded_approved_and_asked_for_under_the_lock(
        admin_session, locked_cfg, pool):
    host = {"Authorization": locked_cfg.host_key}
    r = admin_session.put(LIST, headers=host, json={
        "records": {"oap": OAP_FP, "stack": STACK_FP},
        "list": [{"app": "lablynx-oap", "version": "1.0.0", "manifest_fingerprint": None, "permissions": []},
                 {"app": CORE, "version": "3.0.3", "manifest_fingerprint": "c" * 64, "permissions": CORE_PERMS}]})
    assert r.status_code == 200, r.text                         # the Host's report: its key, made at the first start
    up = admin_session.post(PACKAGES, files={"file": ("core.oappkg", package(CORE, "3.0.3", tuple(CORE_PERMS)),
                                                      "application/octet-stream")})
    assert up.status_code == 201, up.text
    pkg = up.json()
    ok = admin_session.post("%s/%d/approve" % (PACKAGES, pkg["id"]), json={"permissions": pkg["permissions"],
                                                                         "asks": pkg.get("asks", [])})
    assert ok.status_code == 200, ok.text
    w = admin_session.put("%s/%s" % (WANTED, CORE), json={"package_id": pkg["id"]})
    assert w.status_code == 200, w.text
    # a package the list doesn't name is still refused with the lock's answer
    other = admin_session.post(PACKAGES, files={"file": ("x.oappkg", package("someone-else", "1.0.0"),
                                                         "application/octet-stream")})
    assert other.status_code == 403 and other.json()["message"] == writelock.LOCKED_MESSAGE, other.text
    assert writelock.is_locked(pool, locked_cfg)


def test_nothing_else_opens_a_new_api_key_is_still_refused(admin_session, pool, locked_cfg):
    r = admin_session.post("/api/v2/apikeys", json={"name": "mine", "canwrite": 1})
    assert r.status_code == 403 and r.json()["message"] == writelock.LOCKED_MESSAGE, r.text
    assert writelock.is_locked(pool, locked_cfg)
