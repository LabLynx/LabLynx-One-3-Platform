# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An access grant's approval records the sign-in class the provider reported, never "multi-factor" (work list D.4714;
#103 R114 (8) (b), R95 as revised in v41).

John Jones, Home task 1353 question 705, 2026-12-10: "Record the provider's class" ("An audit record must say only what is
true"). Since v41 the platform enforces no multi-factor class (D.4712), so the words "multi-factor sign-in" in the
approval's proof claimed something the session no longer proves.

Proved end to end through HTTP against the local test identity provider (tests/saml_idp_local.py):

  * an approver signed in with a password-only class: the proof names that class and never says multi-factor;
  * the same approver signed in twice with two classes: each approval names the class of the session it was made in,
    not the latest sign-in's;
  * a session with no sign-in entry on record (made without a provider): the proof says the class is not on record,
    and claims none;
  * the API catalog's approval row (docs/design/endpoints.json, docs/api-contract.json, operations.json) and the
    Administrator Guide (docs/admin-guide.md, "Approve") say the same.
Runs against this file's own scratch database; touches no live system."""
import datetime as dt
import json
import os
import sys
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap import settings as settings_mod  # noqa: E402
from oap.auth import apikeys, saml, sessions, xmldsig  # noqa: E402
from oap.auth.saml import CODE_REDIRECT  # noqa: E402
from saml_idp_local import LocalIdP, make_keypair, write_keypair  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BASE = "https://testserver"
SP_ENTITY = BASE + "/auth/saml/metadata"
ACS = BASE + "/auth/saml/acs"
NIST_MFA = "urn:oasis:names:tc:SAML:2.0:post:ac:classes:nist-800-63:3"
PASSWORD_TRANSPORT = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
UTC = dt.timezone.utc


@pytest.fixture(scope="module", autouse=True)
def _setup_record_checked_elsewhere():
    """The setup record's completeness is tested in test_r93_handover.py; this file uses a short one."""
    from oap.people import handover
    mp = pytest.MonkeyPatch()
    mp.setattr(handover, "start_check", lambda cfg: None)
    yield
    mp.undo()


@pytest.fixture(scope="module")
def cfg(scratchdb, tmp_path_factory):
    t = tmp_path_factory.mktemp("d4714")
    key, cert = make_keypair("LabLynx OAP test service provider")
    kp, cp = write_keypair(t, key, cert)
    c = settings_mod.Settings(database_url="postgresql:///%s" % scratchdb, api_key_pepper_file=str(t / "pepper"),
                              files_root=str(t / "files"), base_url=BASE, timezone="America/Chicago", pool_size=4,
                              rate_burst=0, saml_sp_key=kp, saml_sp_crt=cp)
    apikeys.make_pepper_file(c.api_key_pepper_file)
    return c


@pytest.fixture(scope="module")
def record(cfg, world, tmp_path_factory):
    rec = {"installation": "d4714-test",
           "access": {"requesters": [{"name": "Alice Test", "email": "alice@example.com", "contact": "+1 555 0100"}],
                      "approvers": [{"name": "Bob Test", "email": "bob@example.com",
                                     "code_to": {"method": "mail", "address": "bob-codes@example.com"}},
                                    {"name": "Bea Test", "email": "bea@example.com",
                                     "code_to": {"method": "mail", "address": "bea-codes@example.com"}}]}}
    path = tmp_path_factory.mktemp("setup") / "setup-record.json"
    path.write_text(json.dumps(rec))
    cfg.extra["OAP_SETUP_RECORD_FILE"] = str(path)
    yield rec
    cfg.extra.pop("OAP_SETUP_RECORD_FILE", None)


@pytest.fixture(scope="module")
def idp(pool, world):
    i = LocalIdP()
    with pool.tx() as tx:
        i.install(tx, binding=CODE_REDIRECT)
    return i


@pytest.fixture(scope="module")
def app(cfg, world, idp, record):
    from oap.main import create_app
    return create_app(cfg)


def _browser(app):
    from fastapi.testclient import TestClient
    return TestClient(app, base_url=BASE, follow_redirects=False)


def _sign_in(app, idp, email, cls):
    """A browser signed in through the provider, which reported `cls`."""
    b = _browser(app)
    r = b.get("/auth/saml/login")
    assert r.status_code == 302, r.text
    req = xmldsig.parse(saml.inflate(parse_qs(urlparse(r.headers["location"]).query)["SAMLRequest"][0]))
    r = b.post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=req.get("ID"),
                                                       email=email, authn_class=cls), "RelayState": req.get("ID")})
    assert r.status_code == 302, r.text
    s = b.get("/api/v2/oap/session")
    assert s.status_code == 200, s.text
    b.headers.update({"X-CSRF-Token": s.json()["csrf_token"], "Origin": BASE})
    return b


def _no_provider_session(app, pool, cfg, world, who):
    """A session made without any sign-in through a provider, so no sign-in entry is on record for it."""
    b = _browser(app)
    with pool.tx() as tx:
        cookie = sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users[who], world.teams["A"])
    b.cookies.set(sessions.cookie_name(cfg), cookie)
    s = b.get("/api/v2/oap/session")
    assert s.status_code == 200, s.text
    b.headers.update({"X-CSRF-Token": s.json()["csrf_token"], "Origin": BASE})
    return b


def _ask(b):
    r = b.post("/api/v2/oap/access-grants", json={"reason": "audit of team A", "access": {
        "routes": [{"method": "GET", "path": "/api/v2/users/{id}"}], "scope": {"site": True}},
        "ends_at": (dt.datetime.now(UTC) + dt.timedelta(hours=1)).isoformat()})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _approve(b, gid):
    r = b.post("/api/v2/oap/access-grants/%d/approval" % gid)
    assert r.status_code == 200, r.text
    return r.json()["approval"]


def test_the_proof_names_the_class_the_provider_reported_and_never_says_multi_factor(app, idp, pool, cfg, world):
    alice = _no_provider_session(app, pool, cfg, world, "alice")
    bob = _sign_in(app, idp, "bob@example.com", PASSWORD_TRANSPORT)
    proof = _approve(bob, _ask(alice))
    assert proof["authn_class"] == [PASSWORD_TRANSPORT], proof
    assert PASSWORD_TRANSPORT in proof["how"], proof
    assert "multi-factor" not in proof["how"].lower(), proof


def test_each_approval_names_the_class_of_its_own_session_not_the_latest_sign_in(app, idp, pool, cfg, world):
    alice = _no_provider_session(app, pool, cfg, world, "alice")
    first = _sign_in(app, idp, "bob@example.com", NIST_MFA)
    _later = _sign_in(app, idp, "bob@example.com", PASSWORD_TRANSPORT)      # the latest sign-in is password-only
    proof = _approve(first, _ask(alice))
    assert proof["authn_class"] == [NIST_MFA], proof
    proof = _approve(_later, _ask(alice))
    assert proof["authn_class"] == [PASSWORD_TRANSPORT], proof


def test_a_session_with_no_sign_in_on_record_claims_no_class(app, idp, pool, cfg, world):
    alice = _no_provider_session(app, pool, cfg, world, "alice")
    bea = _no_provider_session(app, pool, cfg, world, "bea")
    proof = _approve(bea, _ask(alice))
    assert proof["authn_class"] is None, proof
    assert "not on record" in proof["how"], proof
    assert "multi-factor" not in proof["how"].lower(), proof


def test_the_sign_in_entry_names_its_session_only_by_a_hash():
    """The entry ties the sign-in to its session without the cookie or the value the sessions table finds it by."""
    cookie = "c" * 43
    ref = sessions.signin_reference(sessions.hash_cookie(cookie))
    assert ref not in (cookie, sessions.hash_cookie(cookie).hex()) and len(ref) == 32


def _x48(entries):
    for e in entries:
        if e.get("method") == "POST" and e.get("path") == "/api/v2/oap/access-grants/{id}/approval":
            return e
    raise AssertionError("the catalog has no approval row")


@pytest.mark.parametrize("path,field", [("docs/design/endpoints.json", "perm"), ("docs/api-contract.json", "perm"),
                                        ("oap/apidocs/operations.json", "who")])
def test_the_catalogs_approval_row_says_the_class_is_recorded_not_multi_factor(path, field):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        data = json.load(fh)
    entries = data if isinstance(data, list) else next(v for v in data.values() if isinstance(v, list))
    text = _x48(entries)[field]
    assert "multi-factor" not in text.lower(), text
    assert "sign-in class the provider reported" in text, text


def test_the_administrator_guide_says_the_proof_records_the_providers_class():
    with open(os.path.join(ROOT, "docs", "admin-guide.md"), encoding="utf-8") as fh:
        text = " ".join(fh.read().split())
    i = text.index("**Approve.**")
    approve = text[i:text.index("**End.**", i)]
    assert "the sign-in class the provider reported for the approver's sign-in (`approval.authn_class`)" in approve
    assert "or that none is on record for that session" in approve and "multi-factor" not in approve.lower()
