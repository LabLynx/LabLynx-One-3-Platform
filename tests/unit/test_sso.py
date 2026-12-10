# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""Single sign-on end to end through HTTP, against a local test identity provider
(tests/saml_idp_local.py) that signs its own assertions with a throwaway key. Nothing is sent to a
real identity provider: the browser's part (carrying the request out and the response back) is
played by the test client."""
from conftest import open_write_lock  # noqa: E402
from oap.auth.saml import CODE_POST, CODE_REDIRECT
import base64
import datetime as dt
import os
import sys
import types
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import settings as settings_mod  # noqa: E402
from oap.auth import apikeys, saml, xmldsig  # noqa: E402
from saml_idp_local import LocalIdP, make_keypair, write_keypair  # noqa: E402
import saml_vectors  # noqa: E402

BASE = "https://testserver"
SP_ENTITY = BASE + "/auth/saml/metadata"
ACS = BASE + "/auth/saml/acs"
SLS = BASE + "/auth/saml/sls"


@pytest.fixture(scope="module")
def cfg(scratchdb, tmp_path_factory):
    t = tmp_path_factory.mktemp("occsso")
    key, cert = make_keypair("LabLynx OAP test service provider")
    kp, cp = write_keypair(t, key, cert)
    c = settings_mod.Settings(database_url="postgresql:///%s" % scratchdb, api_key_pepper_file=str(t / "pepper"),
                              files_root=str(t / "files"), base_url=BASE, timezone="America/Chicago", pool_size=4,
                              rate_burst=0, saml_sp_key=kp, saml_sp_crt=cp)
    apikeys.make_pepper_file(c.api_key_pepper_file)
    c.write_lock_record_file = str(t / "write-lock-record.json")      # #103 R115: the tests' installation is open
    open_write_lock(c)
    c.sp_cert = cert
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
    """A fresh browser: its own cookie jar, redirects not followed (the test plays them)."""
    from fastapi.testclient import TestClient
    return TestClient(app, base_url=BASE, follow_redirects=False)


def start(b, **params):
    r = b.get("/auth/saml/login", params=params)
    assert r.status_code == 302, r.text
    loc = urlparse(r.headers["location"])
    q = parse_qs(loc.query)
    req = xmldsig.parse(saml.inflate(q["SAMLRequest"][0]))
    return r, loc, q, req


def finish(b, idp, rid, **kw):
    kw.setdefault("email", "alice@example.com")
    return b.post("/auth/saml/acs", data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                       in_response_to=rid, **kw),
                                          "RelayState": rid})


def set_cookie_header(r, name):
    return [h for h in r.headers.get_list("set-cookie") if h.startswith(name + "=")]


# ------------------------------------------------------------------------- the happy path
def test_signed_assertion_signs_the_person_in(app, idp, world, cfg, pool):
    b = browser(app)
    r, loc, q, req = start(b, next="/experiments.php?mode=view&id=5")
    # sign-in starts with a signed AuthnRequest to the provider's sign-in address, for this ACS, not passive
    assert "%s://%s%s" % (loc.scheme, loc.netloc, loc.path) == idp.sso_url
    assert req.is_(saml.SAMLP, "AuthnRequest") and req.get("AssertionConsumerServiceURL") == ACS
    assert req.get("IsPassive") is None
    assert req.find(saml.SAML, "Issuer").text() == SP_ENTITY
    assert q["RelayState"] == [req.get("ID")]
    raw = saml.raw_query_parts(loc.query)
    signed = "SAMLRequest=%s&RelayState=%s&SigAlg=%s" % (raw["SAMLRequest"], raw["RelayState"], raw["SigAlg"])
    sig = base64.b64decode(q["Signature"][0])
    assert xmldsig.verify_raw([cfg.sp_cert], q["SigAlg"][0], sig, signed.encode())
    pending = set_cookie_header(r, saml.REQ_COOKIE)[0].lower()
    assert "httponly" in pending and "secure" in pending and "samesite=none" in pending
    # then the provider's signed answer sets the session cookie and returns to the page
    r = finish(b, idp, req.get("ID"))
    assert r.status_code == 302, r.text
    assert r.headers["location"] == "/experiments.php?mode=view&id=5"
    cookie = set_cookie_header(r, "oap_session")[0]
    low = cookie.lower()
    assert "httponly" in low and "secure" in low and "samesite=lax" in low and "path=/" in low
    # a browser session cookie (no expiry date): the browser drops it when it quits; the server's own idle and total
    # limits end the session whatever the browser does (Security & Compliance Guide, Sign-in and sessions; D.4723)
    assert "max-age" not in low and "expires=" not in low, cookie
    s = b.get("/api/v2/oap/session")
    assert s.status_code == 200, s.text
    assert s.json()["userid"] == world.users["alice"] and s.json()["via"] == "session"
    assert s.json()["team"] == world.teams["A"] and s.json()["csrf_token"]
    with pool.tx() as tx:
        row = tx.one("SELECT s.idp_id, s.saml_name_id, s.saml_session_index FROM oap.sessions s "
                     "WHERE s.user_id = :u ORDER BY created_at DESC LIMIT 1", u=world.users["alice"])
        ident = tx.val("SELECT count(*) FROM oap.user_identities WHERE user_id = :u AND idp_id = :i",
                       u=world.users["alice"], i=idp.id)
        ev = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'auth.signin' AND actor_user_id = :u",
                    u=world.users["alice"])
    assert row["idp_id"] == idp.id and row["saml_name_id"] and row["saml_session_index"]
    assert ident == 1 and ev >= 1


def test_an_install_that_names_its_cookie_path_keeps_the_cookie_there(app, idp, cfg, monkeypatch):
    monkeypatch.setattr(cfg, "session_cookie_path", "/somewhere")
    b = browser(app)
    _r, _l, _q, req = start(b, next="/")
    r = finish(b, idp, req.get("ID"))
    cookie = set_cookie_header(r, "oap_session")[0]
    assert "path=/somewhere" in cookie.lower() and "domain=" not in cookie.lower()
    value = cookie.split(";")[0].split("=", 1)[1]
    from fastapi.testclient import TestClient
    other = TestClient(app, base_url=BASE, follow_redirects=False)
    other.cookies.set("oap_session", value)
    token = other.get("/api/v2/oap/session").json()["csrf_token"]
    gone = other.delete("/api/v2/oap/session", headers={"X-CSRF-Token": token})
    cleared = set_cookie_header(gone, "oap_session")[0].lower()
    assert gone.status_code == 200 and "path=/somewhere" in cleared     # sign-out clears the cookie it set


def test_email_is_matched_without_regard_to_case(app, idp, world):
    b = browser(app)
    _r, _l, _q, req = start(b)
    r = finish(b, idp, req.get("ID"), email="BOB@Example.COM")
    assert r.status_code == 302 and r.headers["location"] == "/admin/"      # no next: LabLynx OAP Admin (D.4030)
    assert b.get("/api/v2/oap/session").json()["userid"] == world.users["bob"]


def _two_team_person(pool, world, email):
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, 'Hint', 'Test', true) RETURNING id", e=email)
        for t in ("A", "B"):
            tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=world.teams[t])
    return uid


def test_a_first_sign_in_starts_in_the_team_the_application_names(app, idp, world, pool):
    """A person the platform has never seen, sent by LabLynx.One with their last team on 2.x,
    starts in that team, not their first; once the platform has a session of theirs, that session's team wins."""
    _two_team_person(pool, world, "hint-b@example.com")
    b = browser(app)
    _r, _l, _q, req = start(b, team=world.teams["B"])
    assert finish(b, idp, req.get("ID"), email="hint-b@example.com").status_code == 302
    assert b.get("/api/v2/oap/session").json()["team"] == world.teams["B"]
    b2 = browser(app)                       # seen now: the latest session's team, whatever is named
    _r, _l, _q, req = start(b2, team=world.teams["A"])
    assert finish(b2, idp, req.get("ID"), email="hint-b@example.com").status_code == 302
    assert b2.get("/api/v2/oap/session").json()["team"] == world.teams["B"]


def test_a_named_team_the_person_is_not_in_opens_nothing(app, idp, world, pool):
    _two_team_person(pool, world, "hint-c@example.com")
    b = browser(app)
    _r, _l, _q, req = start(b, team=world.teams["C"])
    assert finish(b, idp, req.get("ID"), email="hint-c@example.com").status_code == 302
    assert b.get("/api/v2/oap/session").json()["team"] == min(world.teams["A"], world.teams["B"])
    b2 = browser(app)                       # and with no team named, as before: the first team
    _two_team_person(pool, world, "hint-d@example.com")
    _r, _l, _q, req = start(b2)
    assert finish(b2, idp, req.get("ID"), email="hint-d@example.com").status_code == 302
    assert b2.get("/api/v2/oap/session").json()["team"] == min(world.teams["A"], world.teams["B"])


def test_a_response_signed_as_a_whole_is_accepted(app, idp, world):
    b = browser(app)
    _r, _l, _q, req = start(b)
    r = finish(b, idp, req.get("ID"), sign="response", email="bea@example.com")
    assert r.status_code == 302, r.text
    assert b.get("/api/v2/oap/session").json()["userid"] == world.users["bea"]


# ------------------------------------------------------------------------------ refusals
def _refused(app, idp, status=403, words=None, **kw):
    b = browser(app)
    _r, _l, _q, req = start(b)
    r = finish(b, idp, req.get("ID"), **kw)
    assert r.status_code == status, r.text
    assert not set_cookie_header(r, "oap_session")
    if words:
        assert words in r.json()["message"], r.json()
    assert b.get("/api/v2/oap/session").status_code == 401
    return r


def test_forged_signature_is_refused(app, idp):
    forger = LocalIdP(entityid=idp.entityid)          # same name, a key the site does not trust
    _refused(app, idp, words="signature", key=forger.key)


def test_unsigned_assertion_is_refused(app, idp):
    _refused(app, idp, words="not signed", sign="none")


def test_changed_after_signing_is_refused(app, idp):
    b = browser(app)
    _r, _l, _q, req = start(b)
    xml_text = idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=req.get("ID"), raw=True)
    xml_text = xml_text.replace("alice@example.com", "sys@example.com")       # a sysadmin, after signing
    r = b.post("/auth/saml/acs", data={"SAMLResponse": base64.b64encode(xml_text.encode()).decode(),
                                       "RelayState": req.get("ID")})
    assert r.status_code == 403 and "digest" in r.json()["message"]


def test_wrapped_second_assertion_is_refused(app, idp):
    """Signature wrapping: a valid signed assertion plus an unsigned one naming someone else."""
    b = browser(app)
    _r, _l, _q, req = start(b)
    _aid, evil = idp.assertion_xml(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=req.get("ID"),
                                   email="sys@example.com")
    r = finish(b, idp, req.get("ID"), extra_assertion=evil)
    assert r.status_code == 400 and "exactly one assertion" in r.json()["message"]


def test_wrong_audience_is_refused(app, idp):
    _refused(app, idp, words="audience", audience="https://somewhere-else.invalid/sp")


def test_wrong_recipient_is_refused(app, idp):
    _refused(app, idp, words="bearer", recipient="https://somewhere-else.invalid/acs")


def test_expired_assertion_is_refused(app, idp):
    old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)
    _refused(app, idp, words="expired", now=old)


def test_not_yet_valid_assertion_is_refused(app, idp):
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)
    _refused(app, idp, now=later)


def test_untrusted_issuer_is_refused(app, idp):
    _refused(app, idp, words="does not trust", issuer="https://unknown-idp.invalid/metadata")


def test_a_person_in_no_team_is_refused_and_given_no_session(app, idp, world, pool):
    """User Manual, Signing in: "Your account exists but belongs to no team." The account is real, the identity
    provider vouches for it, and the platform still refuses: the refusal names the missing team, sets no session
    cookie and leaves no session row. The only thing missing is the team: once an administrator adds the person to
    one, the same sign-in succeeds, so the refusal is about membership and not about the account."""
    email = "no-team-p5@example.com"
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, 'Nora', 'Teamless', true) "
                     "RETURNING id", e=email)
        assert tx.val("SELECT count(*) FROM oap.memberships WHERE user_id = :u", u=uid) == 0
    _refused(app, idp, words="not a member of any team", email=email)
    with pool.tx() as tx:
        sessions = tx.val("SELECT count(*) FROM oap.sessions WHERE user_id = :u", u=uid)
    assert sessions == 0
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=world.teams["A"])
    b = browser(app)
    _r, _l, _q, req = start(b)
    assert finish(b, idp, req.get("ID"), email=email).status_code == 302
    assert b.get("/api/v2/oap/session").json()["team"] == world.teams["A"]


def test_unknown_email_is_refused(app, idp):
    _refused(app, idp, words="no LabLynx.One account", email="nobody@example.com")


def test_replayed_assertion_is_refused(app, idp):
    b = browser(app)
    _r, _l, _q, req = start(b)
    b64 = idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=req.get("ID"))
    assert b.post("/auth/saml/acs", data={"SAMLResponse": b64, "RelayState": req.get("ID")}).status_code == 302
    # the same assertion again, from a browser that started the same sign-in (an attacker who copied both)
    forged_state = saml.pack_pending(app.state.pepper(), [
        {"rid": req.get("ID"), "next": "/", "passive": 0, "idp": idp.id, "at": 0, "exp": 4102444800}])
    r = browser(app).post("/auth/saml/acs", data={"SAMLResponse": b64, "RelayState": req.get("ID")},
                          headers={"Cookie": "%s=%s" % (saml.REQ_COOKIE, forged_state)})
    assert r.status_code == 403 and "already been used" in r.json()["message"]


def test_response_for_a_sign_in_this_browser_did_not_start_is_refused(app, idp):
    b = browser(app)
    _r, _l, _q, req = start(b)
    stranger = browser(app)                            # login CSRF: someone else's response in my browser
    r = finish(stranger, idp, req.get("ID"))
    assert r.status_code == 403 and "started in this browser" in r.json()["message"]
    r = finish(b, idp, "_not-a-request-we-sent")       # unsolicited
    assert r.status_code == 403


def test_document_type_declarations_are_refused(app, idp):
    b = browser(app)
    _r, _l, _q, req = start(b)
    xml_text = idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=req.get("ID"), raw=True)
    bomb = '<!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>' + xml_text
    r = b.post("/auth/saml/acs", data={"SAMLResponse": base64.b64encode(bomb.encode()).decode(),
                                       "RelayState": req.get("ID")})
    assert r.status_code == 400 and "document type" in r.json()["message"]


def test_open_redirects_are_refused(app):
    b = browser(app)
    for bad in ("https://evil.invalid/", "//evil.invalid/x", "/\\evil.invalid", "javascript:alert(1)"):
        assert b.get("/auth/saml/login", params={"next": bad}).status_code == 400
    assert b.get("/auth/saml/login", params={"next": BASE + "/ok?x=1"}).status_code == 302


# ------------------------------------------------------------ no passive sign-in (#103 R42)
def test_a_passive_sign_in_is_refused_and_nothing_is_sent_to_the_provider(app, idp):
    """Every sign-in is fresh and started by the person: passive=1 is refused, and no request is made."""
    b = browser(app)
    r = b.get("/auth/saml/login", params={"passive": 1, "next": "/new-ui/#/experiments"})
    assert r.status_code == 400 and "location" not in r.headers, r.text
    assert not set_cookie_header(r, saml.REQ_COOKIE)
    assert b.get("/api/v2/oap/session").status_code == 401


def test_no_sign_in_request_forces_a_new_sign_in_and_none_is_passive(app, idp):
    """D.4711 (#103 R42 v41; John Jones, 2026-12-09 9:45 PM CST: sign in once and go from site to site): this asserted
    ForceAuthn="true" until then, and now asserts no request carries it."""
    b = browser(app)
    _r, _l, _q, req = start(b, next="/new-ui/?tab=2")
    assert req.get("ForceAuthn") is None and req.get("IsPassive") is None
    with pytest.raises(saml.SamlError):
        saml.authn_request(saml.sp_from_settings(app.state.settings),
                           types.SimpleNamespace(sso=(saml.BINDING_REDIRECT, "https://x.invalid/")), "_r", passive=True)


def test_several_tabs_can_sign_in_at_once(app, idp, world):
    b = browser(app)
    _r, _l, _q, first = start(b, next="/one")
    _r, _l, _q, second = start(b, next="/two")
    assert finish(b, idp, first.get("ID")).headers["location"] == "/one"
    assert finish(b, idp, second.get("ID")).headers["location"] == "/two"


# ------------------------------------------------------------------------- HTTP-POST binding
def test_post_binding_provider_gets_a_signed_posted_request(app, idp, pool, cfg):
    other = LocalIdP(entityid="https://idp-post.test.invalid/metadata")
    with pool.tx() as tx:
        other.install(tx, binding=CODE_POST, name="Posting provider")
        # the person signing in was seen at the first provider, which would vouch for them: set it aside
        tx.run("UPDATE oap.idps SET enabled = false WHERE id = :i", i=idp.id)
    try:
        b = browser(app)
        r = b.get("/auth/saml/login", params={"idp": other.id})
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
        csp = r.headers["content-security-policy"]
        assert "form-action https://idp-post.test.invalid" in csp and "script-src 'self'" in csp and "nonce" not in csp
        assert 'action="%s"' % other.sso_url in r.text
        value = r.text.split('name="SAMLRequest" value="', 1)[1].split('"', 1)[0]
        req = xmldsig.parse(base64.b64decode(value))
        xmldsig.verify(req, [cfg.sp_cert])                     # signed inside the XML with the SP key
        r = b.post("/auth/saml/acs", data={"SAMLResponse": other.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                          in_response_to=req.get("ID")),
                                           "RelayState": req.get("ID")})
        assert r.status_code == 302
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.idps SET enabled = false WHERE id = :i", i=other.id)
            tx.run("UPDATE oap.idps SET enabled = true WHERE id = :i", i=idp.id)


# ------------------------------------------------------------------------------ metadata
def test_metadata_serves_what_the_provider_registers(app, cfg):
    from cryptography.hazmat.primitives import serialization
    r = browser(app).get("/auth/saml/metadata")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/samlmetadata+xml")
    md = xmldsig.parse(r.content)
    assert md.is_(saml.MD, "EntityDescriptor") and md.get("entityID") == SP_ENTITY
    sp = md.find(saml.MD, "SPSSODescriptor")
    assert sp.get("AuthnRequestsSigned") == "true" and sp.get("WantAssertionsSigned") == "true"
    acs = sp.find(saml.MD, "AssertionConsumerService")
    assert acs.get("Location") == ACS and acs.get("Binding") == saml.BINDING_POST
    slo = sp.find(saml.MD, "SingleLogoutService")
    assert slo.get("Location") == SLS and slo.get("Binding") == saml.BINDING_REDIRECT
    kd = sp.find(saml.MD, "KeyDescriptor")
    b64 = kd.find(xmldsig.DSIG, "KeyInfo").find(xmldsig.DSIG, "X509Data").find(xmldsig.DSIG, "X509Certificate").text()
    assert base64.b64decode(b64) == cfg.sp_cert.public_bytes(serialization.Encoding.DER)


def test_without_the_sp_key_single_sign_on_says_it_is_not_set_up(cfg, world, idp):
    from fastapi.testclient import TestClient
    from oap.main import create_app
    import dataclasses
    bare = dataclasses.replace(cfg, saml_sp_key="/nonexistent/sp.key", saml_sp_crt="/nonexistent/sp.crt")
    c = TestClient(create_app(bare), base_url=BASE, follow_redirects=False)
    for path in ("/auth/saml/metadata", "/auth/saml/login"):
        r = c.get(path)
        assert r.status_code == 503 and "not set up" in r.json()["message"]


# ---------------------------------------------------------------------------- single logout
def _signed_in(app, idp, email="alice@example.com"):
    b = browser(app)
    _r, _l, _q, req = start(b)
    nid = "_nid" + os.urandom(4).hex()
    r = finish(b, idp, req.get("ID"), email=email, name_id=nid, session_index="_si-" + nid)
    assert r.status_code == 302
    return b, nid


def test_provider_logout_request_ends_the_session(app, idp):
    b, nid = _signed_in(app, idp)
    other, _ = _signed_in(app, idp)                         # another person's session stays
    q = idp.redirect_query("SAMLRequest", idp.logout_request(SP_ENTITY, SLS, nid, "_si-" + nid), relay_state="rs1")
    r = browser(app).get("/auth/saml/sls?" + q)            # signed: may come from any browser
    assert r.status_code == 302, r.text
    loc = urlparse(r.headers["location"])
    assert "%s://%s%s" % (loc.scheme, loc.netloc, loc.path) == idp.slo_url
    lq = parse_qs(loc.query)
    resp = xmldsig.parse(saml.inflate(lq["SAMLResponse"][0]))
    assert resp.is_(saml.SAMLP, "LogoutResponse") and lq["RelayState"] == ["rs1"] and "Signature" in lq
    assert b.get("/api/v2/oap/session").status_code == 401
    assert other.get("/api/v2/oap/session").status_code == 200


def test_logout_request_with_a_bad_signature_is_refused(app, idp):
    b, nid = _signed_in(app, idp)
    forger = LocalIdP(entityid=idp.entityid)
    q = idp.redirect_query("SAMLRequest", idp.logout_request(SP_ENTITY, SLS, nid), key=forger.key)
    assert browser(app).get("/auth/saml/sls?" + q).status_code == 400
    assert b.get("/api/v2/oap/session").status_code == 200


def test_unsigned_logout_request_ends_only_this_browsers_session(app, idp):
    """The unsigned-logout rule as revised by the 3.0.2 security review: an unsigned request counts only when the browser came from the
    provider's own pages, and then ends only that browser's session (test_review_302_findings proves a link from
    anywhere else ends nothing)."""
    b, nid = _signed_in(app, idp)
    q = idp.redirect_query("SAMLRequest", idp.logout_request(SP_ENTITY, SLS, nid), sign=False)
    from_idp = {"Referer": idp.slo_url}
    assert browser(app).get("/auth/saml/sls?" + q, headers=from_idp).status_code == 302   # another browser: nothing ends
    assert b.get("/api/v2/oap/session").status_code == 200
    assert b.get("/auth/saml/sls?" + q, headers=from_idp).status_code == 302              # the person's own browser
    assert b.get("/api/v2/oap/session").status_code == 401


def test_an_unsigned_logout_request_for_someone_else_leaves_the_browsers_cookie_alone(app, idp):
    """It ends nothing, so it clears nothing. A link or an image anywhere could otherwise sign a person out."""
    b, _nid = _signed_in(app, idp)
    q = idp.redirect_query("SAMLRequest", idp.logout_request(SP_ENTITY, SLS, "_nid-of-someone-else"), sign=False)
    assert "set-cookie" not in b.get("/auth/saml/sls?" + q).headers
    assert b.get("/api/v2/oap/session").status_code == 200


def test_sign_out_with_slo_hands_back_the_providers_logout_address(app, idp):
    b, nid = _signed_in(app, idp)
    token = b.get("/api/v2/oap/session").json()["csrf_token"]
    r = b.delete("/api/v2/oap/session", params={"slo": 1}, headers={"X-CSRF-Token": token})
    assert r.status_code == 200, r.text
    loc = urlparse(r.json()["logout_url"])
    assert "%s://%s%s" % (loc.scheme, loc.netloc, loc.path) == idp.slo_url
    lreq = xmldsig.parse(saml.inflate(parse_qs(loc.query)["SAMLRequest"][0]))
    assert lreq.find(saml.SAML, "NameID").text() == nid
    assert lreq.find(saml.SAMLP, "SessionIndex").text() == "_si-" + nid
    assert b.get("/api/v2/oap/session").status_code == 401
    # the provider finishes it at the SLS and the browser returns to the site
    q = idp.redirect_query("SAMLResponse", idp.logout_response(SLS, lreq.get("ID")), relay_state="/")
    r = b.get("/auth/saml/sls?" + q)
    assert r.status_code == 302 and r.headers["location"] == "/"


def _slo_request(b, **params):
    token = b.get("/api/v2/oap/session").json()["csrf_token"]
    return b.delete("/api/v2/oap/session", params=dict(params, slo=1), headers={"X-CSRF-Token": token})


def test_sign_out_with_a_return_address_comes_back_there(app, idp):
    b, _nid = _signed_in(app, idp)
    r = _slo_request(b, next="/eln-one/signed-out?from=3")
    assert r.status_code == 200, r.text
    loc = urlparse(r.json()["logout_url"])
    relay = parse_qs(loc.query)["RelayState"][0]
    assert relay == "/eln-one/signed-out?from=3"
    lreq = xmldsig.parse(saml.inflate(parse_qs(loc.query)["SAMLRequest"][0]))
    assert b.get("/api/v2/oap/session").status_code == 401
    # the provider answers with the RelayState it was given; the SLS honors it
    q = idp.redirect_query("SAMLResponse", idp.logout_response(SLS, lreq.get("ID")), relay_state=relay)
    r = b.get("/auth/saml/sls?" + q)
    assert r.status_code == 302 and r.headers["location"] == "/eln-one/signed-out?from=3"
    # a full address on this site is accepted and reduced to its path
    b2, _ = _signed_in(app, idp)
    r = _slo_request(b2, next=BASE + "/eln-one/signed-out")
    assert parse_qs(urlparse(r.json()["logout_url"]).query)["RelayState"] == ["/eln-one/signed-out"]


def test_sign_out_refuses_a_return_address_on_another_site(app, idp):
    b, _nid = _signed_in(app, idp)
    for bad in ("https://evil.invalid/", "//evil.invalid/x", "/\\evil.invalid", "javascript:alert(1)",
                "https://testserver.evil.invalid/x"):
        r = _slo_request(b, next=bad)
        assert r.status_code == 400 and "path on this site" in r.json()["message"], (bad, r.text)
        assert b.get("/api/v2/oap/session").status_code == 200      # refused before anything ended
    # refused the same way without slo
    token = b.get("/api/v2/oap/session").json()["csrf_token"]
    r = b.delete("/api/v2/oap/session", params={"next": "https://evil.invalid/"}, headers={"X-CSRF-Token": token})
    assert r.status_code == 400 and b.get("/api/v2/oap/session").status_code == 200
    # a LogoutResponse carrying a foreign RelayState still lands on the site root
    r = _slo_request(b)
    lreq = xmldsig.parse(saml.inflate(parse_qs(urlparse(r.json()["logout_url"]).query)["SAMLRequest"][0]))
    q = idp.redirect_query("SAMLResponse", idp.logout_response(SLS, lreq.get("ID")), relay_state="https://evil.invalid/")
    r = b.get("/auth/saml/sls?" + q)
    assert r.status_code == 302 and r.headers["location"] == "/"


def test_sign_out_without_a_return_address_keeps_the_site_root(app, idp):
    b, _nid = _signed_in(app, idp)
    r = _slo_request(b)
    assert r.status_code == 200
    assert parse_qs(urlparse(r.json()["logout_url"]).query)["RelayState"] == ["/"]
    b2, _ = _signed_in(app, idp)
    r = _slo_request(b2, next="")
    assert parse_qs(urlparse(r.json()["logout_url"]).query)["RelayState"] == ["/"]


def test_sls_without_a_message_is_refused(app):
    assert browser(app).get("/auth/saml/sls").status_code == 400


# ------------------------------------------------------------- the XML signature code itself
def test_canonical_form_matches_libxml2():
    for name, index, incl, want in saml_vectors.C14N_VECTORS:
        el = list(xmldsig.parse(saml_vectors.C14N_DOCS[name]).iter())[index]
        assert xmldsig.c14n(el, inclusive=incl) == want, (name, index, incl)


def test_assertion_signed_by_another_implementation_verifies():
    cert = xmldsig.load_cert(saml_vectors.CERT)
    root = xmldsig.parse(saml_vectors.RESPONSE)
    xmldsig.verify(root.find(saml.SAML, "Assertion"), [cert])
    # this vector's provider sent the Password class; the test is about its signature, so that class is accepted here
    sp = types.SimpleNamespace(entity_id="https://sp.interop.invalid/auth/saml/metadata",
                               acs_url="https://sp.interop.invalid/auth/saml/acs",
                               mfa_classes=("urn:oasis:names:tc:SAML:2.0:ac:classes:Password",))
    provider = saml.IdP(id=1, name="interop", entityid="https://idp.interop.invalid/metadata", email_attr="email",
                        certs=[cert])
    login = saml.read_response(sp, base64.b64encode(saml_vectors.RESPONSE.encode()).decode(), lambda e: provider,
                               {"_req1"}, now=dt.datetime(2026, 10, 29, 12, 1, tzinfo=dt.timezone.utc))
    assert login.email == "Interop.User@Example.com" and login.session_index == "_sess1"
    with pytest.raises(saml.SamlError):                    # the same response an hour later has expired
        saml.read_response(sp, base64.b64encode(saml_vectors.RESPONSE.encode()).decode(), lambda e: provider,
                           {"_req1"}, now=dt.datetime(2026, 10, 29, 13, 1, tzinfo=dt.timezone.utc))


def test_sha1_and_foreign_transforms_are_refused():
    i = LocalIdP()
    xml_text = i.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to="_x", raw=True)
    for old, new in (("xmldsig-more#rsa-sha256", "xmldsig#rsa-sha1"),
                     (xmldsig.EXC_C14N + '"></ds:Transform></ds:Transforms>',
                      'http://www.w3.org/TR/1999/REC-xpath-19991116"></ds:Transform></ds:Transforms>')):
        assert old in xml_text
        a = xmldsig.parse(xml_text.replace(old, new, 1)).find(saml.SAML, "Assertion")
        with pytest.raises(xmldsig.SignatureError):
            xmldsig.verify(a, [i.cert])
    # a signature whose Reference points at another element does not cover this one
    a = xmldsig.parse(xml_text.replace('URI="#', 'URI="#other', 1)).find(saml.SAML, "Assertion")
    with pytest.raises(xmldsig.SignatureError):
        xmldsig.verify(a, [i.cert])



def test_two_tabs_signing_in_from_long_pages_get_answers_a_proxy_passes(app, idp, world):
    """Two tabs start a sign-in from pages near the 2,048-character limit, then both finish. Every answer's header
    block (the pending-request cookie beside the identity provider's address, or beside the page) stays within the 4 KB
    nginx reads an answer's headers into (proxy_buffer_size), and both sign-ins complete, on the page or its path."""
    def size(r):
        return 160 + sum(len(k) + len(v) + 4 for k, v in r.headers.multi_items())     # 160: status line, date, server
    b = browser(app)
    pages = ["/one?tab=1&q=" + "a" * 2030, "/two?tab=2&q=" + "b" * 2030]
    started = []
    for page in pages:
        r, _l, _q, req = start(b, next=page)
        assert size(r) <= 4096, size(r)
        started.append(req.get("ID"))
    for page, rid in zip(pages, started):
        r = finish(b, idp, rid)
        assert r.status_code == 302 and r.headers["location"] in (page, page.split("?", 1)[0]), r.headers["location"][:60]
        assert size(r) <= 4096, size(r)


ESCAPED_LONGEST = ("/one?" + '"' * 2043, "/" + "é" * 2047, "/" + '"' * 2047, "/one?q=" + "\U0001f600" * 2041,
                   "/a" + "/b" * 1023, "/one?q=" + "a b" * 680)


@pytest.mark.parametrize("page", ESCAPED_LONGEST)
def test_a_page_an_address_escapes_still_gives_answers_a_proxy_passes(app, idp, world, page):
    """A page of the longest length allowed whose characters an address escapes (quotes, accented letters, emoji,
    slashes and spaces form-encoded) once made a Location of three to twelve times its length. Every answer on the way, the
    identity provider's redirect and the acs redirect to the page, now stays within nginx's 4 KB answer headers, and the
    address the browser is sent to within the front's 8 KB request line; the sign-in lands on the page, its path or "/"."""
    def size(r):
        return 160 + sum(len(k) + len(v) + 4 for k, v in r.headers.multi_items())     # 160: status line, date, server
    assert len(page) <= 2048
    b = browser(app)
    r, _l, _q, req = start(b, next=page)
    assert size(r) <= 4096, size(r)
    r = finish(b, idp, req.get("ID"))
    assert r.status_code == 302, r.text
    assert size(r) <= 4096 and len(r.headers["location"]) <= 8192 - 20, size(r)
    from urllib.parse import unquote
    assert unquote(r.headers["location"]) in (page, page.split("?", 1)[0], "/"), r.headers["location"][:60]


def test_safe_next_bounds_a_page_by_its_escaped_length():
    """safe_next keeps a page whole while its fully escaped length is within NEXT_ESCAPED_LIMIT (so every plain
    page of 2048 characters), and otherwise trims it to its path, then to "/", never to anything that is not a prefix."""
    from urllib.parse import quote
    plain = ("/" + "a" * 2047, "/one?q=" + "a" * 2041, "/x/y?z=1#f")
    for page in plain:
        assert saml.safe_next(page, BASE) == page
    for page in ESCAPED_LONGEST + ("/" + "é" * 400 + "?q=1", "/p?" + '"' * 900):
        got = saml.safe_next(page, BASE)
        assert len(quote(got, safe="")) <= saml.NEXT_ESCAPED_LIMIT, page[:20]
        assert got in (page, page.split("?", 1)[0], "/") and page.startswith(got), (page[:20], got[:20])
    # at the limit exactly: kept; one escaped byte past it: trimmed
    at = "/" + "a" * (saml.NEXT_ESCAPED_LIMIT - 3 - 2400) + "\u00e9" * 400     # %2F + letters + 400 escaped e-acutes, 6 bytes each
    assert len(quote(at, safe="")) == saml.NEXT_ESCAPED_LIMIT and saml.safe_next(at, BASE) == at
    over = "/q?" + "a" * (saml.NEXT_ESCAPED_LIMIT - 6 - 2400) + "\u00e9" * 400  # %2Fq%3F = 7: one byte over
    assert len(quote(over, safe="")) > saml.NEXT_ESCAPED_LIMIT and saml.safe_next(over, BASE) == "/q"
