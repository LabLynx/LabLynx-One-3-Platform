# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - the findings' tests make, share, link and book records through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names
"""The security code review of released 3.0.2: the Platform findings fixed for Platform 0.3.x,
one test (or a few) per finding, each failing on Platform 0.2.0's code. Single sign-on is driven end to end through
HTTP against the local test identity provider (tests/saml_idp_local.py), as tests/unit/test_sso.py does."""
from conftest import open_write_lock  # noqa: E402
from oap.auth.saml import CODE_REDIRECT
import os
import sys
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import settings as settings_mod  # noqa: E402
from oap.auth import apikeys, saml, xmldsig  # noqa: E402
from saml_idp_local import LocalIdP, make_keypair, write_keypair  # noqa: E402

BASE = "https://testserver"
SP_ENTITY = BASE + "/auth/saml/metadata"
ACS = BASE + "/auth/saml/acs"
SLS = BASE + "/auth/saml/sls"


@pytest.fixture(scope="module")
def cfg(scratchdb, tmp_path_factory):
    t = tmp_path_factory.mktemp("review302")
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
def idp2(pool, world, idp):
    i = LocalIdP(entityid="https://idp2.test.invalid/saml2/idp/metadata.php")
    with pool.tx() as tx:
        i.install(tx, binding=CODE_REDIRECT, name="A second provider")
        # with two enabled providers an account's first sign-in goes through the one named for it
        from oap.auth import binding
        binding.set_first_provider(tx, idp.id, world.users["sys"])
    return i


@pytest.fixture(scope="module")
def app(cfg, world, idp):
    from oap.main import create_app
    return create_app(cfg)


def browser(app):
    from fastapi.testclient import TestClient
    return TestClient(app, base_url=BASE, follow_redirects=False)


def start(b, **params):
    r = b.get("/auth/saml/login", params=params)
    assert r.status_code == 302, r.text
    q = parse_qs(urlparse(r.headers["location"]).query)
    return xmldsig.parse(saml.inflate(q["SAMLRequest"][0]))


def finish(b, idp, rid, **kw):
    kw.setdefault("email", "alice@example.com")
    return b.post("/auth/saml/acs", data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                       in_response_to=rid, **kw),
                                          "RelayState": rid})


def signed_in(app, idp, email="alice@example.com"):
    b = browser(app)
    req = start(b, idp=idp.id)
    nid = "_nid" + os.urandom(4).hex()
    r = finish(b, idp, req.get("ID"), email=email, name_id=nid, session_index="_si-" + nid)
    assert r.status_code == 302, r.text
    return b, nid


# --- F-001: an answer from a provider other than the one the sign-in was started at ---------------------------

def test_f001_a_sign_in_started_at_one_provider_cannot_be_answered_by_another(app, idp, idp2):
    b = browser(app)
    req = start(b, idp=idp.id)
    r = finish(b, idp2, req.get("ID"))
    assert r.status_code == 403, r.text
    assert b.get("/api/v2/oap/session").status_code == 401
    # the provider it was started at still signs the person in
    req = start(b, idp=idp.id)
    assert finish(b, idp, req.get("ID")).status_code == 302


# --- F-009: the site can require the way the provider signed the person in ---------------------------------------

PASSWORD_CLASS = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"
TSA_SECRET = "pw"                                       # a timestamping password that must never be sent in clear
MFA = "https://refeds.org/profile/mfa"


def _app_requiring(cfg, refs):
    import dataclasses
    from oap.main import create_app
    return create_app(dataclasses.replace(cfg, saml_authn_context=refs))


def test_f009_a_required_authentication_context_is_asked_for_and_checked(cfg, idp):
    strict = _app_requiring(cfg, MFA)
    b = browser(strict)
    req = start(b, idp=idp.id)
    ctx = req.find(saml.SAMLP, "RequestedAuthnContext")
    assert ctx is not None and [r.text() for r in ctx.find_all(saml.SAML, "AuthnContextClassRef")] == [MFA]
    r = finish(b, idp, req.get("ID"), authn_class=PASSWORD_CLASS)     # the provider says it used a password only
    assert r.status_code == 403, r.text
    assert b.get("/api/v2/oap/session").status_code == 401
    ok = _app_requiring(cfg, MFA + " urn:oasis:names:tc:SAML:2.0:post:ac:classes:nist-800-63:3")
    b = browser(ok)
    req = start(b, idp=idp.id)
    assert finish(b, idp, req.get("ID")).status_code == 302


def test_f009_without_the_setting_nothing_changes(app, idp):
    b = browser(app)
    req = start(b, idp=idp.id)
    assert req.find(saml.SAMLP, "RequestedAuthnContext") is None


# --- F-011: an unsigned logout message from anywhere ends nothing -----------------------------------------------

def test_f011_an_unsigned_logout_request_sent_from_another_site_ends_nothing(app, idp):
    b, nid = signed_in(app, idp)
    q = idp.redirect_query("SAMLRequest", idp.logout_request(SP_ENTITY, SLS, nid), sign=False)
    for headers in ({}, {"Referer": "https://evil.invalid/page"}, {"Origin": "https://evil.invalid"}):
        b.get("/auth/saml/sls?" + q, headers=headers)
        assert b.get("/api/v2/oap/session").status_code == 200, headers


def test_f011_an_unsigned_logout_response_ends_nothing(app, idp):
    b, _nid = signed_in(app, idp)
    q = idp.redirect_query("SAMLResponse", idp.logout_response(SLS, "_any"), sign=False)
    r = b.get("/auth/saml/sls?" + q, headers={"Referer": "https://evil.invalid/"})
    assert r.status_code == 403             # refused outright since 3.0.1 F-015 (was a redirect that ended nothing)
    assert not [h for h in r.headers.get_list("set-cookie") if "oap_session" in h]
    assert b.get("/api/v2/oap/session").status_code == 200


# --- 3.0.1 F-015 / 3.0.2 F-011 (remaining part): a LogoutResponse counts only as the answer to a sign-out this browser
# started, while it is fresh, at this address, from the provider asked, and once ------------------------------------

def _slo_out(b):
    """Sign out with single logout; the LogoutRequest the provider is sent."""
    token = b.get("/api/v2/oap/session").json()["csrf_token"]
    r = b.delete("/api/v2/oap/session", params={"slo": 1, "next": "/signed-out"}, headers={"X-CSRF-Token": token})
    assert r.status_code == 200, r.text
    return xmldsig.parse(saml.inflate(parse_qs(urlparse(r.json()["logout_url"]).query)["SAMLRequest"][0]))


def _answer(b, idp, xml_text, relay="/signed-out"):
    return b.get("/auth/saml/sls?" + idp.redirect_query("SAMLResponse", xml_text, relay_state=relay))


def test_f015_the_answer_to_this_browsers_sign_out_lands_on_its_page(app, idp):
    b, _nid = signed_in(app, idp)
    lreq = _slo_out(b)
    r = _answer(b, idp, idp.logout_response(SLS, lreq.get("ID")))
    assert r.status_code == 302 and r.headers["location"] == "/signed-out", r.text


def test_f015_a_signed_answer_to_another_browsers_sign_out_ends_nothing_here(app, idp):
    a, _ = signed_in(app, idp)
    lreq = _slo_out(a)
    b, _ = signed_in(app, idp)
    r = _answer(b, idp, idp.logout_response(SLS, lreq.get("ID")))
    assert r.status_code == 403, r.text
    assert not [h for h in r.headers.get_list("set-cookie") if "oap_session" in h]
    assert b.get("/api/v2/oap/session").status_code == 200


def test_f015_an_answer_to_a_request_never_sent_is_refused(app, idp):
    b, _ = signed_in(app, idp)
    _slo_out(b)
    assert _answer(b, idp, idp.logout_response(SLS, "_never-sent")).status_code == 403


def test_f015_an_old_answer_is_refused(app, idp):
    import datetime as dt
    b, _ = signed_in(app, idp)
    lreq = _slo_out(b)
    old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=saml.LOGOUT_MAX_AGE + saml.SKEW + 60)
    assert _answer(b, idp, idp.logout_response(SLS, lreq.get("ID"), issue_instant=old)).status_code == 403
    ahead = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=saml.SKEW + 60)
    assert _answer(b, idp, idp.logout_response(SLS, lreq.get("ID"), issue_instant=ahead)).status_code == 403


def test_f015_an_answer_is_used_once_and_its_request_answered_once(app, idp):
    b, _ = signed_in(app, idp)
    lreq = _slo_out(b)
    kept = dict(b.cookies)                       # the browser's cookies before the answer, as a replayer would keep them
    first = idp.logout_response(SLS, lreq.get("ID"))
    assert _answer(b, idp, first).status_code == 302
    assert _answer(b, idp, first).status_code == 403                         # the same answer again
    for k, v in kept.items():
        b.cookies.set(k, v)
    assert _answer(b, idp, first).status_code == 403                         # again, with the old cookie put back
    assert _answer(b, idp, idp.logout_response(SLS, lreq.get("ID"))).status_code == 403   # a second answer to it


def test_f015_an_answer_sent_to_another_address_is_refused(app, idp):
    b, _ = signed_in(app, idp)
    lreq = _slo_out(b)
    assert _answer(b, idp, idp.logout_response(BASE + "/elsewhere/sls", lreq.get("ID"))).status_code == 403


def test_f015_an_answer_from_another_provider_is_refused(app, idp, idp2):
    b, _ = signed_in(app, idp)
    lreq = _slo_out(b)
    assert _answer(b, idp2, idp2.logout_response(SLS, lreq.get("ID"))).status_code == 403


def test_d6_an_unsigned_answer_to_this_browsers_own_sign_out_lands_on_its_page(app, idp):
    """The provider's answer comes unsigned and with this site as Referer (D6 on the demo: sign-out ended on a 403 page).
    It is believed because it answers a request this browser holds; the same answer in another browser is refused."""
    a, _ = signed_in(app, idp)
    lreq = _slo_out(a)
    q = idp.redirect_query("SAMLResponse", idp.logout_response(SLS, lreq.get("ID")), relay_state="/signed-out", sign=False)
    other, _ = signed_in(app, idp)
    r = other.get("/auth/saml/sls?" + q)
    assert r.status_code == 403 and other.get("/api/v2/oap/session").status_code == 200
    r = a.get("/auth/saml/sls?" + q, headers={"Referer": BASE + "/"})
    assert r.status_code == 302 and r.headers["location"] == "/signed-out", r.text
    assert a.get("/auth/saml/sls?" + q).status_code == 403                    # and only once


# --- ASVS V7.2.4 (second check of the 3.0.2 review): signing in ends the session this browser already had ------------

def test_v724_signing_in_again_ends_the_browsers_previous_session(app, cfg, idp):
    from oap.auth import sessions
    b, _ = signed_in(app, idp)
    name = sessions.cookie_name(cfg)
    old = b.cookies.get(name)
    req = start(b, idp=idp.id)
    nid = "_nid" + os.urandom(4).hex()
    assert finish(b, idp, req.get("ID"), name_id=nid, session_index="_si-" + nid).status_code == 302
    new = b.cookies.get(name)
    assert new and new != old
    assert b.get("/api/v2/oap/session").status_code == 200
    stale = browser(app)
    stale.cookies.set(name, old)
    assert stale.get("/api/v2/oap/session").status_code == 401          # the earlier session ended with the new sign-in


# --- F-003: an .eln archive is capped by what it unpacks to ------------------------------------------------

def _eln(members, datasets):
    """An .eln whose datasets each name the members given (a member may be named by several)."""
    import io
    import json
    import zipfile
    graph = [{"@id": "./", "@type": "Dataset", "hasPart": [{"@id": "./d%d/" % i} for i in range(len(datasets))]}]
    for i, names in enumerate(datasets):
        graph.append({"@id": "./d%d/" % i, "@type": "Dataset", "name": "D%d" % i,
                      "hasPart": [{"@id": "./" + n} for n in names]})
    for n in members:
        graph.append({"@id": "./" + n, "@type": "File", "name": n})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("x/ro-crate-metadata.json", json.dumps({"@graph": graph}))
        for n, size in members.items():
            z.writestr("x/" + n, b"\0" * size)
    return buf.getvalue()


@pytest.fixture
def small_limit(pool):
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('upload_max_size', '100000') "
               "ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value")
    yield 100000
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = 'upload_max_size'")


def _import(client, world, data):
    return client.post("/api/v2/import", files={"file": ("x.eln", data)}, data={"entity_type": "experiments"},
                       headers=world.h("alice"))


def test_f003_a_member_that_unpacks_past_the_limit_is_refused(client, world, small_limit):
    data = _eln({"bomb.bin": 3_000_000}, [["bomb.bin"]])
    assert len(data) < small_limit                              # small on the wire
    assert _import(client, world, data).status_code == 413


def test_f003_one_member_named_many_times_counts_each_time(client, world, small_limit):
    data = _eln({"part.bin": 60_000}, [["part.bin"], ["part.bin"]])
    assert _import(client, world, data).status_code == 413


def test_f015_a_form_body_past_the_limit_is_refused_before_it_is_spooled():
    from fastapi import FastAPI, File, UploadFile
    from fastapi.testclient import TestClient
    from oap import bodycap
    got = {"parsed": 0}
    mini = FastAPI()

    @mini.post("/api/v2/experiments/1/uploads")
    async def up(file: UploadFile = File(...)):
        got["parsed"] += 1
        return {"ok": True}
    mini.add_middleware(bodycap.BodyCap, limit=lambda: 1000)
    c = TestClient(mini)
    big = b"x" * (bodycap.ENVELOPE + 5000)
    assert c.post("/api/v2/experiments/1/uploads", files={"file": ("a.bin", big)}).status_code == 413

    def chunks():                                   # no declared length: stopped as the bytes arrive
        yield b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\n"
        for _ in range(4):
            yield b"x" * bodycap.ENVELOPE
    r = c.post("/api/v2/experiments/1/uploads", content=chunks(),
               headers={"content-type": "multipart/form-data; boundary=b"})
    assert r.status_code == 413, r.text
    assert got["parsed"] == 0
    assert c.post("/api/v2/experiments/1/uploads", files={"file": ("a.bin", b"x" * 500)}).status_code == 200


def test_f007_the_database_link_over_tcp_can_verify_its_server(tmp_path, monkeypatch):
    import ssl
    from cryptography.hazmat.primitives import serialization
    from oap import db
    pw = tmp_path / "pw"
    pw.write_text("secret")
    _k, cert = make_keypair("PostgreSQL test CA")
    (tmp_path / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    url = "postgresql://oap@db:5432/lablynx_one?sslmode=verify-full&sslrootcert=%s" % (tmp_path / "ca.pem")
    params = settings_mod.Settings(database_url=url, database_password_file=str(pw)).db_params()
    ctx = params["ssl_context"]
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname and ctx.cert_store_stats()["x509"] == 1
    _args, env = db.pg_tool(params)
    assert env["PGSSLMODE"] == "verify-full" and env["PGSSLROOTCERT"] == str(tmp_path / "ca.pem")
    seen = {}

    class Fake:
        def __init__(self, **kw):
            seen.update(kw)
            raise RuntimeError("stop")
    monkeypatch.setattr(db.pgn, "Connection", Fake)
    with pytest.raises(RuntimeError):
        db.connect(params)
    assert seen["ssl_context"] is ctx and not [k for k in seen if k.startswith("_")]
    with pytest.raises(ValueError):
        settings_mod.Settings(database_url=url.replace("verify-full", "prefer"), database_password_file=str(pw)).db_params()
    plain = settings_mod.Settings(database_url="postgresql://oap@db:5432/x", database_password_file=str(pw)).db_params()
    assert "ssl_context" not in plain                  # without sslmode, as before


def _session(pool, cfg, world, created_ago="0 minutes", who="bea", team="B"):
    from oap.auth import sessions
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users[who], world.teams[team])
        tx.run("UPDATE oap.sessions SET created_at = now() - CAST(:a AS interval), last_seen_at = now() - interval '2 minutes' "
               "WHERE id_hash = :h", a=created_ago, h=sessions.hash_cookie(cookie))
    return cookie


@pytest.fixture
def session_settings(pool):
    from oap.auth import sessions

    def put(**values):
        sessions._LIMITS.update(v=None)
        with pool.tx() as tx:
            for k, v in values.items():
                tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v) ON CONFLICT (name) DO UPDATE SET "
                       "value = EXCLUDED.value", n=k, v=str(v))
    yield put
    sessions._LIMITS.update(v=None)
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name IN ('autologout_time', 'cookie_validity_time')")


def test_f008_a_session_in_constant_use_still_ends(client, pool, cfg, world, session_settings):
    from oap.auth import sessions
    session_settings()
    # the starting total limit is 12 hours (#103 R42)
    old = _session(pool, cfg, world, created_ago="13 hours")       # used all the time, so never idle
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: old}).status_code == 401
    new = _session(pool, cfg, world, created_ago="11 hours")
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: new}).status_code == 200


def test_f008_the_administrators_session_settings_are_applied(client, pool, cfg, world, session_settings):
    from oap.auth import sessions
    session_settings(autologout_time=30, cookie_validity_time=120)
    c = _session(pool, cfg, world, created_ago="3 hours")
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: c}).status_code == 401
    c = _session(pool, cfg, world, created_ago="10 minutes")
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: c}).status_code == 200
    with pool.tx() as tx:
        left = tx.val("SELECT EXTRACT(EPOCH FROM expires_at - now()) / 60 FROM oap.sessions WHERE id_hash = :h",
                      h=sessions.hash_cookie(c))
    # The idle clock runs from the last activity signal (R42), which _session puts 2 minutes ago; this read isn't one. So
    # the session ends 30 minutes after that: about 28 minutes from now, by the idle setting and not 12 hours.
    assert 27 < float(left) <= 28.1, left


def test_f012_a_link_does_not_name_a_record_the_reader_may_not_read(client, world):
    h_bob, h_alice = world.h("bob"), world.h("alice")
    r = client.post("/api/v2/items", json={"title": "Shared freezer"}, headers=h_bob)
    rid = int(r.headers["location"].rsplit("/", 1)[-1])
    r = client.post("/api/v2/experiments", json={"title": "Alice's private study"}, headers=h_alice)
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    assert client.patch("/api/v2/experiments/%d" % eid, json={"canread": {"base": 10}, "canwrite": {"base": 10}},
                        headers=h_alice).status_code == 200
    assert client.post("/api/v2/experiments/%d/items_links/%d" % (eid, rid), headers=h_alice).status_code < 300
    assert client.get("/api/v2/experiments/%d" % eid, headers=h_bob).status_code == 403
    rec = client.get("/api/v2/items/%d" % rid, headers=h_bob).json()
    assert eid not in [x["entityid"] for x in rec["related_experiments_links"]], rec["related_experiments_links"]
    assert "private study" not in str(rec)
    # the owner still sees her own link from both ends
    rec = client.get("/api/v2/items/%d" % rid, headers=h_alice).json()
    assert eid in [x["entityid"] for x in rec["related_experiments_links"]]
    assert rid in [x["entityid"] for x in client.get("/api/v2/experiments/%d/items_links" % eid, headers=h_alice).json()]


def _mint(client, cookie):
    from oap.auth import sessions
    jar = {sessions.COOKIE: cookie}
    token = client.get("/api/v2/oap/session", cookies=jar).json()["csrf_token"]
    return client.post("/api/v2/apikeys", json={"name": "k", "canwrite": 0}, cookies=jar,
                       headers={"X-CSRF-Token": token})


def test_f018_a_key_from_a_browser_needs_a_recent_sign_in(client, pool, cfg, world, session_settings):
    session_settings()
    stale = _session(pool, cfg, world, created_ago="2 hours")
    r = _mint(client, stale)
    assert r.status_code == 403 and "Sign in again" in r.text, r.text
    fresh = _session(pool, cfg, world, created_ago="1 minute")
    assert _mint(client, fresh).status_code == 201
    # a key making a key is not a browser's session
    assert client.post("/api/v2/apikeys", json={"name": "k2"}, headers=world.h("bea")).status_code == 201


def test_f003_an_archive_within_the_limit_imports(client, world, small_limit):
    data = _eln({"a.bin": 30_000, "b.bin": 30_000}, [["a.bin"], ["b.bin"]])
    assert _import(client, world, data).status_code == 201


# --- F-022: timestamp tokens ----------------------------------------------------------------------------------

def test_f022_a_login_is_never_sent_to_a_plain_http_timestamping_authority(monkeypatch):
    from oap.signing import tsa
    sent = []
    monkeypatch.setattr(tsa.outbound, "urlopen", lambda *a, **k: sent.append(a) or (_ for _ in ()).throw(OSError()))
    with pytest.raises(tsa.TSAError, match="https"):
        tsa.fetch("http://tsa.example.invalid/", b"\0" * 32, login="lab", password=TSA_SECRET)
    assert sent == []


def test_f022_a_sha1_token_is_refused():
    from oap.signing import tsa
    assert "sha1" not in tsa._HASHES
    with pytest.raises(tsa.TSAError):
        tsa._verify_with(None, b"", b"", "sha1", "rsassa_pkcs1v15")


# --- F-023: refused sign-ins and keys are recorded, with the client's address ---------------------------------------

def test_f023_a_refused_key_and_a_refused_assertion_are_logged_with_the_client(client, app, idp, logs):
    import logging
    with logs.at_level(logging.WARNING, "oap"):
        assert client.get("/api/v2/experiments", headers={"Authorization": "oap_999_" + "x" * 43}).status_code == 401
        b = browser(app)
        req = start(b, idp=idp.id)
        forger = LocalIdP(entityid=idp.entityid)
        assert finish(b, forger, req.get("ID")).status_code in (400, 403)
    events = [getattr(r, "oap", {}) for r in logs.records if getattr(r, "oap", {}).get("event", "").endswith(".refused")]
    assert {e["event"] for e in events} >= {"auth.apikey.refused", "auth.signin.refused"}, events
    assert all(e.get("client") for e in events) and not any("oap_999" in str(e) for e in events)


# --- F-028: moving a booking locks the resource, as making one does ------------------------------------------------

def test_f028_a_move_waits_for_the_resource_lock(client, world, pool):
    import datetime as dt
    import threading

    def t(days, hour):
        d = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)
        return d.replace(hour=hour, minute=0, second=0, microsecond=0).isoformat()
    r = client.post("/api/v2/items", json={"title": "Single-use scope"}, headers=world.h("admin"))
    iid = int(r.headers["location"].rsplit("/", 1)[-1])
    assert client.patch("/api/v2/items/%d" % iid, json={"is_bookable": 1, "book_can_overlap": 0},
                        headers=world.h("admin")).status_code == 200
    r = client.post("/api/v2/events/%d" % iid, json={"start": t(2, 10), "end": t(2, 11)}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    out = {}

    def move():
        out["r"] = client.patch("/api/v2/event/%d" % eid, json={"target": "datetime", "start": t(3, 10), "end": t(3, 11)},
                                headers=world.h("alice"))
    with pool.tx() as tx:                     # a booking being made holds the resource
        tx.run("SELECT 1 FROM oap.records WHERE kind_id = 2 AND id = :i FOR UPDATE", i=iid)
        th = threading.Thread(target=move)
        th.start()
        th.join(1.5)
        assert th.is_alive(), "the move did not wait for the resource"
    th.join(20)
    assert out["r"].status_code == 200, out["r"].text


# --- F-030: laboratory data is not kept in a browser's or a proxy's cache --------------------------------------------

def test_f030_record_answers_are_not_stored(client, world):
    r = client.post("/api/v2/experiments", json={"title": "Cached?"}, headers=world.h("alice"))
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    for path in ("/api/v2/experiments", "/api/v2/experiments/%d" % eid):
        got = client.get(path, headers=world.h("alice"))
        assert got.status_code == 200 and "no-store" in got.headers.get("cache-control", ""), (path, dict(got.headers))


# --- F-026: a signature key's passphrase costs more to guess ----------------------------------------------------------

def test_f026_a_new_key_is_sealed_at_a_higher_cost_and_an_old_one_still_opens():
    from oap.signing import minisign
    assert minisign._scrypt_params(minisign.OPSLIMIT, minisign.MEMLIMIT)[0] >= 16
    kp = minisign.generate()
    new = kp.secret_file_scrypt("a long enough passphrase")
    old = kp.secret_file_scrypt("a long enough passphrase", opslimit=1 << 20, memlimit=1 << 25)
    for text in (new, old, kp.secret_file("a long enough passphrase")):
        assert minisign.open_secret(text, "a long enough passphrase").public == kp.public


# --- F-025: a style in a record cannot lay anything over the page -------------------------------------------------------

def test_f025_a_record_style_cannot_cover_the_page():
    from oap.records import service
    got = service.sanitize_body('<a href="https://x.example" style="position:fixed;top:0;left:0;width:100%;'
                                'height:100%;z-index:99999;color:red">x</a>'
                                '<span style="background:url(https://x.example/t.png);font-weight:bold">y</span>')
    low = got.lower()
    for bad in ("position", "z-index", "top:", "left:", "url("):
        assert bad not in low, (bad, got)
    assert "color:red;" in got and "width:100%;" in got and "font-weight:bold;" in got, got
