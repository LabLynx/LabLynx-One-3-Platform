# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Findings of a security code review in the Platform's sign-in and outbound logins:

* F-006: a form posted to a sign-in route (/auth/..., reachable before any sign-in) is capped at 1 MB before it is read
  or decoded, not at the site's upload limit;
* F-009: a metadata document that could not be verified never moves a provider's recorded sign-in or logout endpoints;
* F-017: the timestamping authority's login is never carried onto a redirect, and with a login nothing but https is
  followed.

Every test here fails on the code before these fixes. Nothing reaches outside this machine: the redirect tests use two
local servers."""
import http.server
import json
import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap import bodycap, outbound, start  # noqa: E402
from oap.people import idp_refresh  # noqa: E402
from oap.signing import tsa  # noqa: E402


# ---- F-006 -------------------------------------------------------------------------------------------------------

CAP = 1024 * 1024           # bodycap.AUTH_CAP, spelled here so the test runs (and fails) on the code before the fix


def _form(n):
    return {"content-type": "application/x-www-form-urlencoded", "content-length": str(n)}


@pytest.mark.parametrize("path", ["/auth/saml/acs", "/auth/saml/handoff"])
def test_r2_f006_a_sign_in_form_over_1_mb_is_refused_before_it_is_read(client, path):
    # several fields, each under the form parser's own 1 MB a field: before the fix the whole body was taken in
    body = b"SAMLResponse=A&" + b"&".join(b"f%d=" % i + b"A" * (CAP // 2) for i in range(4))
    r = client.post(path, content=body, headers=_form(len(body)))
    assert r.status_code == 413, (r.status_code, r.text[:200])
    # a message at the XML limit, base64 and form encoded, still fits under the cap
    assert len(b"SAMLResponse=") + (256 * 1024 * 4 // 3) * 3 // 2 < CAP


def test_r2_f006_the_cap_holds_without_a_declared_length_and_under_a_root_path():
    from fastapi import FastAPI, File, Form, UploadFile
    from fastapi.testclient import TestClient
    got = {"read": 0}
    mini = FastAPI()

    @mini.post("/auth/saml/acs")
    async def acs(SAMLResponse: str = Form("")):                     # noqa: N803
        got["read"] += 1
        return {"n": len(SAMLResponse)}

    @mini.post("/api/v2/notes")
    async def notes(file: UploadFile = File(...)):
        return {"n": len(await file.read())}
    mini.add_middleware(bodycap.BodyCap, limit=lambda: 100 * 1024 * 1024)
    c = TestClient(mini, root_path="/oap")

    sent = {"n": 0}

    def chunks():                                                       # no declared length
        yield b"SAMLResponse=A"
        for i in range(8):
            sent["n"] += 1
            yield b"&f%d=" % i + b"A" * (CAP // 2)
    r = c.post("/auth/saml/acs", content=chunks(), headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413, r.text
    assert got["read"] == 0
    assert c.post("/auth/saml/acs", data={"SAMLResponse": "A" * 1000}).status_code == 200
    # a signed-in route keeps the site's upload limit
    r = c.post("/api/v2/notes", files={"file": ("a.bin", b"A" * (2 * CAP))})
    assert r.status_code == 200 and r.json() == {"n": 2 * CAP}, r.text


def test_r2_f006_a_sign_in_body_stops_being_read_at_the_cap():
    """Straight at the middleware: the bytes still to arrive are never asked for once the cap is passed."""
    import asyncio
    asked = {"n": 0}

    async def receive():
        asked["n"] += 1
        return {"type": "http.request", "body": b"A" * (CAP // 2), "more_body": asked["n"] < 200}

    async def app(scope, rcv, send):                                    # a form parser: reads to the end
        while (await rcv()).get("more_body"):
            pass

    async def send(_m):
        pass
    scope = {"type": "http", "method": "POST", "path": "/auth/saml/acs", "root_path": "",
             "headers": [(b"content-type", b"application/x-www-form-urlencoded")]}
    with pytest.raises(Exception) as ex:
        asyncio.run(bodycap.BodyCap(app, limit=lambda: 100 * 1024 * 1024)(scope, receive, send))
    assert getattr(ex.value, "status_code", None) == 413, ex.value
    assert asked["n"] <= 3, asked                                       # 1.5 MB read, not 100 MB


# ---- F-009 -------------------------------------------------------------------------------------------------------

EID = "https://r2.f009.test/idp"
SRC = "https://r2.f009.test/md"
NS = 'xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"'
REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"


def _metadata(sso, slo=None):
    eps = '<md:SingleSignOnService Binding="%s" Location="%s"/>' % (REDIRECT, sso) if sso else ""
    if slo:
        eps = '<md:SingleLogoutService Binding="%s" Location="%s"/>' % (REDIRECT, slo) + eps
    return ('<md:EntityDescriptor %s entityID="%s"><md:IDPSSODescriptor '
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">%s</md:IDPSSODescriptor>'
            '</md:EntityDescriptor>' % (NS, EID, eps)).encode()


def _eps(pool):
    with pool.tx(readonly=True) as tx:
        return sorted(r["location"] for r in tx.all(
            "SELECT e.location FROM oap.idp_endpoints e JOIN oap.idps i ON i.id = e.idp_id WHERE i.entityid = :e", e=EID))


@pytest.fixture
def source(pool):
    with pool.tx() as tx:
        sid = tx.val("INSERT INTO oap.idp_sources (url, auto_refresh) VALUES (:u, true) RETURNING id", u=SRC)
    yield sid
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.idps WHERE entityid = :e", e=EID)
        tx.run("DELETE FROM oap.idp_sources WHERE url = :u", u=SRC)


def _refresh(pool, sid, data):
    return idp_refresh.refresh(pool, start.SYSTEM, sid, fetcher=lambda _u, allow_http=False: data)[1]


def test_r2_f009_an_unverified_document_never_moves_a_providers_endpoints(pool, world, source, logs):
    counts = _refresh(pool, source, _metadata("https://r2.f009.test/sso", "https://r2.f009.test/slo"))
    assert counts["added_disabled"] == 1 and counts["verified"] == 0, counts
    before = _eps(pool)
    assert before == ["https://r2.f009.test/slo", "https://r2.f009.test/sso"]
    counts = _refresh(pool, source, _metadata("https://evil.f009.test/sso", "https://evil.f009.test/slo"))
    assert _eps(pool) == before                                             # kept, never adopted
    assert "names other endpoints" in logs.text
    assert counts["endpoints_kept_unverified"] == 1, counts
    counts = _refresh(pool, source, _metadata("https://r2.f009.test/sso", "https://r2.f009.test/slo"))
    assert counts["endpoints_kept_unverified"] == 0, counts                 # the same document: nothing to count


def test_r2_f009_a_provider_with_no_endpoints_yet_takes_the_documents(pool, world, source):
    _refresh(pool, source, _metadata(None))
    assert _eps(pool) == []
    counts = _refresh(pool, source, _metadata("https://r2.f009.test/sso"))
    assert counts.get("endpoints_kept_unverified", 0) == 0, counts
    assert _eps(pool) == ["https://r2.f009.test/sso"]


# ---- F-017 and F-018: two local servers, the first redirecting to the second ---------------------------------------

def _servers():
    seen = {"first": [], "second": []}

    class Second(http.server.BaseHTTPRequestHandler):
        def _go(self):
            seen["second"].append(self.headers.get("Authorization"))
            body = json.dumps({"team": 1}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_GET = do_POST = _go                                              # noqa: N815

        def log_message(self, *a):
            pass
    second = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Second)
    to = "http://127.0.0.1:%d/landed" % second.server_address[1]

    class First(http.server.BaseHTTPRequestHandler):
        def _go(self):
            seen["first"].append(self.headers.get("Authorization"))
            self.send_response(302)
            self.send_header("Location", to + self.path)
            self.send_header("Content-Length", "0")
            self.end_headers()
        do_GET = do_POST = _go                                              # noqa: N815

        def log_message(self, *a):
            pass
    first = http.server.ThreadingHTTPServer(("127.0.0.1", 0), First)
    for s in (first, second):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return first, second, seen


@pytest.fixture
def redirecting():
    first, second, seen = _servers()
    yield "http://127.0.0.1:%d" % first.server_address[1], seen
    for s in (first, second):
        s.shutdown()
        s.server_close()


def test_r2_f017_an_outbound_login_is_never_carried_onto_a_redirect(monkeypatch, redirecting):
    import urllib.request
    monkeypatch.setenv(outbound.ENV, "127.0.0.1/32")             # the two local test servers only
    base, seen = redirecting
    req = urllib.request.Request(base + "/x", headers={"Authorization": "Basic c2VjcmV0OnNlY3JldA=="})
    with outbound.urlopen(req, timeout=5) as r:
        r.read()
    assert seen["first"] == ["Basic c2VjcmV0OnNlY3JldA=="]
    assert seen["second"] == [None], seen


TSA_TEST_PASS = "not-a-real-" + "pass"


def test_r2_f017_the_timestamping_login_is_sent_to_its_address_only_and_over_https_only(monkeypatch):
    got = {}

    class Stop(Exception):
        pass

    def capture(req, timeout, https_only=False):
        got.update(req=req, https_only=https_only)
        raise Stop()
    monkeypatch.setattr(outbound, "urlopen", capture)
    with pytest.raises(Stop):
        tsa.fetch("https://tsa.r2.test/", b"\x00" * 32, login="who", password=TSA_TEST_PASS, timeout=3)
    req = got["req"]
    assert got["https_only"] is True                                       # no redirect to http is followed
    assert "Authorization" not in req.headers                              # what urllib copies onto a redirect
    assert req.unredirected_hdrs.get("Authorization", "").startswith("Basic ")
