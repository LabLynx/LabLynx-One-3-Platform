# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server (no network, no other product)
"""#103 R42's clauses no other test file proves, so R42 can stand as a full requirement with all its checks (R111).

Only the session cookie's SHA-256 is stored; the CSRF token is URL-safe base64 of HMAC-SHA256 under the key pepper of
'csrf:' and the cookie, the same in every tab, and only its SHA-256 is stored; an Origin header never stands in for the
token; GET /api/v2/oap/session answers for a key with via 'apikey' and no csrf_token or expires_at, and switching team or
signing out answers 400 for a key; a request with no live session is answered 401 and never sent to the provider; a
refused request uses no allowance, a request with neither key nor cookie counts by client address, and a key and a
session are counted apart; there is no password column and no password sign-in; the platform's own pages send the
activity signal only on real input, at most once a minute, and warn when it fails.

The rest of R42 is proved where it stands (build/oap-1.0.0-requirements.json, R42's checks)."""
import base64
import hashlib
import hmac
import os
import re

from oap.auth import apikeys, sessions
from oap.ratelimit import Limiter, caller_id

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _cookie(pool, cfg, world, who="bea", team="B"):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        return sessions.create(tx, pepper, world.users[who], world.teams[team])


def _session(client, cookie):
    return client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie})


# ------------------------------------------------------------------------------------------- what is stored
def test_only_the_cookies_sha256_is_stored(pool, cfg, world):
    cookie = _cookie(pool, cfg, world)
    with pool.tx(readonly=True) as tx:
        row = dict(tx.one("SELECT * FROM oap.sessions WHERE id_hash = :h", h=hashlib.sha256(cookie.encode()).digest()))
    assert row
    for name, value in row.items():
        text = bytes(value).decode("latin-1") if isinstance(value, (bytes, memoryview)) else str(value)
        assert cookie not in text, name


def test_the_csrf_token_is_derived_from_the_cookie_the_same_in_every_tab_and_only_its_hash_is_stored(client, pool, cfg, world):
    cookie = _cookie(pool, cfg, world)
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    want = base64.urlsafe_b64encode(hmac.new(pepper, b"csrf:" + cookie.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    first, second = _session(client, cookie).json()["csrf_token"], _session(client, cookie).json()["csrf_token"]
    assert first == second                                   # two tabs of one session: one token
    assert first.rstrip("=") == want
    with pool.tx(readonly=True) as tx:
        row = dict(tx.one("SELECT * FROM oap.sessions WHERE id_hash = :h", h=sessions.hash_cookie(cookie)))
    assert bytes(row["csrf_hash"]) == hashlib.sha256(first.encode()).digest()
    for value in row.values():
        assert first not in (bytes(value).decode("latin-1") if isinstance(value, (bytes, memoryview)) else str(value))


def test_an_origin_header_never_stands_in_for_the_token(client, pool, cfg, world):
    cookie = _cookie(pool, cfg, world)
    r = client.post("/api/v2/oap/session/activity", cookies={sessions.COOKIE: cookie},
                    headers={"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 403, r.text


# ------------------------------------------------------------------------------------------ X-04 to X-06 for a key
def test_the_session_route_answers_for_a_key_with_no_token_and_no_expiry(client, world):
    r = client.get("/api/v2/oap/session", headers={"Authorization": world.keys["alice"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["via"] == "apikey"
    assert body["csrf_token"] is None and body["expires_at"] is None and body["expires_in"] is None


def test_switching_team_and_signing_out_answer_400_for_a_key(client, world):
    h = {"Authorization": world.keys["alice"]}
    assert client.patch("/api/v2/oap/session", json={"team": world.teams["A"]}, headers=h).status_code == 400
    assert client.delete("/api/v2/oap/session", headers=h).status_code == 400


# --------------------------------------------------------------------------- no live session: never to the provider
def test_a_request_with_no_live_session_is_refused_and_never_sent_to_the_provider(client, pool, cfg, world):
    cookie = _cookie(pool, cfg, world)
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.sessions WHERE id_hash = :h", h=sessions.hash_cookie(cookie))   # as the hourly cleanup does
    for jar in ({}, {sessions.COOKIE: cookie}):
        r = client.get("/api/v2/oap/session", cookies=jar, follow_redirects=False)
        assert r.status_code == 401, r.text
        assert "location" not in r.headers
        assert "SAMLRequest" not in r.text


# ------------------------------------------------------------------------------------------------ rate limits
class _Clock:
    t = 50.0

    def __call__(self):
        return self.t


def test_a_refused_request_uses_no_allowance():
    clock = _Clock()
    lim = Limiter(60, 20, 200, clock=clock)
    assert all(lim.check("k") is None for _ in range(60))
    for _ in range(500):                                     # refused, again and again, in the same instant
        assert lim.check("k") == 1
    clock.t += 1.0                                           # one second on, the bucket has refilled exactly 20
    assert sum(1 for _ in range(60) if lim.check("k") is None) == 20


class _Req:
    def __init__(self, headers=None, cookies=None, host="10.0.0.9"):
        self.headers, self.cookies = headers or {}, cookies or {}
        self.client = type("C", (), {"host": host})()


def test_a_key_a_session_and_an_address_are_each_counted_apart():
    key, cookie = "1-" + "a" * 84, "c" * 43
    by_key = caller_id(_Req({"authorization": key}, {"oap_session": cookie}), "oap_session")
    by_bearer = caller_id(_Req({"authorization": "Bearer " + key}), "oap_session")
    by_cookie = caller_id(_Req(cookies={"oap_session": cookie}), "oap_session")
    by_address = caller_id(_Req(), "oap_session")
    assert by_key == by_bearer and by_key.startswith("k:") and key not in by_key
    assert by_cookie.startswith("s:") and cookie not in by_cookie
    assert by_address == "a:10.0.0.9"
    assert caller_id(_Req(host="10.0.0.10"), "oap_session") != by_address
    assert len({by_key, by_cookie, by_address}) == 3


# -------------------------------------------------------------------------------------- no password sign-in
def test_there_is_no_password_column_and_no_password_sign_in(pool, client):
    with pool.tx(readonly=True) as tx:
        cols = [r["column_name"] for r in tx.all(
            "SELECT column_name FROM information_schema.columns WHERE table_schema = 'oap' "
            "AND (column_name ILIKE '%password%' OR column_name ILIKE '%passwd%')")]
    assert cols == []
    paths = [getattr(r, "path", "") for r in client.app.routes]
    assert not [p for p in paths if re.search(r"pass(word|wd)", p, re.I)]
    r = client.post("/auth/saml/login", data={"email": "a@example.com", "password": "x"}, follow_redirects=False)
    assert r.status_code in (404, 405), r.status_code


# --------------------------------------------------------------------------- the platform's pages send the signal
def test_the_admin_pages_send_the_signal_only_on_input_at_most_once_a_minute_and_warn_when_it_fails():
    src = open(os.path.join(ROOT, "admin", "js", "api.js"), encoding="utf-8").read()
    body = src[src.index("export function watchActivity"):]
    body = body[:body.index("\n}\n")]
    assert set(re.findall(r"'(\w+)'", body.split("for (const kind of [", 1)[1].split("]", 1)[0])) == {
        "keydown", "pointerdown", "touchstart", "wheel"}
    assert "now - lastSignal < 60000" in body
    assert ".catch((e) => warn(e))" in body
    assert "setInterval" not in src and "setTimeout" not in body       # no timer sends it
    # only watchActivity calls the route
    assert src.count("/oap/session/activity") == 1
    main = open(os.path.join(ROOT, "admin", "js", "main.js"), encoding="utf-8").read()
    assert "watchActivity(" in main
