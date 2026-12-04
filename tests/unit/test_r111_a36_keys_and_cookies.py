# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server (no network, no other product)
# oap-vocabulary: compatibility-api - drives the Compatibility API's key header and session paths
"""A36 for 3 alone (#103 R111, R22, R42): the platform's own rules for keys, cookies and browser writes.

An API key works in raw and Bearer form and oap.api_keys holds no key text; a key that this platform did not make, in the
form carried from an earlier system, is refused, the refusal is recorded and the stored row stays as it was; no key is ever
accepted through oap.api_keys.migrated_hash; a browser write with the session cookie is refused when it has no token, when
Sec-Fetch-Site says cross-site or same-site, and when its Origin is not exactly the install's, with a right token in each of
the last two; at an install with the __Host- form the cookie is Secure, Path=/ with no Domain, a plain cookie of the same
name is no session, and the install will not start with the prefix on and another path.

The test identity provider's forged and expired assertions (test_sso.py), the session cookie's flags on sign-in
(test_sso.py::test_signed_assertion_signs_the_person_in) and the 61st request in a second (test_rate_limit.py) are proved
where they stand. The reconciliation of a carried key with another system is the migration tool's, not 3's, and is not here.
"""
import copy
import json
import os
import re

import pytest

from oap import settings as settings_mod
from oap.auth import apikeys, sessions


def _audit_text(pool):
    with pool.tx(readonly=True) as tx:
        return json.dumps([dict(r) for r in tx.all("SELECT * FROM oap.audit_events ORDER BY id DESC LIMIT 200")], default=str)


# ------------------------------------------------------------------------------------------------ the key's forms
def test_a_key_works_raw_and_as_bearer(client, world):
    key = world.keys["alice"]
    raw = client.get("/api/v2/users/me", headers={"Authorization": key})
    bearer = client.get("/api/v2/users/me", headers={"Authorization": "Bearer " + key})
    assert raw.status_code == bearer.status_code == 200
    assert raw.json()["userid"] == bearer.json()["userid"] == world.users["alice"]
    assert client.get("/api/v2/users/me", headers={"Authorization": "Bearer " + key[:-1] + ("A" if key[-1] != "A" else "B")}
                      ).status_code == 401


def test_the_table_holds_no_key_text(world, pool):
    with pool.tx(readonly=True) as tx:
        rows = [dict(r) for r in tx.all("SELECT * FROM oap.api_keys")]
    assert rows
    for who, key in world.keys.items():
        secret = key.split("_", 2)[-1]
        assert len(secret) >= 32
        for row in rows:
            assert not any(isinstance(v, str) and secret in v for v in row.values()), who


# ------------------------------------------------------------------------------------ a key the platform did not make
@pytest.fixture
def carried(world, pool):
    """A row of the earlier form (a bcrypt hash of a secret this platform never made), as a carried key would be."""
    import bcrypt
    secret = "Ab3" * 29
    php = "$2y$" + bcrypt.hashpw(secret.encode()[:72], bcrypt.gensalt(rounds=4)).decode()[4:]
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.api_keys WHERE id = 4343")
        tx.run("INSERT INTO oap.api_keys (id, user_id, team_id, name, hash_scheme, hash, can_write) "
               "VALUES (4343, :u, :t, 'carried', 'legacy-bcrypt', :h, true)", u=world.users["bob"], t=world.teams["A"], h=php)
    yield "4343-" + secret, php
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.api_keys WHERE id = 4343")


def test_a_key_carried_in_the_earlier_form_is_refused_and_the_row_stays_as_it_was(client, world, pool, carried):
    key, stored = carried
    r = client.get("/api/v2/users/me", headers={"Authorization": key})
    assert r.status_code == 401, r.text
    assert client.get("/api/v2/users/me", headers={"Authorization": "Bearer " + key}).status_code == 401
    with pool.tx(readonly=True) as tx:
        row = tx.one("SELECT hash, hash_scheme, migrated_hash FROM oap.api_keys WHERE id = 4343")
    assert (row["hash"], row["hash_scheme"], row["migrated_hash"]) == (stored, "legacy-bcrypt", None)


def test_the_refusal_of_a_carried_key_is_recorded_without_the_key(client, world, pool, carried, logs):
    key, _stored = carried
    secret = key.split("-", 1)[1]
    with pool.tx(readonly=True) as tx:
        top = tx.val("SELECT coalesce(max(id), 0) FROM oap.refused_tries")
    with logs.at_level("WARNING", "oap.security"):
        assert client.get("/api/v2/users/me", headers={"Authorization": key}).status_code == 401
    lines = [r for r in logs.records if getattr(r, "oap", {}).get("event") == "auth.apikey.refused"]
    assert lines
    # recorded as every refused key is: a refused try in R108's store, an unknown credential at the route's template
    with pool.tx(readonly=True) as tx:
        tries = [dict(r) for r in tx.all("SELECT * FROM oap.refused_tries WHERE id > :t ORDER BY id", t=top)]
    assert [(t["kind"], t["route"]) for t in tries] == [("unknown_credential", "GET /api/v2/users/{user}")], tries
    assert secret not in json.dumps(tries, default=str)
    assert secret not in logs.text and secret not in _audit_text(pool)


def test_nothing_is_accepted_through_the_migrated_hash(client, world, pool, cfg):
    """Whatever a row's migrated_hash holds, it never authenticates: a key whose digest sits only there is refused."""
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    key = "oap_3_" + "Q" * 43
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.api_keys WHERE id = 4344")
        tx.run("INSERT INTO oap.api_keys (id, user_id, team_id, name, hash_scheme, hash, migrated_hash, can_write) "
               "VALUES (4344, :u, :t, 'migrated', 'hmac-sha256', :h, :m, true)",
               u=world.users["bob"], t=world.teams["A"], h=apikeys.digest(pepper, "oap_3_" + "R" * 43),
               m=apikeys.digest(pepper, key))
    try:
        for header in (key, "4344-" + key, "Bearer " + key):
            assert client.get("/api/v2/users/me", headers={"Authorization": header}).status_code == 401, header
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.api_keys WHERE id = 4344")


# --------------------------------------------------------------------------------- a browser write with the cookie
@pytest.fixture
def cookie_session(client, world, pool, cfg):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users["alice"], world.teams["A"])
    return {sessions.COOKIE: cookie}, sessions.csrf_token_for(pepper, cookie)


def _post(client, jar, **headers):
    return client.post("/api/v2/todolist", json={"content": "write"}, cookies=jar, headers=headers)


def test_a_write_with_the_cookie_alone_is_refused_and_with_the_right_token_made(client, cookie_session):
    jar, token = cookie_session
    assert _post(client, jar).status_code == 403
    assert _post(client, jar, **{"X-CSRF-Token": "wrong"}).status_code == 403
    assert _post(client, jar, **{"X-CSRF-Token": token}).status_code == 201


@pytest.mark.parametrize("site", ("cross-site", "same-site"))
def test_a_write_the_browser_says_came_from_another_site_is_refused_even_with_a_right_token(client, cookie_session, site):
    jar, token = cookie_session
    assert _post(client, jar, **{"X-CSRF-Token": token, "Sec-Fetch-Site": site}).status_code == 403
    assert _post(client, jar, **{"X-CSRF-Token": token, "Sec-Fetch-Site": "same-origin"}).status_code == 201


@pytest.mark.parametrize("origin", ("https://evil.example", "https://testserver", "http://testserver:8080",
                                    "http://testserver.evil.example", "null"))
def test_a_write_whose_origin_is_not_exactly_the_installs_is_refused_even_with_a_right_token(client, cookie_session, origin):
    jar, token = cookie_session
    assert _post(client, jar, **{"X-CSRF-Token": token, "Origin": origin}).status_code == 403
    assert _post(client, jar, **{"X-CSRF-Token": token, "Origin": "http://testserver"}).status_code == 201


# ------------------------------------------------------------------------------------------- the __Host- form
@pytest.fixture(scope="module")
def own_host(cfg, world):
    from fastapi.testclient import TestClient
    from oap.main import create_app
    own = copy.copy(cfg)
    own.base_url, own.session_cookie_host_prefix = "https://testserver", True
    with TestClient(create_app(own), base_url="https://testserver") as c:
        yield c, own


def test_at_the_host_prefix_the_cookie_is_the_prefixed_one_and_a_plain_one_is_no_session(own_host, world, pool, cfg):
    client, own = own_host
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users["alice"], world.teams["A"])
    assert sessions.cookie_name(own) == "__Host-oap_session"
    assert client.get("/api/v2/oap/session", headers={"Cookie": "__Host-oap_session=" + cookie}).status_code == 200
    assert client.get("/api/v2/oap/session", headers={"Cookie": "oap_session=" + cookie}).status_code == 401


def test_the_cookie_the_prefixed_install_sets_has_secure_path_root_and_no_domain(own_host, world, pool, cfg):
    client, _own = own_host
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users["alice"], world.teams["A"])
    r = client.delete("/api/v2/oap/session", headers={"Cookie": "__Host-oap_session=" + cookie,
                                                      "X-CSRF-Token": sessions.csrf_token_for(pepper, cookie)})
    assert r.status_code == 200, r.text
    line = next(v for k, v in r.headers.multi_items() if k.lower() == "set-cookie").lower()
    assert line.startswith("__host-oap_session=") and "secure" in line and "path=/" in line and "domain" not in line


@pytest.mark.parametrize("path", ("/oap", "/lab"))
def test_the_install_will_not_start_with_the_prefix_and_a_path_other_than_root(cfg, path):
    bad = copy.copy(cfg)
    bad.base_url, bad.session_cookie_host_prefix, bad.session_cookie_path = "https://testserver", True, path
    with pytest.raises(ValueError, match="path to be /"):
        settings_mod._cookie_rules(bad)
    ok = copy.copy(bad)
    ok.session_cookie_path = "/"
    settings_mod._cookie_rules(ok)
