# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The health answer's file-store and API key pepper lines, and what a missing or replaced pepper does.

The Validation Manual's exercises OM-01 and DR-05 and the Security Manual state these; test_readyz.py proves only the
database and migrations lines. Each fault is made on a fresh instance of the Platform (a restart, as the server
administrator's procedure does it), because the Platform reads its pepper once and keeps it:

  * a file store that cannot be written: /readyz and an administrator's GET /api/v2/oap/health name file_store, and only it;
  * a pepper missing (or too short): both name api_key_pepper as missing, every API key is refused with 503 and a sentence
    that says why, single sign-on is refused too, and a session opened before the fault still reads the health answer;
  * a pepper replaced: the health answer names api_key_pepper as replaced (a check value made from the pepper the
    first time the Platform starts with it, never the pepper itself, and never shown in the site's settings), every key
    made before is refused with 401 and a sentence that names a changed pepper as one cause, the same answer whether or
    not the key exists, a key made under the new pepper works, and a person signs in through the identity provider as
    before;
  * the original pepper back: every old key works again and the health answer is ok;
  * a deliberate change accepted (`oap accept-pepper`): the health answer is ok under the new pepper.

Scratch database, temporary folders and a local stand-in identity provider only. Nothing here reaches a live installation."""
import dataclasses
import os
import shutil
import sys
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conftest import open_write_lock  # noqa: E402
from oap import settings as settings_mod  # noqa: E402
from oap.auth import apikeys, saml, sessions, xmldsig  # noqa: E402
from oap.auth.saml import CODE_REDIRECT  # noqa: E402
from saml_idp_local import LocalIdP, make_keypair, write_keypair  # noqa: E402

BASE = "https://testserver"
SP_ENTITY = BASE + "/auth/saml/metadata"
ACS = BASE + "/auth/saml/acs"
FOUR = ("database", "migrations", "file_store", "api_key_pepper")


@pytest.fixture(scope="module")
def cfg(scratchdb, tmp_path_factory):
    t = tmp_path_factory.mktemp("readiness")
    key, cert = make_keypair("LabLynx.One Platform test service provider")
    kp, cp = write_keypair(t, key, cert)
    c = settings_mod.Settings(database_url="postgresql:///%s" % scratchdb, api_key_pepper_file=str(t / "pepper"),
                              files_root=str(t / "files"), base_url=BASE, timezone="America/Chicago", pool_size=2,
                              rate_burst=0, saml_sp_key=kp, saml_sp_crt=cp)
    apikeys.make_pepper_file(c.api_key_pepper_file)
    c.write_lock_record_file = str(t / "write-lock-record.json")      # #103 R115: the tests' installation is open
    open_write_lock(c)
    return c


@pytest.fixture(scope="module")
def idp(pool, world):
    i = LocalIdP()
    with pool.tx() as tx:
        i.install(tx, binding=CODE_REDIRECT)
    return i


class Started:
    """One instance of the Platform on the given settings: a fresh process, as after a restart."""

    def __init__(self, c):
        from fastapi.testclient import TestClient
        from oap.main import create_app
        self.app = create_app(c)
        self.client = TestClient(self.app, base_url=BASE, follow_redirects=False)

    def __enter__(self):
        self.client.__enter__()
        return self.client

    def __exit__(self, *exc):
        self.client.__exit__(*exc)
        self.app.state.pool.close()


def with_(c, **changes):
    return dataclasses.replace(c, **changes)


def readyz(client):
    r = client.get("/readyz")
    return r.status_code, r.json()


def health(client, headers=None, cookies=None):
    """X-25's answer. It also carries audit_copy (#103 R88 (5)), which /readyz doesn't and which never counts in ok, so
    it is checked here and set aside for the comparison with /readyz."""
    r = client.get("/api/v2/oap/health", headers=headers or {}, cookies=cookies or {})
    body = r.json()
    if r.status_code == 200:
        assert isinstance(body.pop("audit_copy"), dict)
        assert isinstance(body.pop("accounts_ending"), list)      # #103 R113 (4): the warned accounts, never part of ok
        assert set(body.pop("write_lock")) == {"locked", "writes_until", "time"}     # #103 R115 (7), never part of ok
        assert set(body.pop("administrators")) == {"active", "without_end_date", "ok", "words"}   # #103 R92 (2), never part of ok
        st = body.pop("setup")                                     # #110 R26 (D.4810): the setup state, never part of ok
        assert {"state", "complete", "missing", "builtin"} <= set(st) and isinstance(st["missing"], list)
    return r.status_code, body


def every_key_answers(client, world):
    return {who: client.get("/api/v2/oap/session", headers={"Authorization": key}).status_code
            for who, key in world.keys.items()}


def a_session(cfg, pool, world, who="sys", team="C"):
    with pool.tx() as tx:
        return sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users[who], world.teams[team])


def sign_in(client, idp, email="alice@example.com"):
    """The whole single sign-on: the start, the identity provider's signed answer, the session cookie it sets."""
    r = client.get("/auth/saml/login", params={"next": "/"})
    if r.status_code != 302:
        return r.status_code, r.json().get("message", "")
    q = parse_qs(urlparse(r.headers["location"]).query)
    rid = xmldsig.parse(saml.inflate(q["SAMLRequest"][0])).get("ID")
    r = client.post("/auth/saml/acs", data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                         in_response_to=rid, email=email),
                                            "RelayState": rid})
    if r.status_code != 302:
        return r.status_code, r.text
    s = client.get("/api/v2/oap/session")
    return s.status_code, s.json().get("via")


# --------------------------------------------------------------------------------------------- healthy
def test_the_healthy_answer_says_all_four_are_ok_on_both_routes(cfg, world):
    with Started(cfg) as c:
        status, body = readyz(c)
        # The secret-sealing key is named beside the four, and not counted in ok
        assert status == 200 and body["ok"] is True and sorted(body["checks"]) == sorted(FOUR + ("secret_sealing_key",))
        assert all(body["checks"][k].startswith("ok") for k in FOUR), body
        status, admin = health(c, headers=world.h("sys"))
        assert status == 200 and admin == body
        assert set(every_key_answers(c, world).values()) == {200}


def test_the_health_answer_is_a_site_administrators(cfg, world):
    with Started(cfg) as c:
        assert health(c, headers=world.h("admin"))[0] == 403


# --------------------------------------------------------------------------------------------- the file store
def test_a_file_store_that_cannot_be_written_is_named_and_only_it(cfg, world, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root writes through a read-only folder")
    store = tmp_path / "store"
    store.mkdir()
    os.chmod(store, 0o500)
    try:
        with Started(with_(cfg, files_root=str(store))) as c:
            status, body = readyz(c)
            assert status == 503 and body["ok"] is False
            assert body["checks"]["file_store"].startswith("not writable"), body
            assert str(store) not in body["checks"]["file_store"]        # a state or an error's type, never a path
            assert all(body["checks"][k].startswith("ok") for k in FOUR if k != "file_store"), body
            status, admin = health(c, headers=world.h("sys"))
            assert status == 200 and admin == body
    finally:
        os.chmod(store, 0o700)
    with Started(with_(cfg, files_root=str(store))) as c:          # put back: healthy again
        assert readyz(c)[0] == 200


def test_a_file_store_path_that_is_a_file_is_named_too(cfg, tmp_path):
    blocked = tmp_path / "not-a-folder"
    blocked.write_text("x")
    with Started(with_(cfg, files_root=str(blocked))) as c:
        status, body = readyz(c)
        assert status == 503 and body["checks"]["file_store"].startswith("not writable"), body


# --------------------------------------------------------------------------------------------- the pepper missing
@pytest.mark.parametrize("how", ["removed", "too short", "unreadable"])
def test_a_missing_pepper_is_named_and_refuses_every_api_key(cfg, world, tmp_path, how):
    path = tmp_path / "pepper"
    if how == "too short":
        path.write_bytes(b"short")
    elif how == "unreadable":
        if os.geteuid() == 0:
            pytest.skip("root reads an unreadable file")
        shutil.copy(cfg.api_key_pepper_file, path)
        os.chmod(path, 0)
    with Started(with_(cfg, api_key_pepper_file=str(path))) as c:
        status, body = readyz(c)
        assert status == 503 and body["ok"] is False and body["checks"]["api_key_pepper"] == "missing", body
        assert all(body["checks"][k].startswith("ok") for k in FOUR if k != "api_key_pepper"), body
        answers = every_key_answers(c, world)
        assert len(answers) >= 7 and set(answers.values()) == {503}, answers
        r = c.get("/api/v2/oap/session", headers=world.h("sys"))
        assert "pepper is missing" in r.json()["message"]
        # through the API, an administrator's own key cannot read the health answer either
        assert health(c, headers=world.h("sys"))[0] == 503


def test_with_the_pepper_missing_single_sign_on_is_refused_and_an_open_session_reads_the_health(cfg, pool, world, idp,
                                                                                                tmp_path):
    cookie = a_session(cfg, pool, world)
    with Started(with_(cfg, api_key_pepper_file=str(tmp_path / "gone"))) as c:
        status, words = sign_in(c, idp)
        assert status == 503 and "pepper is missing" in words, (status, words)
        status, body = health(c, cookies={sessions.cookie_name(cfg): cookie})
        assert status == 200 and body["checks"]["api_key_pepper"] == "missing", body


# --------------------------------------------------------------------------------------------- the pepper replaced
def check_rows(pool):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT name, value FROM oap.site_config")


def test_the_first_start_records_a_check_value_and_never_the_pepper(cfg, pool, world):
    with Started(cfg) as c:
        assert readyz(c)[0] == 200
        rows = {r["name"]: r["value"] for r in check_rows(pool)}
        pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
        assert rows[apikeys.PEPPER_CHECK] == apikeys.pepper_check_value(pepper)
        assert all(pepper.decode() not in str(v) for v in rows.values())            # the pepper itself is never kept
        r = c.get("/api/v2/config", headers=world.h("sys"))
        assert r.status_code == 200 and apikeys.PEPPER_CHECK not in r.json(), r.json()     # nor shown as a setting
        assert apikeys.pepper_check_value(pepper) not in r.text


def test_a_replaced_pepper_is_named_and_refuses_every_existing_key_and_signing_in_still_works(cfg, pool, world, idp,
                                                                                             tmp_path):
    with Started(cfg) as c:                                                    # the original is the one recorded
        assert readyz(c)[1]["checks"]["api_key_pepper"] == "ok"
    other = str(tmp_path / "other-pepper")
    assert apikeys.make_pepper_file(other)
    assert apikeys.read_pepper(other) != apikeys.read_pepper(cfg.api_key_pepper_file)
    cookie = a_session(cfg, pool, world)
    with Started(with_(cfg, api_key_pepper_file=other)) as c:
        status, body = readyz(c)
        assert status == 503 and body["ok"] is False, body
        assert body["checks"]["api_key_pepper"] == apikeys.PEPPER_REPLACED, body
        assert all(body["checks"][k].startswith("ok") for k in FOUR if k != "api_key_pepper"), body
        status, admin = health(c, cookies={sessions.cookie_name(cfg): cookie})   # a session still reads it
        assert status == 200 and admin == body
        answers = every_key_answers(c, world)
        assert len(answers) >= 7 and set(answers.values()) == {401}, answers
        with pool.tx() as tx:
            _kid, made_again = apikeys.create(tx, apikeys.read_pepper(other), world.users["alice"], world.teams["A"],
                                              "made again under the new pepper")
        assert c.get("/api/v2/oap/session", headers={"Authorization": made_again}).status_code == 200
        assert sign_in(c, idp) == (200, "session")
    # the original pepper back: every old key works again, the health answer is ok, the in-between key is refused
    with Started(cfg) as c:
        assert readyz(c)[1]["checks"]["api_key_pepper"] == "ok"
        assert set(every_key_answers(c, world).values()) == {200}
        assert c.get("/api/v2/oap/session", headers={"Authorization": made_again}).status_code == 401


def test_a_refused_key_says_a_changed_pepper_may_be_why_and_the_same_whether_or_not_it_exists(cfg, pool, world):
    with pool.tx() as tx:
        kid, revoked = apikeys.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["bob"],
                                      world.teams["A"], "revoked")
        tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE id = :i", i=kid)
    real = world.keys["alice"]
    m = apikeys.KEY_RE.match(real.replace("Bearer ", ""))
    wrong_secret = "oap_%s_%s" % (m.group(1), "A" * 43)                       # an id that exists, a wrong secret
    no_such_id = "oap_999999_%s" % ("A" * 43)
    with Started(cfg) as c:
        bodies = []
        for key in (revoked, wrong_secret, no_such_id, "not a key at all"):
            r = c.get("/api/v2/oap/session", headers={"Authorization": key})
            assert r.status_code == 401, (key, r.status_code)
            bodies.append(r.json())
    assert all(b == bodies[0] for b in bodies), bodies                       # nothing tells one key from another
    assert bodies[0]["message"] == "No corresponding API key found!"         # 2.x's own words stay
    assert "pepper has been changed" in bodies[0]["description"], bodies[0]


def test_a_deliberate_change_accepted_reads_ok(cfg, pool, world, tmp_path):
    other = str(tmp_path / "accepted-pepper")
    assert apikeys.make_pepper_file(other)
    try:
        assert apikeys.accept_pepper(pool, apikeys.read_pepper(other)) is True
        assert apikeys.accept_pepper(pool, apikeys.read_pepper(other)) is False         # once is enough
        with Started(with_(cfg, api_key_pepper_file=other)) as c:
            status, body = readyz(c)
            assert status == 200 and body["checks"]["api_key_pepper"] == "ok", body
        with Started(cfg) as c:                                                # now the original reads as replaced
            assert readyz(c)[1]["checks"]["api_key_pepper"] == apikeys.PEPPER_REPLACED
    finally:
        apikeys.accept_pepper(pool, apikeys.read_pepper(cfg.api_key_pepper_file))
    with Started(cfg) as c:
        assert readyz(c)[0] == 200


def test_the_accept_pepper_command_records_the_current_pepper(cfg, pool, monkeypatch, tmp_path, capsys):
    from oap import cli
    other = str(tmp_path / "command-pepper")
    assert apikeys.make_pepper_file(other)
    monkeypatch.setattr(cli.settings_mod, "load", lambda: with_(cfg, api_key_pepper_file=other))
    try:
        assert cli.main(["accept-pepper"]) == 0
        assert "recorded the current pepper" in capsys.readouterr().out
        assert apikeys.pepper_state(pool, apikeys.read_pepper(other)) == "ok"
        assert apikeys.pepper_state(pool, apikeys.read_pepper(cfg.api_key_pepper_file)) == apikeys.PEPPER_REPLACED
    finally:
        apikeys.accept_pepper(pool, apikeys.read_pepper(cfg.api_key_pepper_file))
