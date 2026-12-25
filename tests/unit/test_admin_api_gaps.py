# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The API routes LabLynx OAP Admin needs, written before the routes exist.

The shapes below are stated the way the endpoint catalog would state them, and whoever builds the
routes builds these, or changes this file and says why:

  GET /api/v2/oap/apikeys   Every live API key on the installation. Site administrator only.
                            200, an array of {id, name, userid, fullname, team, team_name, created_at,
                            last_used_at, can_write, site_scope, hash}. hash is always null, and the
                            text of a key is never in the answer.
  GET /api/v2/oap/teams     Every team, with whether it is archived. Site administrator only. Added when the
                            Teams screen was built: GET /teams answers unchanged and cannot say so.
  GET /api/v2/oap/health    Whether the installation is healthy. Site administrator only.
                            200, {ok, checks}: the same four checks /readyz makes (database, migrations,
                            file_store, api_key_pepper), each "ok" or a reason. Answered from anywhere,
                            unlike /readyz, and 200 even when ok is false, because the question was
                            answered: the status code of this route says nothing about the installation.

What was assumed:
  * A site administrator is a person with is_sysadmin. A team administrator is not one.
  * Revoking somebody else's key needs NO new route. DELETE /api/v2/apikeys/{key_id} already lets a site
    administrator do it. Those tests pass today and carry no mark: they hold the existing route to it.
  * Refused means 403 for a signed-in caller who is not a site administrator, and 401 with no credentials.
  * Both routes are reads, so they keep answering while the installation is read-only.

Scratch database only: one per file, from conftest. Nothing here reaches a live installation.
"""
import secrets

import pytest
from fastapi.testclient import TestClient

from oap.people import config as CFG

KEYS = "/api/v2/oap/apikeys"
HEALTH = "/api/v2/oap/health"
TEAMS = "/api/v2/oap/teams"
CHECKS = {"database", "migrations", "file_store", "api_key_pepper"}
READ_ONLY_REFUSED = 403


@pytest.fixture(scope="module", autouse=True)
def site_config_restored(pool):
    """Put site_config back as it was, whatever a test left."""
    with pool.tx() as tx:
        before = tx.all("SELECT name, value, is_secret, value_enc FROM oap.site_config")
    yield
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config")
        for r in before:
            tx.run("INSERT INTO oap.site_config (name, value, is_secret, value_enc) VALUES (:n, :v, :s, :e)",
                   n=r["name"], v=r["value"], s=r["is_secret"], e=r["value_enc"])


@pytest.fixture(scope="module")
def sealing(cfg, tmp_path_factory):
    path = str(tmp_path_factory.mktemp("seal") / "secret.key")
    CFG.make_secret_key(path)
    old = cfg.secret_key_file
    cfg.secret_key_file = path
    yield path
    cfg.secret_key_file = old


@pytest.fixture
def read_only(pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    yield
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


def _make_key(client, world, who, name):
    r = client.post("/api/v2/apikeys", json={"name": name, "canwrite": 1}, headers=world.h(who))
    assert r.status_code == 201, r.text
    return r.json()["id"], r.json()["key"]


def _live_ids(client, world):
    r = client.get(KEYS, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    return {row["id"]: row for row in r.json()}


def _audit_count(pool):
    with pool.tx() as tx:
        return tx.val("SELECT count(*) FROM oap.audit_events")


# -------------------------------------------------------------------- the site-wide key list
def test_the_list_shows_the_keys_of_different_people(client, world):
    rows = client.get(KEYS, headers=world.h("sys"))
    assert rows.status_code == 200, rows.text
    by_owner = {}
    for row in rows.json():
        by_owner.setdefault(row["userid"], []).append(row)
    for who in ("sys", "admin", "alice", "bob", "bea", "out"):
        assert world.users[who] in by_owner, who
    alice = by_owner[world.users["alice"]]
    assert {"alice", "ro"} <= {row["name"] for row in alice}
    row = next(r for r in alice if r["name"] == "alice")
    assert {"id", "name", "userid", "fullname", "team", "team_name", "created_at", "last_used_at", "can_write",
            "site_scope", "hash"} <= set(row)
    assert row["fullname"] == "Alice Test" and row["team"] == world.teams["A"] and row["team_name"] == "Team A"
    assert row["created_at"]


def test_the_list_shows_when_a_key_was_last_used(client, world):
    kid, key = _make_key(client, world, "bob", "for last used")
    assert _live_ids(client, world)[kid]["last_used_at"] is None
    assert client.get("/api/v2/users/me", headers={"Authorization": key}).status_code == 200
    assert _live_ids(client, world)[kid]["last_used_at"]


@pytest.mark.parametrize("who", ["admin", "alice", "alice_ro", "bea", "out"])
def test_the_list_is_refused_for_anyone_else(client, world, who):
    r = client.get(KEYS, headers=world.h(who))
    assert r.status_code == 403, r.text
    assert "oap_" not in r.text


def test_the_list_is_refused_with_no_credentials(client):
    assert client.get(KEYS).status_code == 401


def test_the_list_never_carries_a_key_or_its_hash(client, world, pool):
    kid, key = _make_key(client, world, "bea", "never shown")
    r = client.get(KEYS, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    with pool.tx() as tx:
        hashes = [row["hash"] for row in tx.all("SELECT hash FROM oap.api_keys")]
    assert hashes
    for stored in hashes:
        assert stored not in r.text
    for text in list(world.keys.values()) + [key]:
        assert text not in r.text
    assert all(row["hash"] is None for row in r.json())


def test_a_revoked_key_leaves_the_list(client, world):
    kid, key = _make_key(client, world, "alice", "to leave the list")
    assert kid in _live_ids(client, world)
    assert client.delete("/api/v2/apikeys/%d" % kid, headers=world.h("sys")).status_code == 204
    assert kid not in _live_ids(client, world)


def test_the_list_is_answered_on_a_read_only_installation(client, world, read_only):
    assert client.get(KEYS, headers=world.h("sys")).status_code == 200


# ------------------------------------------------ revoking: the existing route, held to it
def test_an_administrator_revokes_another_persons_key(client, world, pool):
    kid, key = _make_key(client, world, "alice", "revoked by the site")
    h = {"Authorization": key}
    assert client.get("/api/v2/users/me", headers=h).status_code == 200
    assert client.delete("/api/v2/apikeys/%d" % kid, headers=world.h("sys")).status_code == 204
    assert client.get("/api/v2/users/me", headers=h).status_code == 401
    with pool.tx() as tx:
        rows = tx.all("SELECT detail FROM oap.audit_events WHERE category = 'apikey.delete'")
    assert any(r["detail"].get("api_key_id") == kid for r in rows)


@pytest.mark.parametrize("who", ["admin", "bob", "bea"])
def test_revoking_another_persons_key_is_refused_for_anyone_else(client, world, who):
    kid, key = _make_key(client, world, "alice", "not theirs " + who)
    assert client.delete("/api/v2/apikeys/%d" % kid, headers=world.h(who)).status_code == 403
    assert client.get("/api/v2/users/me", headers={"Authorization": key}).status_code == 200
    assert client.delete("/api/v2/apikeys/%d" % kid, headers=world.h("alice")).status_code == 204


def test_revoking_is_refused_on_a_read_only_installation(client, world, read_only):
    with_key = client.get("/api/v2/apikeys", headers=world.h("alice")).json()
    r = client.delete("/api/v2/apikeys/%d" % with_key[0]["id"], headers=world.h("sys"))
    assert r.status_code == READ_ONLY_REFUSED, r.text


# ---------------------------------------------------------------- the administrators' health
def test_health_answers_an_administrator(client, world):
    r = client.get(HEALTH, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    assert set(body["checks"]) == CHECKS | {"secret_sealing_key"}        # named, not counted in ok
    assert all(str(body["checks"][k]).startswith("ok") for k in CHECKS), body


def test_health_is_answered_away_from_the_server_itself(client, world):
    """/readyz answers only the machine it runs on, which is why administrators need this route."""
    outside = TestClient(client.app, client=("203.0.113.9", 50000))
    assert outside.get("/readyz").status_code == 404
    r = outside.get(HEALTH, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True


@pytest.mark.parametrize("who", ["admin", "alice", "alice_ro", "bea", "out"])
def test_health_is_refused_for_anyone_else(client, world, who):
    r = client.get(HEALTH, headers=world.h(who))
    assert r.status_code == 403, r.text
    assert "checks" not in r.text


def test_health_is_refused_with_no_credentials(client):
    assert client.get(HEALTH).status_code == 401


def test_health_names_what_is_wrong_and_still_answers_200(client, world, pool):
    with pool.tx() as tx:
        saved = tx.one("SELECT version, name, sha256, duration_ms, applied_at FROM oap.schema_migrations "
                       "ORDER BY version DESC LIMIT 1")
        tx.run("DELETE FROM oap.schema_migrations WHERE version = :v", v=saved["version"])
    try:
        r = client.get(HEALTH, headers=world.h("sys"))
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["ok"] is False
        assert body["checks"]["migrations"].startswith("behind")
        assert body["checks"]["database"].startswith("ok")
    finally:
        with pool.tx() as tx:
            tx.run("INSERT INTO oap.schema_migrations (version, name, sha256, duration_ms, applied_at) "
                   "VALUES (:v, :n, :s, :ms, :at)", v=saved["version"], n=saved["name"],
                   s=saved["sha256"], ms=saved["duration_ms"], at=saved["applied_at"])
    assert client.get("/readyz").status_code == 200


def test_health_gives_away_no_path_or_database_name(client, world, cfg, scratchdb):
    r = client.get(HEALTH, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    for text in (cfg.files_root, cfg.api_key_pepper_file, scratchdb):
        assert text not in r.text


def test_health_is_answered_on_a_read_only_installation_and_writes_nothing(client, world, pool, read_only):
    before = _audit_count(pool)
    assert client.get(HEALTH, headers=world.h("sys")).status_code == 200
    assert _audit_count(pool) == before


# ----------------------------------------------------------------- secrets are never read back
def _plain_get_paths(client):
    """Every GET route with no path parameter that the application publishes."""
    return sorted(path for path, ops in client.app.openapi()["paths"].items() if "get" in ops and "{" not in path)


def test_every_secret_can_be_set_and_no_get_route_answers_it(client, world, pool, sealing):
    """Searched for by value across every published GET route, so a new route is covered without
    anybody remembering to add it here."""
    values = {name: "sentinel-" + secrets.token_hex(12) for name in sorted(CFG.SECRETS)}
    h = world.h("sys")
    try:
        r = client.patch("/api/v2/config", json=values, headers=h)
        assert r.status_code == 200, r.text
        paths = _plain_get_paths(client)
        assert "/api/v2/config" in paths and "/api/v2/idps" in paths
        for path in paths:
            answer = client.get(path, headers=h)
            for name, value in values.items():
                assert value not in answer.text, (path, name)
        answer = client.get("/api/v2/config", headers=h).json()
        for name in values:
            assert answer[name] == "" and answer[name + "_is_set"] is True, name
        with pool.tx() as tx:
            events = tx.all("SELECT old_value, new_value, detail::text AS detail FROM oap.audit_events")
        text = repr(events)
        for value in values.values():
            assert value not in text
    finally:
        client.patch("/api/v2/config", json={name: "" for name in values}, headers=h)


def test_the_new_routes_are_among_those_searched(client):
    """The search above reaches a route only if it publishes itself: a route hidden from the contract
    would escape it, and would also be a call outside the contract."""
    assert {KEYS, HEALTH, TEAMS} <= set(_plain_get_paths(client))


# -------------------------------------------------------------------- the site-wide team list
def _team_row(client, world, team_id):
    r = client.get(TEAMS, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    return next(t for t in r.json() if t["id"] == team_id)


def test_the_team_list_says_which_teams_are_archived(client, world):
    h = world.h("sys")
    made = client.post("/api/v2/teams", json={"name": "To archive"}, headers=h)
    assert made.status_code == 201, made.text
    tid = next(t["id"] for t in client.get("/api/v2/teams", headers=h).json() if t["name"] == "To archive")
    row = _team_row(client, world, tid)
    assert row["archived"] == 0 and row["visible"] == 1 and row["members"] == 0 and row["created_at"]
    body = {"action": "archive", "confirm": "To archive"}
    assert client.post("/api/v2/oap/teams/%d/archive" % tid, json=body, headers=h).status_code == 200
    assert _team_row(client, world, tid)["archived"] == 1
    body["action"] = "restore"
    assert client.post("/api/v2/oap/teams/%d/archive" % tid, json=body, headers=h).status_code == 200
    assert _team_row(client, world, tid)["archived"] == 0


def test_a_hidden_team_nobody_archived_is_not_archived(client, world):
    tid = world.teams["C"]
    h = world.h("sys")
    assert client.patch("/api/v2/teams/%d" % tid, json={"visible": 0}, headers=h).status_code == 200
    try:
        row = _team_row(client, world, tid)
        assert row["visible"] == 0 and row["archived"] == 0
    finally:
        client.patch("/api/v2/teams/%d" % tid, json={"visible": 1}, headers=h)


def test_the_team_list_counts_active_people(client, world):
    assert _team_row(client, world, world.teams["A"])["members"] >= 3


@pytest.mark.parametrize("who", ["admin", "alice", "alice_ro", "bea", "out"])
def test_the_team_list_is_refused_for_anyone_else(client, world, who):
    assert client.get(TEAMS, headers=world.h(who)).status_code == 403


def test_the_team_list_is_refused_with_no_credentials(client):
    assert client.get(TEAMS).status_code == 401


def test_the_team_list_is_answered_on_a_read_only_installation(client, world, read_only):
    assert client.get(TEAMS, headers=world.h("sys")).status_code == 200


def test_the_old_team_list_answers_unchanged(client, world):
    row = client.get("/api/v2/teams", headers=world.h("sys")).json()[0]
    assert "archived" not in row and "members" not in row


# --------------------------------------------------------------------- instance information
def test_info_answers_the_platforms_own_names(client, world):
    info = client.get("/api/v2/info", headers=world.h("alice")).json()
    assert info["oap_version"] and info["oap_api_revision"] and "oap_source_url" in info


# --------------------------------------------------------------------------- the mail settings
MAIL_SETTINGS = {"smtp_address": "mail.example.com", "smtp_port": "2525", "smtp_encryption": "tls",
                 "smtp_username": "sender", "smtp_verify_cert": "1", "mail_from": "site@example.com",
                 "email_send_grouped": "1", "mail_subject_prefix": "[Site]",
                 "mail_reply_to": "no-reply@example.com"}


def test_every_mail_setting_can_be_set_through_the_config_routes(client, world, pool):
    """Every name the mail module reads, so one added there and not to the routes fails here."""
    from oap import mail
    assert set(MAIL_SETTINGS) == set(mail.NAMES)
    h = world.h("sys")
    r = client.patch("/api/v2/config", json=MAIL_SETTINGS, headers=h)
    assert r.status_code == 200, r.text
    answer = client.get("/api/v2/config", headers=h).json()
    for name, value in MAIL_SETTINGS.items():
        assert answer[name] == value, name
    assert answer["smtp_password"] == "" and "smtp_password_is_set" in answer


# ------------------------------------------------------------- the forged-request token on a write
TODO = "/api/v2/todolist"


@pytest.fixture
def session_of_bea(cfg, pool, world):
    from oap.auth import apikeys, sessions
    with pool.tx() as tx:
        cookie = sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["bea"], world.teams["B"])
    return {sessions.COOKIE: cookie}


def _token(client, jar):
    return client.get("/api/v2/oap/session", cookies=jar).json()["csrf_token"]


def test_a_session_write_with_no_token_is_refused_wherever_it_says_it_came_from(client, cfg, session_of_bea):
    for extra in ({}, {"Origin": cfg.base_url}, {"X-CSRF-Token": ""}):
        r = client.post(TODO, json={"content": "x"}, cookies=session_of_bea, headers=extra)
        assert r.status_code == 403, (extra, r.text)


def test_a_session_read_over_post_needs_the_token_too(client, session_of_bea):
    body = {"from": "entries", "select": ["id"]}
    assert client.post("/api/v2/oap/query", json=body, cookies=session_of_bea).status_code == 403
    r = client.post("/api/v2/oap/query", json=body, cookies=session_of_bea,
                    headers={"X-CSRF-Token": _token(client, session_of_bea)})
    assert r.status_code == 200, r.text


def test_a_session_write_with_its_token_is_accepted(client, session_of_bea):
    r = client.post(TODO, json={"content": "with token"}, cookies=session_of_bea,
                    headers={"X-CSRF-Token": _token(client, session_of_bea)})
    assert r.status_code == 201, r.text


def test_an_api_key_write_needs_no_token(client, world):
    assert client.post(TODO, json={"content": "by key"}, headers=world.h("bea")).status_code == 201


def test_a_read_needs_no_token(client, session_of_bea):
    assert client.get("/api/v2/users/me", cookies=session_of_bea).status_code == 200


@pytest.mark.parametrize("value", ["0", "false", "no", "off"])
def test_no_setting_turns_the_token_off(tmp_path, monkeypatch, value):
    """An Origin header never stands in for the token, so the old OAP_REQUIRE_SESSION_TOKEN=0 is gone. Left in an
    installation's settings file, it is an unknown name and changes nothing."""
    from oap import settings
    env = tmp_path / "oap.env"
    env.write_text("OAP_REQUIRE_SESSION_TOKEN=%s\n" % value)
    monkeypatch.delenv("OAP_REQUIRE_SESSION_TOKEN", raising=False)
    s = settings.load(env_file=str(env))
    assert not hasattr(s, "require_session_token") and s.extra.get("OAP_REQUIRE_SESSION_TOKEN") == value
