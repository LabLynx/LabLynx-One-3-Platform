# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R96 (1): a site administrator lists and ends any person's sessions, with a reason, audited, and it works on a
read-only installation. Runs against this file's own scratch database; touches no live system."""
import contextlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap.auth import apikeys, sessions  # noqa: E402


def _open(pool, cfg, world, who, team="A", agent="Browser R96"):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        return sessions.create(tx, pepper, world.users[who], world.teams[team], user_agent=agent)


def _fresh(pool, world, who):
    with pool.tx() as tx:
        tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE user_id = :u AND revoked_at IS NULL", u=world.users[who])


def _works(client, cfg, cookie):
    return client.get("/api/v2/oap/session", cookies={sessions.cookie_name(cfg): cookie}).status_code == 200


def _signouts(pool, since):
    with pool.tx() as tx:
        rows = tx.all("SELECT actor_user_id, detail FROM oap.audit_events WHERE category = 'auth.signout' "
                      "AND id > :i ORDER BY id", i=since)
    return [(r["actor_user_id"], json.loads(r["detail"]) if isinstance(r["detail"], str) else r["detail"]) for r in rows]


def _last(pool):
    with pool.tx() as tx:
        return tx.val("SELECT coalesce(max(id), 0) FROM oap.audit_events")


@contextlib.contextmanager
def _read_only(pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        yield
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


def test_a_site_administrator_lists_any_persons_sessions(client, pool, cfg, world):
    _fresh(pool, world, "alice")
    a = _open(pool, cfg, world, "alice", agent="Alice phone")
    _open(pool, cfg, world, "bob")
    path = "/api/v2/oap/users/%d/sessions" % world.users["alice"]
    r = client.get(path, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    rows = r.json()
    assert [x["handle"] for x in rows] == [sessions.handle(sessions.hash_cookie(a))]
    assert set(rows[0]) == {"handle", "current", "team", "created_at", "last_seen_at", "expires_at", "user_agent"}
    assert rows[0]["current"] is False and rows[0]["user_agent"] == "Alice phone"
    assert a not in r.text
    for who in ("admin", "bob", "bea", "out"):
        assert client.get(path, headers=world.h(who)).status_code == 403, who
    assert client.get("/api/v2/oap/users/999999/sessions", headers=world.h("sys")).status_code == 404
    assert client.get("/api/v2/oap/users/x/sessions", headers=world.h("sys")).status_code == 400


def test_a_site_administrator_ends_one_session_with_a_reason_and_it_is_audited(client, pool, cfg, world):
    _fresh(pool, world, "alice")
    lost = _open(pool, cfg, world, "alice", agent="Lost laptop")
    kept = _open(pool, cfg, world, "alice")
    handle = sessions.handle(sessions.hash_cookie(lost))
    since = _last(pool)
    r = client.request("DELETE", "/api/v2/oap/users/%d/sessions/%s" % (world.users["alice"], handle),
                       headers=world.h("sys"), json={"reason": "laptop stolen"})
    assert r.status_code == 200 and r.json() == {"ended": 1}, r.text
    assert not _works(client, cfg, lost) and _works(client, cfg, kept)
    assert _signouts(pool, since) == [(world.users["sys"], {"by": "sysadmin", "userid": world.users["alice"],
                                                          "session": handle, "reason": "laptop stolen"})]
    # someone else's handle, or a made-up one, is one answer
    bobs = sessions.handle(sessions.hash_cookie(_open(pool, cfg, world, "bob")))
    for h in (bobs, "0" * 32, handle):
        assert client.delete("/api/v2/oap/users/%d/sessions/%s" % (world.users["alice"], h),
                             headers=world.h("sys")).status_code == 404
    for who in ("admin", "bob", "out"):
        assert client.delete("/api/v2/oap/users/%d/sessions/%s" % (world.users["alice"], handle),
                             headers=world.h(who)).status_code == 403
    assert client.delete("/api/v2/oap/users/%d/sessions/%s" % (world.users["alice"], handle),
                         headers=world.h("sys_site")).status_code == 403


def test_ending_all_of_a_persons_sessions_takes_a_reason_and_without_one_is_as_before(client, pool, cfg, world):
    _fresh(pool, world, "alice")
    cs = [_open(pool, cfg, world, "alice") for _ in range(2)]
    since = _last(pool)
    path = "/api/v2/oap/users/%d/sessions" % world.users["alice"]
    r = client.request("DELETE", path, headers=world.h("sys"), json={"reason": "leaving the lab"})
    assert r.status_code == 200 and r.json() == {"ended": 2}
    assert [d["reason"] for _, d in _signouts(pool, since)] == ["leaving the lab"] * 2
    assert not any(_works(client, cfg, c) for c in cs)
    _open(pool, cfg, world, "alice")
    since = _last(pool)
    assert client.delete(path, headers=world.h("sys")).json() == {"ended": 1}
    assert "reason" not in _signouts(pool, since)[0][1]
    assert client.request("DELETE", path, headers=world.h("sys"), json={"reason": "x" * 501}).status_code == 400
    assert client.request("DELETE", path, headers=world.h("sys"), json={"reason": 5}).status_code == 400


def test_ending_sessions_works_on_a_read_only_installation_and_other_writes_do_not(client, pool, cfg, world):
    _fresh(pool, world, "alice")
    _fresh(pool, world, "bea")
    c1 = _open(pool, cfg, world, "alice")
    c2 = _open(pool, cfg, world, "alice")
    c3 = _open(pool, cfg, world, "bea", "B")
    c4 = _open(pool, cfg, world, "bea", "B")
    with _read_only(pool):
        # the administrator ends one, then all
        h = sessions.handle(sessions.hash_cookie(c1))
        r = client.delete("/api/v2/oap/users/%d/sessions/%s" % (world.users["alice"], h), headers=world.h("sys"))
        assert r.status_code == 200, r.text
        assert client.delete("/api/v2/oap/users/%d/sessions" % world.users["alice"],
                             headers=world.h("sys")).json() == {"ended": 1}
        assert not _works(client, cfg, c1) and not _works(client, cfg, c2)
        # a person ends their own other session
        jar = {sessions.cookie_name(cfg): c3}
        tok = client.get("/api/v2/oap/session", cookies=jar).json()["csrf_token"]
        r = client.delete("/api/v2/oap/sessions/" + sessions.handle(sessions.hash_cookie(c4)), cookies=jar,
                          headers={"X-CSRF-Token": tok})
        assert r.status_code == 200, r.text
        assert not _works(client, cfg, c4)
        # a different write is still refused
        r = client.post("/api/v2/oap/users/%d/refuse" % world.users["bob"], headers=world.h("sys"), json={})
        assert r.status_code == 403
