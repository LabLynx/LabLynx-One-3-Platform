# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Refusing an account (#103 R113 (1), (2), (5); R115 (3a) (a)): X-62. Only a site administrator, never for their own account;
the person is refused at their next request; one audit row holds who, whose account, old and new approval and the reason;
a refused request is a refused try (R108); while the write lock is on it works for an administrator in their own session.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from conftest import open_write_lock  # noqa: E402
from oap.audit import refused  # noqa: E402
from oap.auth import apikeys  # noqa: E402
from test_write_lock import _as, _lock_now, _new_user, _refused as _lock_refused, _session  # noqa: E402

REFUSE = "/api/v2/oap/users/%d/refuse"


def _tries(pool, who_ref=None):
    with pool.tx() as tx:
        return tx.all("SELECT route, kind, who_kind, who_ref, n FROM oap.refused_tries WHERE route LIKE '%refuse%' "
                      "OR route LIKE 'PATCH /api/v2/users%' ORDER BY id")


def test_a_site_administrator_refuses_an_account_and_it_is_audited_with_who_whose_old_new_and_why(client, pool, world):
    uid = _new_user(client, world, "refuse-me@example.com")
    r = client.post(REFUSE % uid, headers=world.h("sys"), json={"reason": "left the lab"})
    assert r.status_code == 200 and r.json() == {"userid": uid, "validated": False}
    with pool.tx() as tx:
        assert tx.val("SELECT validated FROM oap.users WHERE id = :u", u=uid) is False
        row = tx.one("SELECT actor_user_id, old_value, new_value, target, detail FROM oap.audit_events "
                     "WHERE category = 'user.refuse' AND (detail->>'userid')::int = :u", u=uid)
    assert row["actor_user_id"] == world.users["sys"] and row["target"] == "validated"
    assert (row["old_value"], row["new_value"]) == ("1", "0") and row["detail"]["reason"] == "left the lab"
    # approving again is the existing action, and is audited with the old and new values
    r = client.patch("/api/v2/users/%d" % uid, headers=world.h("sys"), json={"action": "validate"})
    assert r.status_code == 200
    with pool.tx() as tx:
        v = tx.one("SELECT old_value, new_value FROM oap.audit_events WHERE category = 'user.update' AND target = 'validated' "
                   "AND (detail->>'userid')::int = :u ORDER BY id DESC LIMIT 1", u=uid)
    assert (v["old_value"], v["new_value"]) == ("0", "1")


def test_a_refused_person_is_refused_at_their_next_request_and_their_session_ends(client, pool, cfg, world):
    from oap.auth import sessions
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    uid = _new_user(client, world, "refuse-next@example.com")
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, uid, world.teams["C"])
        _kid, key = apikeys.create(tx, pepper, uid, world.teams["C"], "refuse", can_write=True)
    assert client.get("/api/v2/users/me", headers={"Authorization": key}).status_code == 200
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).status_code == 200
    assert client.post(REFUSE % uid, headers=world.h("sys"), json={}).status_code == 200
    assert client.get("/api/v2/users/me", headers={"Authorization": key}).status_code == 401
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).status_code == 401


def test_a_team_administrator_or_anyone_for_their_own_account_is_refused_and_it_is_a_refused_try(client, pool, world):
    uid = _new_user(client, world, "refuse-not@example.com")
    before = len(_tries(pool))
    r = client.post(REFUSE % uid, headers=world.h("admin"), json={})              # a team administrator
    assert r.status_code == 403
    r2 = client.post(REFUSE % world.users["sys"], headers=world.h("sys"), json={})  # their own account
    assert r2.status_code == 403
    r3 = client.patch("/api/v2/users/%d" % uid, headers=world.h("admin"), json={"action": "validate"})
    assert r3.status_code == 403
    r4 = client.patch("/api/v2/users/%d" % uid, headers=world.h("admin"), json={"valid_until": "2030-01-01"})
    assert r4.status_code == 403
    mine = _tries(pool)[before:]
    assert sum(t["n"] for t in mine) >= 4 and all(t["kind"] == refused.KIND_PERMISSION for t in mine)
    with pool.tx() as tx:
        assert tx.val("SELECT validated FROM oap.users WHERE id = :u", u=uid) is True
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'user.refuse' AND (detail->>'userid')::int = :u",
                      u=uid) == 0


def test_while_the_write_lock_is_on_a_site_administrator_in_their_own_session_can_refuse_and_a_key_cannot(
        client, pool, cfg, world):
    uid = _new_user(client, world, "refuse-lock@example.com")
    _lock_now(client, cfg)
    try:
        s = _session(client, pool, cfg, world, "sys", "C")
        assert _lock_refused(client.post(REFUSE % uid, headers=world.h("sys"), json={}))
        rr = _as(client, s, "POST", REFUSE % uid, {"reason": "x", "extra": 1})
        assert _lock_refused(rr), rr.text
        r = _as(client, s, "POST", REFUSE % uid, {"reason": "end of contract"})
        assert r.status_code == 200, r.text
    finally:
        open_write_lock(cfg)
