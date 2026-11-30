# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A session lasts 12 hours without use, and each use moves its end 12 hours on (the User Manual's Signing in, and the
Developer Manual's Authentication and API keys). Runs against this file's own scratch database; touches no live system."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap.auth import apikeys, sessions  # noqa: E402


def _cookie(pool, cfg, world, who="bea", team="B"):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        return sessions.create(tx, pepper, world.users[who], world.teams[team])


def _hours_left(pool, cookie):
    with pool.tx() as tx:
        return tx.val("SELECT EXTRACT(EPOCH FROM expires_at - now()) / 3600 FROM oap.sessions WHERE id_hash = :h",
                      h=sessions.hash_cookie(cookie))


def test_a_new_session_ends_after_twelve_idle_hours(pool, cfg, world):
    assert sessions.IDLE_HOURS == 12
    left = _hours_left(pool, _cookie(pool, cfg, world))
    assert 11.9 < float(left) <= 12.0


def test_using_a_session_moves_its_end_twelve_hours_on(client, pool, cfg, world):
    cookie = _cookie(pool, cfg, world)
    with pool.tx() as tx:      # as if last used two hours ago, with ten hours left
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '2 hours', expires_at = now() + interval '10 hours' "
               "WHERE id_hash = :h", h=sessions.hash_cookie(cookie))
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).status_code == 200
    assert 11.9 < float(_hours_left(pool, cookie)) <= 12.0


def test_a_session_idle_past_its_end_is_refused(client, pool, cfg, world):
    cookie = _cookie(pool, cfg, world)
    with pool.tx() as tx:
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '13 hours', expires_at = now() - interval '1 hour' "
               "WHERE id_hash = :h", h=sessions.hash_cookie(cookie))
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).status_code == 401
