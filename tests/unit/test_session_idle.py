# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Session limits (#103 R42): a session ends when it has been idle for the idle limit or open for the total limit,
whichever comes first. The starting settings are 15 minutes idle and 12 hours in total; each installation's site
administrators set both, shorter or longer, with no maximum, and only the technical floors of 5 and 30 minutes.
Runs against this file's own scratch database; touches no live system."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap.auth import apikeys, sessions  # noqa: E402


def _cookie(pool, cfg, world, who="bea", team="B"):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        return sessions.create(tx, pepper, world.users[who], world.teams[team])


def _minutes_left(pool, cookie):
    with pool.tx() as tx:
        return float(tx.val("SELECT EXTRACT(EPOCH FROM expires_at - now()) / 60 FROM oap.sessions WHERE id_hash = :h",
                            h=sessions.hash_cookie(cookie)))


@pytest.fixture
def clean_limits(pool):
    def reset():
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name IN ('autologout_time', 'cookie_validity_time')")
        sessions._LIMITS.update(v=None)
    reset()
    yield
    reset()


def _admin(world):
    return {"Authorization": world.keys["sys"]}


def _confirmed(client, world, body):
    """A limit change in its two steps (#103 R42): the first answers 409 with how many open sessions it affects and
    changes nothing; the same request with that number applies it."""
    first = client.patch("/api/v2/config", json=body, headers=_admin(world))
    if first.status_code != 409:
        return first
    n = int(first.headers["x-oap-open-sessions"])
    assert "%d open session" % n in first.json()["message"]
    return client.patch("/api/v2/config", json=dict(body, confirm_open_sessions=n), headers=_admin(world))


def test_the_starting_settings_are_fifteen_minutes_idle_and_twelve_hours_in_total(pool, clean_limits):
    assert (sessions.IDLE_MINUTES, sessions.ABSOLUTE_MINUTES) == (15, 720)
    with pool.tx() as tx:
        assert sessions.limits(tx) == (15, 720)


def test_a_new_session_ends_after_fifteen_idle_minutes(pool, cfg, world, clean_limits):
    left = _minutes_left(pool, _cookie(pool, cfg, world))
    assert 14.9 < left <= 15.0


def _csrf(client, cookie):
    return client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).json()["csrf_token"]


def _signal(client, cookie):
    return client.post("/api/v2/oap/session/activity", cookies={sessions.COOKIE: cookie},
                       headers={"X-CSRF-Token": _csrf(client, cookie), "Origin": "http://testserver"})


def test_only_the_activity_signal_moves_the_idle_end_on(client, pool, cfg, world, clean_limits):
    cookie = _cookie(pool, cfg, world)
    with pool.tx() as tx:      # as if last used five minutes ago, with ten minutes left
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '5 minutes', "
               "expires_at = now() + interval '10 minutes' WHERE id_hash = :h", h=sessions.hash_cookie(cookie))
    for _ in range(3):         # reads (and polls) never move it
        assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).status_code == 200
    assert 9.8 < _minutes_left(pool, cookie) <= 10.0
    r = _signal(client, cookie)
    assert r.status_code == 200 and r.json()["accepted"] == 1, r.text
    assert 14.9 < _minutes_left(pool, cookie) <= 15.0
    assert _signal(client, cookie).json()["accepted"] == 0          # at most once a minute


def test_the_activity_signal_needs_the_persons_own_session_and_its_csrf_token(client, pool, cfg, world, clean_limits):
    assert client.post("/api/v2/oap/session/activity", headers={"Authorization": world.keys["bea"]}).status_code == 403
    cookie = _cookie(pool, cfg, world)
    r = client.post("/api/v2/oap/session/activity", cookies={sessions.COOKIE: cookie},
                    headers={"Origin": "http://testserver"})
    assert r.status_code in (400, 403)                               # no CSRF token: refused


def test_the_signal_never_moves_the_total_limit(client, pool, cfg, world, clean_limits):
    cookie = _cookie(pool, cfg, world)
    with pool.tx() as tx:      # open 715 minutes: five minutes of the total limit left
        tx.run("UPDATE oap.sessions SET created_at = now() - interval '715 minutes', last_seen_at = now() - interval "
               "'2 minutes', expires_at = now() + interval '3 minutes' WHERE id_hash = :h", h=sessions.hash_cookie(cookie))
    assert _signal(client, cookie).json()["accepted"] == 1
    assert 4.8 < _minutes_left(pool, cookie) <= 5.0


def test_an_ended_session_gets_one_distinct_answer_and_is_never_served(client, pool, cfg, world, clean_limits):
    cookie = _cookie(pool, cfg, world)
    with pool.tx() as tx:
        tx.run("UPDATE oap.sessions SET expires_at = now() - interval '1 minute' WHERE id_hash = :h",
               h=sessions.hash_cookie(cookie))
    for method, path in (("GET", "/api/v2/experiments"), ("POST", "/api/v2/experiments")):
        r = client.request(method, path, cookies={sessions.COOKIE: cookie}, json={"title": "x"} if method == "POST" else None)
        assert r.status_code == 401 and r.json()["message"] == "Session ended." and r.headers["x-oap-session"] == "ended"
    none = client.get("/api/v2/experiments")
    assert none.status_code == 401 and none.json()["message"] != "Session ended."    # no session at all is another answer


def test_a_session_idle_past_its_end_is_refused(client, pool, cfg, world, clean_limits):
    cookie = _cookie(pool, cfg, world)
    with pool.tx() as tx:
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '16 minutes', "
               "expires_at = now() - interval '1 minute' WHERE id_hash = :h", h=sessions.hash_cookie(cookie))
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).status_code == 401


def test_a_session_open_past_the_total_limit_is_refused_however_much_it_is_used(client, pool, cfg, world, clean_limits):
    cookie = _cookie(pool, cfg, world)
    with pool.tx() as tx:      # used a moment ago, but signed in 12 hours and one minute ago
        tx.run("UPDATE oap.sessions SET created_at = now() - interval '721 minutes', last_seen_at = now(), "
               "expires_at = now() + interval '10 minutes' WHERE id_hash = :h", h=sessions.hash_cookie(cookie))
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).status_code == 401


def test_each_customer_sets_its_own_limits_longer_than_the_start_with_no_maximum(client, pool, cfg, world, clean_limits):
    r = _confirmed(client, world, {"cookie_validity_time": 60 * 24 * 365, "autologout_time": 600})
    assert r.status_code == 200, r.text
    sessions._LIMITS.update(v=None)
    with pool.tx() as tx:
        assert sessions.limits(tx) == (600, 60 * 24 * 365)
    assert 599.9 < _minutes_left(pool, _cookie(pool, cfg, world)) <= 600.0


def test_each_customer_may_choose_shorter_limits_down_to_the_floors(client, pool, cfg, world, clean_limits):
    r = _confirmed(client, world, {"autologout_time": 5, "cookie_validity_time": 30})
    assert r.status_code == 200, r.text
    sessions._LIMITS.update(v=None)
    with pool.tx() as tx:
        assert sessions.limits(tx) == (5, 30)


@pytest.mark.parametrize("body, says", [
    ({"autologout_time": 4}, "at least 5"),
    ({"cookie_validity_time": 29}, "at least 30"),
    ({"autologout_time": 0}, "at least 5"),
    ({"autologout_time": "ten"}, "whole number"),
    ({"autologout_time": "15.5"}, "whole number"),
    ({"autologout_time": -20}, "whole number"),
    ({"autologout_time": 120, "cookie_validity_time": 60}, "cannot be longer"),
    ({"autologout_time": 800}, "cannot be longer"),     # longer than the starting total of 720
])
def test_a_limit_below_the_floor_or_not_a_whole_number_is_refused_and_changes_nothing(client, pool, world,
                                                                                       clean_limits, body, says):
    r = client.patch("/api/v2/config", json=body, headers=_admin(world))
    assert r.status_code == 400 and says in r.json()["message"], r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.site_config WHERE name IN ('autologout_time', "
                      "'cookie_validity_time')") == 0


def test_a_change_is_audited_with_old_and_new_values(client, pool, world, clean_limits):
    assert _confirmed(client, world, {"autologout_time": 20}).status_code == 200
    with pool.tx(readonly=True) as tx:
        row = tx.one("SELECT old_value, new_value, actor_user_id FROM oap.audit_events WHERE category = 'config.update' "
                     "AND target = 'autologout_time' ORDER BY id DESC LIMIT 1")
    assert (row["old_value"], row["new_value"], row["actor_user_id"]) == ("15", "20", world.users["sys"])


def test_a_changed_limit_applies_to_an_open_session_at_its_next_request(client, pool, cfg, world, clean_limits):
    cookie = _cookie(pool, cfg, world)
    with pool.tx() as tx:      # open 40 minutes, used just now
        tx.run("UPDATE oap.sessions SET created_at = now() - interval '40 minutes' WHERE id_hash = :h",
               h=sessions.hash_cookie(cookie))
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).status_code == 200
    assert _confirmed(client, world, {"autologout_time": 5, "cookie_validity_time": 30}).status_code == 200
    sessions._LIMITS.update(v=None)
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).status_code == 401


def test_a_value_below_the_floor_already_stored_is_read_as_the_floor(pool, clean_limits):
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('autologout_time', '1'), "
               "('cookie_validity_time', '2')")
    sessions._LIMITS.update(v=None)
    with pool.tx() as tx:
        assert sessions.limits(tx) == (5, 30)



def test_a_limit_change_is_confirmed_in_a_second_step_that_says_how_many_open_sessions_it_affects(
        client, pool, cfg, world, clean_limits):
    for _ in range(2):
        _cookie(pool, cfg, world)
    with pool.tx(readonly=True) as tx:
        n = tx.val("SELECT count(*) FROM oap.sessions WHERE revoked_at IS NULL AND expires_at > now() "
                   "AND created_at > now() - interval '720 minutes'")
    first = client.patch("/api/v2/config", json={"autologout_time": 30}, headers=_admin(world))
    assert first.status_code == 409 and first.headers["x-oap-open-sessions"] == str(n) and str(n) in first.json()["message"]
    with pool.tx(readonly=True) as tx:                                # nothing changed by the first step
        assert tx.val("SELECT count(*) FROM oap.site_config WHERE name = 'autologout_time'") == 0
    wrong = client.patch("/api/v2/config", json={"autologout_time": 30, "confirm_open_sessions": n + 7},
                         headers=_admin(world))
    assert wrong.status_code == 409
    ok = client.patch("/api/v2/config", json={"autologout_time": 30, "confirm_open_sessions": n}, headers=_admin(world))
    assert ok.status_code == 200, ok.text
    assert client.patch("/api/v2/config", json={"autologout_time": 30}, headers=_admin(world)).status_code == 200  # no change


def test_a_lowered_idle_limit_applies_to_an_open_session_at_its_next_request(client, pool, cfg, world, clean_limits):
    cookie = _cookie(pool, cfg, world)
    with pool.tx() as tx:      # last used 10 minutes ago: alive under 15 minutes idle
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '10 minutes', "
               "expires_at = now() + interval '5 minutes' WHERE id_hash = :h", h=sessions.hash_cookie(cookie))
    assert client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).status_code == 200
    assert _confirmed(client, world, {"autologout_time": 5}).status_code == 200
    sessions._LIMITS.update(v=None)
    r = client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie})
    assert r.status_code == 401 and r.headers.get("x-oap-session") == "ended"


def test_a_raised_idle_limit_applies_to_an_open_session_at_its_next_request(client, pool, cfg, world, clean_limits):
    cookie = _cookie(pool, cfg, world)
    with pool.tx() as tx:      # last used 14 minutes ago: one minute left under 15 minutes idle
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '14 minutes', "
               "expires_at = now() + interval '1 minute' WHERE id_hash = :h", h=sessions.hash_cookie(cookie))
    assert _confirmed(client, world, {"autologout_time": 30}).status_code == 200
    sessions._LIMITS.update(v=None)
    r = client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie})
    assert r.status_code == 200
    assert 15 * 60 - 5 <= r.json()["expires_in"] <= 16 * 60      # 30 minutes from the last activity, not a fresh 30
    assert 15 <= _minutes_left(pool, cookie) <= 16


def test_the_session_and_the_activity_signal_say_how_many_seconds_are_left(client, pool, cfg, world, clean_limits):
    cookie = _cookie(pool, cfg, world)
    s = client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).json()
    assert 14 * 60 <= s["expires_in"] <= 15 * 60
    with pool.tx() as tx:
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '2 minutes', "
               "expires_at = now() + interval '13 minutes' WHERE id_hash = :h", h=sessions.hash_cookie(cookie))
    a = client.post("/api/v2/oap/session/activity", cookies={sessions.COOKIE: cookie},
                    headers={"X-CSRF-Token": s["csrf_token"]}).json()
    assert a["accepted"] == 1 and 14 * 60 <= a["expires_in"] <= 15 * 60
    assert client.get("/api/v2/oap/session", headers=_admin(world)).json()["expires_in"] is None    # a key has no session
