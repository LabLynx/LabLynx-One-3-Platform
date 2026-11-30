# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""3.0.2 security review F-020: a session left open on a shared or lost device can be ended.

A signed-in person lists their own live sessions (GET /api/v2/oap/sessions) and ends any one of them
(DELETE /api/v2/oap/sessions/{handle}) or every one but the one they are using (DELETE /api/v2/oap/sessions). A site
administrator ends all of one person's sessions (DELETE /api/v2/oap/users/{user}/sessions); a team administrator and
anyone else is refused. Every ending is an auth.signout row in the audit log, as signing out is. No answer carries a
session's cookie, its stored hash or its CSRF token. Runs against this file's own scratch database; touches no live
system."""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap.auth import apikeys, sessions  # noqa: E402

BROWSER = "Mozilla/5.0 (test browser F-020)"


def _open(pool, cfg, world, who, team, agent=BROWSER):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        return sessions.create(tx, pepper, world.users[who], world.teams[team], user_agent=agent)


def _jar(cfg, cookie):
    return {sessions.cookie_name(cfg): cookie}


def _token(client, cfg, cookie):
    r = client.get("/api/v2/oap/session", cookies=_jar(cfg, cookie))
    assert r.status_code == 200, r.text
    return r.json()["csrf_token"]


def _works(client, cfg, cookie):
    return client.get("/api/v2/oap/session", cookies=_jar(cfg, cookie)).status_code == 200


def _list(client, cfg, cookie):
    r = client.get("/api/v2/oap/sessions", cookies=_jar(cfg, cookie))
    assert r.status_code == 200, r.text
    return r.json()


def _end(client, cfg, cookie, path):
    return client.delete(path, cookies=_jar(cfg, cookie), headers={"X-CSRF-Token": _token(client, cfg, cookie)})


def _end_everyone(pool, world, who):
    with pool.tx() as tx:
        tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE user_id = :u AND revoked_at IS NULL", u=world.users[who])


def _signouts(pool, since):
    with pool.tx() as tx:
        return tx.all("SELECT actor_user_id, team_id, target, detail FROM oap.audit_events "
                      "WHERE category = 'auth.signout' AND id > :i ORDER BY id", i=since)


def _last_audit(pool):
    with pool.tx() as tx:
        return tx.val("SELECT coalesce(max(id), 0) FROM oap.audit_events")


def _detail(row):
    d = row["detail"]
    return json.loads(d) if isinstance(d, str) else d


def test_a_person_lists_their_own_live_sessions_with_the_current_one_marked(client, pool, cfg, world):
    _end_everyone(pool, world, "alice")
    here = _open(pool, cfg, world, "alice", "A")
    there = _open(pool, cfg, world, "alice", "A", agent="Other browser")
    _open(pool, cfg, world, "bob", "A")                      # someone else's never appears
    rows = _list(client, cfg, here)
    assert len(rows) == 2
    assert {r["handle"] for r in rows} == {sessions.handle(sessions.hash_cookie(c)) for c in (here, there)}
    current = [r for r in rows if r["current"]]
    assert len(current) == 1 and current[0]["handle"] == sessions.handle(sessions.hash_cookie(here))
    assert current[0]["user_agent"] == BROWSER
    assert {r["user_agent"] for r in rows if not r["current"]} == {"Other browser"}
    for r in rows:
        assert set(r) == {"handle", "current", "team", "created_at", "last_seen_at", "expires_at", "user_agent"}
        assert r["team"] == world.teams["A"] and r["created_at"] and r["last_seen_at"] and r["expires_at"]


def test_no_answer_carries_a_cookie_its_hash_or_its_token(client, pool, cfg, world):
    _end_everyone(pool, world, "alice")
    here = _open(pool, cfg, world, "alice", "A")
    there = _open(pool, cfg, world, "alice", "A")
    text = client.get("/api/v2/oap/sessions", cookies=_jar(cfg, here)).text
    assert text.startswith("[")
    for cookie in (here, there):
        h = sessions.hash_cookie(cookie)
        for secret in (cookie, h.hex(), base64.b64encode(h).decode(), base64.urlsafe_b64encode(h).decode().rstrip("="),
                       _token(client, cfg, cookie)):
            assert secret not in text


def test_a_person_ends_another_of_their_sessions_and_it_stops_working(client, pool, cfg, world):
    _end_everyone(pool, world, "alice")
    here = _open(pool, cfg, world, "alice", "A")
    lost = _open(pool, cfg, world, "alice", "A", agent="Lost laptop")
    handle = next(r["handle"] for r in _list(client, cfg, here) if not r["current"])
    since = _last_audit(pool)
    r = _end(client, cfg, here, "/api/v2/oap/sessions/" + handle)
    assert r.status_code == 200, r.text
    assert r.json() == {"ended": 1}
    assert not _works(client, cfg, lost)
    assert _works(client, cfg, here)
    assert [x["handle"] for x in _list(client, cfg, here)] == [sessions.handle(sessions.hash_cookie(here))]
    rows = _signouts(pool, since)
    assert len(rows) == 1 and rows[0]["actor_user_id"] == world.users["alice"] and rows[0]["target"] == "session"
    assert _detail(rows[0]) == {"by": "self", "userid": world.users["alice"], "session": handle}


def test_a_person_ends_every_session_but_the_one_they_are_using(client, pool, cfg, world):
    _end_everyone(pool, world, "alice")
    here = _open(pool, cfg, world, "alice", "A")
    others = [_open(pool, cfg, world, "alice", "A") for _ in range(2)]
    bobs = _open(pool, cfg, world, "bob", "A")
    since = _last_audit(pool)
    r = _end(client, cfg, here, "/api/v2/oap/sessions")
    assert r.status_code == 200, r.text
    assert r.json() == {"ended": 2}
    assert _works(client, cfg, here) and _works(client, cfg, bobs)
    assert not any(_works(client, cfg, c) for c in others)
    assert len(_signouts(pool, since)) == 2


def test_the_session_in_use_is_not_ended_by_handle(client, pool, cfg, world):
    here = _open(pool, cfg, world, "alice", "A")
    r = _end(client, cfg, here, "/api/v2/oap/sessions/" + sessions.handle(sessions.hash_cookie(here)))
    assert r.status_code == 400
    assert _works(client, cfg, here)


def test_a_person_cannot_end_someone_elses_session(client, pool, cfg, world):
    here = _open(pool, cfg, world, "alice", "A")
    bobs = _open(pool, cfg, world, "bob", "A")
    since = _last_audit(pool)
    for handle in (sessions.handle(sessions.hash_cookie(bobs)), "0" * 32):
        r = _end(client, cfg, here, "/api/v2/oap/sessions/" + handle)
        assert r.status_code == 404, r.text
    assert _works(client, cfg, bobs)
    assert _signouts(pool, since) == []


def test_a_key_is_not_a_session_and_lists_none(client, world):
    for r in (client.get("/api/v2/oap/sessions", headers=world.h("alice")),
              client.delete("/api/v2/oap/sessions", headers=world.h("alice"))):
        assert r.status_code == 400
        assert r.json()["message"] == "This request carries an API key, not a session."


def test_a_sysadmin_ends_all_of_one_persons_sessions(client, pool, cfg, world):
    _end_everyone(pool, world, "alice")
    alices = [_open(pool, cfg, world, "alice", "A") for _ in range(3)]
    bobs = _open(pool, cfg, world, "bob", "A")
    since = _last_audit(pool)
    r = client.delete("/api/v2/oap/users/%d/sessions" % world.users["alice"], headers=world.h("sys"))
    assert r.status_code == 200, r.text
    assert r.json() == {"ended": 3}
    assert not any(_works(client, cfg, c) for c in alices)
    assert _works(client, cfg, bobs)
    rows = _signouts(pool, since)
    assert len(rows) == 3
    assert all(x["actor_user_id"] == world.users["sys"] and x["team_id"] == world.teams["A"] for x in rows)
    assert all(_detail(x) == {"by": "sysadmin", "userid": world.users["alice"]} for x in rows)


def test_anyone_but_a_sysadmin_is_refused_ending_a_persons_sessions(client, pool, cfg, world):
    alices = _open(pool, cfg, world, "alice", "A")
    since = _last_audit(pool)
    path = "/api/v2/oap/users/%d/sessions" % world.users["alice"]
    for who in ("admin", "bob", "bea", "out"):        # admin is alice's own team administrator
        assert client.delete(path, headers=world.h(who)).status_code == 403, who
    # a sysadmin's read-only key is refused too
    assert client.delete(path, headers=world.h("sys_site")).status_code == 403
    assert _works(client, cfg, alices)
    assert _signouts(pool, since) == []


def test_on_a_stack_server_one_sign_in_is_one_session_to_list_and_to_end(pool, cfg, world):
    """Where the hand-over is on, one sign-in opens a session at the Platform's address and one at the site
    (auth/handoff.py). Both count as the one in use, and ending the other sign-in ends both of its sessions and nothing
    else, as signing out at either address does."""
    import dataclasses
    from oap.auth import handoff
    stack = dataclasses.replace(cfg, base_url="https://site-platform.example.org", session_cookie_host_prefix=True,
                                site_app="lablynx-one", site_address="https://site-teams.example.org")
    assert handoff.site(stack) == "site-teams.example.org"
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    uid, team = world.users["bea"], world.teams["B"]
    with pool.tx() as tx:
        idp = tx.val("INSERT INTO oap.idps (name, entityid) VALUES ('F-020 IdP', 'https://idp.f020.example/metadata') "
                     "RETURNING id")
        tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE user_id = :u AND revoked_at IS NULL", u=uid)
        here = sessions.create(tx, pepper, uid, team, idp_id=idp, name_id="bea", session_index="s1")
        first = tx.val("SELECT created_at FROM oap.sessions WHERE id_hash = :h", h=sessions.hash_cookie(here))
        here_site = sessions.create(tx, pepper, uid, team, idp_id=idp, name_id="bea", session_index="s1", signed_in_at=first)
        lost = sessions.create(tx, pepper, uid, team, idp_id=idp, name_id="bea", session_index="s2")
        lost_first = tx.val("SELECT created_at FROM oap.sessions WHERE id_hash = :h", h=sessions.hash_cookie(lost))
        lost_site = sessions.create(tx, pepper, uid, team, idp_id=idp, name_id="bea", session_index="s2",
                                    signed_in_at=lost_first)
    with pool.tx() as tx:
        rows = sessions.live(tx, uid)
        key = {bytes(r["id_hash"]): sessions.sign_in_key(r, True) for r in rows}
        mine = key[sessions.hash_cookie(here)]
        assert key[sessions.hash_cookie(here_site)] == mine
        assert key[sessions.hash_cookie(lost)] == key[sessions.hash_cookie(lost_site)] != mine
        ended = handoff.revoke_sign_in(tx, stack, sessions.hash_cookie(lost))
        assert len(ended) == 2
        assert {sessions.hash_cookie(c) for c in (here, here_site)} == {bytes(r["id_hash"]) for r in sessions.live(tx, uid)}


def test_a_sysadmin_naming_nobody_gets_404(client, world):
    assert client.delete("/api/v2/oap/users/999999/sessions", headers=world.h("sys")).status_code == 404
    assert client.delete("/api/v2/oap/users/x/sessions", headers=world.h("sys")).status_code == 400
