# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names
"""Work list D.3204, #103 R122 (John Jones, Home 1380 q732, 2026-12-10): the right to manage team memberships
(can_manage_users2teams) is enforced, as 2.x enforces it ("a Sysadmin or an Admin with 'Can manage users/teams
association' permissions" adds a person to a team; 2.x's 5.6 Sysadmin guide).

Adding a person to a team or removing them from one (PATCH /users/{id} action add, unreference) is a site
administrator's act, or the act of an administrator of THAT team who holds the right. A team administrator without
the right is refused, and so is a holder of the right who does not administer the team, and a member. A refusal changes
nothing and records no change. A team administrator's other membership acts (role, archive, team owner) do not need the
right. Only a site administrator gives or removes the right, and each change is one audit entry; a change takes effect at
the person's next request."""
import pytest


def _audit(pool, category, target=None):
    with pool.tx() as tx:
        return tx.all("SELECT * FROM oap.audit_events WHERE category = :c AND (CAST(:t AS text) IS NULL OR target = :t) "
                      "ORDER BY id", c=category, t=target)


def _member(pool, uid, tid):
    with pool.tx(readonly=True) as tx:
        return bool(tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=uid, t=tid))


def _right(client, world, who, on):
    r = client.patch("/api/v2/users/%d" % world.users[who], json={"can_manage_users2teams": 1 if on else 0},
                     headers=world.h("sys"))
    assert r.status_code == 200, r.text
    assert r.json()["can_manage_users2teams"] == (1 if on else 0)


@pytest.fixture(autouse=True)
def _right_off_after(client, world):
    yield
    for who in ("admin", "alice"):
        client.patch("/api/v2/users/%d" % world.users[who], json={"can_manage_users2teams": 0}, headers=world.h("sys"))


def _add(client, world, who, uid, team):
    return client.patch("/api/v2/users/%d" % uid, json={"action": "add", "team": team}, headers=world.h(who))


def _remove(client, world, who, uid, team):
    return client.patch("/api/v2/users/%d" % uid, json={"action": "unreference", "team": team}, headers=world.h(who))


def test_a_team_administrator_without_the_right_can_neither_add_nor_remove(client, world, pool):
    A, bea, alice = world.teams["A"], world.users["bea"], world.users["alice"]
    before = len(_audit(pool, "membership.add")) + len(_audit(pool, "membership.remove"))
    r = _add(client, world, "admin", bea, A)
    assert r.status_code == 403 and "right to manage team memberships" in r.json()["message"]
    assert not _member(pool, bea, A)
    r = _remove(client, world, "admin", alice, A)
    assert r.status_code == 403 and _member(pool, alice, A)
    assert len(_audit(pool, "membership.add")) + len(_audit(pool, "membership.remove")) == before


def test_with_the_right_a_team_administrator_adds_and_removes_in_their_own_team_only(client, world, pool):
    A, B, bea = world.teams["A"], world.teams["B"], world.users["bea"]
    _right(client, world, "admin", True)
    assert _add(client, world, "admin", bea, A).status_code == 200 and _member(pool, bea, A)
    assert _audit(pool, "membership.add")[-1]["detail"]["userid"] == bea
    assert _remove(client, world, "admin", bea, A).status_code == 200 and not _member(pool, bea, A)
    assert _audit(pool, "membership.remove")[-1]["detail"]["userid"] == bea
    # the right never reaches a team the holder does not administer
    assert _add(client, world, "admin", world.users["alice"], B).status_code == 403
    assert not _member(pool, world.users["alice"], B)


def test_the_right_alone_gives_a_member_nothing(client, world, pool):
    _right(client, world, "alice", True)
    assert _add(client, world, "alice", world.users["bea"], world.teams["A"]).status_code == 403
    assert not _member(pool, world.users["bea"], world.teams["A"])


def test_a_lost_right_is_refused_at_the_next_request(client, world, pool):
    A, bea = world.teams["A"], world.users["bea"]
    _right(client, world, "admin", True)
    _right(client, world, "admin", False)
    assert _add(client, world, "admin", bea, A).status_code == 403 and not _member(pool, bea, A)


def test_other_membership_acts_stay_a_team_administrators(client, world, pool):
    A, alice = world.teams["A"], world.users["alice"]
    url = "/api/v2/users/%d" % alice
    for target in ("is_admin", "is_owner", "is_archived"):
        for content in (1, 0):
            r = client.patch(url, json={"action": "patchuser2team", "team": A, "target": target, "content": content},
                             headers=world.h("admin"))
            assert r.status_code == 200, (target, r.text)


def test_a_site_administrator_needs_no_right(client, world, pool):
    C, bea = world.teams["C"], world.users["bea"]
    assert _add(client, world, "sys", bea, C).status_code == 200 and _member(pool, bea, C)
    assert _remove(client, world, "sys", bea, C).status_code == 200 and not _member(pool, bea, C)


def test_only_a_site_administrator_gives_the_right_and_each_change_is_audited(client, world, pool):
    uid = world.users["admin"]
    for who in ("admin", "alice", "bea"):
        r = client.patch("/api/v2/users/%d" % uid, json={"can_manage_users2teams": 1}, headers=world.h(who))
        assert r.status_code == 403
    with pool.tx(readonly=True) as tx:
        assert not tx.val("SELECT can_manage_users2teams FROM oap.users WHERE id = :u", u=uid)
    _right(client, world, "admin", True)
    _right(client, world, "admin", False)
    rows = [r for r in _audit(pool, "user.update", "can_manage_users2teams") if r["detail"]["userid"] == uid]
    assert [(r["old_value"], r["new_value"]) for r in rows[-2:]] in ([("False", "True"), ("True", "False")],
                                                                     [("0", "1"), ("1", "0")],
                                                                     [("false", "true"), ("true", "false")])
