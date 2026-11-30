# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Who is asking is read in one statement.

Every request reads its caller (an acting request twice): the person, their live memberships and their team groups were
three statements, three round trips each time. Now one statement reads all three, and the caller it builds is the same:
the same teams, admin teams and groups, with a group of a team the person is not a member of left out as before."""
from oap import db
from oap.auth import principal


def _three(tx, uid):
    """The caller's teams, admin teams and groups as the three statements read them before the change."""
    mem = tx.all("SELECT team_id, is_admin FROM oap.memberships WHERE user_id = :id AND NOT is_archived", id=uid)
    groups = tx.all("SELECT gm.group_id FROM oap.team_group_members gm JOIN oap.team_groups g ON g.id = gm.group_id "
                    "JOIN oap.memberships m ON m.team_id = g.team_id AND m.user_id = gm.user_id AND NOT m.is_archived "
                    "WHERE gm.user_id = :id", id=uid)
    return ({m["team_id"] for m in mem}, {m["team_id"] for m in mem if m["is_admin"]}, {g["group_id"] for g in groups})


def _counted(monkeypatch):
    seen = []
    real = db.Tx._exec

    def wrap(self, sql, **params):
        seen.append(sql)
        return real(self, sql, **params)
    monkeypatch.setattr(db.Tx, "_exec", wrap)
    return seen


def test_one_statement_reads_the_caller_and_answers_as_three_did(pool, world, monkeypatch):
    uid = world.users["alice"]
    with pool.tx() as tx:
        g = tx.val("INSERT INTO oap.team_groups (team_id, name) VALUES (:t, 'one group') RETURNING id", t=world.teams["A"])
        tx.run("INSERT INTO oap.team_group_members (group_id, user_id) VALUES (:g, :u)", g=g, u=uid)
        g2 = tx.val("INSERT INTO oap.team_groups (team_id, name) VALUES (:t, 'other group') RETURNING id", t=world.teams["B"])
        tx.run("INSERT INTO oap.team_group_members (group_id, user_id) VALUES (:g, :u)", g=g2, u=uid)   # alice is not in B
    with pool.tx(readonly=True) as tx:
        expected = {who: _three(tx, world.users[who]) for who in world.users}
    seen = _counted(monkeypatch)
    got = {}
    with pool.tx(readonly=True) as tx:
        for who in world.users:
            seen.clear()
            p = principal.load(tx, world.users[who], world.teams["A"])
            assert len(seen) == 1, "%s: %d statements" % (who, len(seen))
            got[who] = p
    monkeypatch.undo()
    for who, p in got.items():
        assert (set(p.member_teams), set(p.admin_teams), set(p.group_ids)) == expected[who], who
    assert g in got["alice"].group_ids and g2 not in got["alice"].group_ids
    assert got["sys"].is_sysadmin and not got["alice"].is_sysadmin
