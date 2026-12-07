# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""#103 R36, step 5.12 (H-06; John Jones, 2026-12-07): a team administrator may reassign a record owned by someone who has
left the team to a current member of that team, one record (updateowner) or many (the batch's updateowner over the
leaver's records), and each reassignment is in the audit log: who did it, from whom, to whom and which record. It is
refused for anyone who does not administer the record's team, for a record whose owner is still a member, for a new
owner who is not a member, and for a move to another team. The answer never carries the record's contents. Runs
against this file's own scratch database; touches no live system."""
import json

import pytest

from oap.records import service as S


def _make(client, world, who="alice", base=10, write=10, title="leaver-owned-h06"):
    r = client.post("/api/v2/experiments", json={"title": title}, headers=world.h(who))
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    r = client.patch("/api/v2/experiments/%d" % eid, json={"canread": {"base": base}, "canwrite": {"base": write}},
                     headers=world.h(who))
    assert r.status_code == 200, r.text
    return eid


@pytest.fixture
def left(pool, world):
    """alice also belongs to team B (a person stays in at least one team); leave() takes her out of team A."""
    u, a, b = world.users["alice"], world.teams["A"], world.teams["B"]
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t) ON CONFLICT DO NOTHING", u=u, t=b)

    def leave():
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=u, t=a)
    yield leave
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t) ON CONFLICT DO NOTHING", u=u, t=a)
        tx.run("DELETE FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=u, t=b)


def _owner(pool, world, eid):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT owner_id FROM oap.records WHERE kind_id = 1 AND id = :i", i=eid)


def _reassign(client, world, eid, who="admin", to="bob", **extra):
    return client.patch("/api/v2/experiments/%d" % eid, json=dict({"action": "updateowner", "userid": world.users[to]},
                                                                   **extra), headers=world.h(who))


def _entries(pool, eid):
    with pool.tx(readonly=True) as tx:
        rows = tx.all("SELECT a.actor_user_id, a.old_value, a.new_value, a.detail FROM oap.audit_events a "
                      "JOIN oap.records r ON r.rid = a.rid WHERE r.kind_id = 1 AND r.id = :i AND a.target = 'userid' "
                      "ORDER BY a.id", i=eid)
    return [dict(r, detail=r["detail"] if isinstance(r["detail"], dict) else json.loads(r["detail"] or "{}"))
            for r in rows]


def test_an_admin_reassigns_a_leavers_owner_only_record_to_a_member_and_it_is_recorded(client, world, pool, left):
    eid = _make(client, world, base=10, write=10)
    assert client.get("/api/v2/experiments/%d" % eid, headers=world.h("admin")).status_code in (403, 404)
    left()
    r = _reassign(client, world, eid)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body == {"id": eid, "team": world.teams["A"], "userid": world.users["bob"], "reassigned": True}
    assert "leaver-owned-h06" not in r.text                     # the answer never carries the record's contents
    assert _owner(pool, world, eid) == world.users["bob"]
    assert client.get("/api/v2/experiments/%d" % eid, headers=world.h("bob")).status_code == 200
    (e,) = _entries(pool, eid)
    assert e["actor_user_id"] == world.users["admin"]
    assert str(e["old_value"]) == str(world.users["alice"]) and str(e["new_value"]) == str(world.users["bob"])
    d = e["detail"]
    assert d["by"] == world.users["admin"] and d["from_user"] == world.users["alice"]
    assert d["to_user"] == world.users["bob"] and d["record"]["id"] == eid and d["record"]["kind"] == "experiments"
    assert d["reassigned"] == "owner left the team"


def test_the_batch_reassigns_every_record_the_leaver_owned_in_the_team(client, world, pool, left):
    ids = [_make(client, world, base=b, write=10) for b in (10, 20, 30)]
    left()
    r = client.post("/api/v2/batch", json={"action": "updateowner", "users": [world.users["alice"]],
                                           "userid": world.users["bob"]}, headers=world.h("admin"))
    assert r.status_code == 201, r.text
    for eid in ids:
        assert _owner(pool, world, eid) == world.users["bob"]
        assert _entries(pool, eid)[-1]["detail"]["from_user"] == world.users["alice"]


def test_a_record_whose_owner_is_still_a_member_takes_no_such_way(client, world, pool):
    eid = _make(client, world, base=10, write=10)
    for who in ("admin", "bob", "sys"):
        assert _reassign(client, world, eid, who=who).status_code in (403, 404), who
    assert _owner(pool, world, eid) == world.users["alice"]
    assert not _entries(pool, eid)


def test_nobody_but_an_admin_of_the_records_team_reassigns_a_leavers_record(client, world, pool, left):
    eid = _make(client, world, base=10, write=10)
    left()
    for who in ("bob", "bea", "out", "sys", "sys_site", "admin_ro" if "admin_ro" in world.keys else "alice_ro"):
        assert _reassign(client, world, eid, who=who).status_code in (401, 403, 404), who
    r = client.post("/api/v2/batch", json={"action": "updateowner", "users": [world.users["alice"]],
                                           "userid": world.users["bob"]}, headers=world.h("bob"))
    assert r.status_code == 403
    assert _owner(pool, world, eid) == world.users["alice"]
    assert not _entries(pool, eid)


def test_the_new_owner_must_be_a_member_and_the_record_stays_in_its_team(client, world, pool, left):
    eid = _make(client, world, base=10, write=10)
    left()
    assert _reassign(client, world, eid, to="bea").status_code == 400                     # bea is in team B only
    assert _reassign(client, world, eid, to="alice").status_code == 400                   # the leaver herself
    assert _reassign(client, world, eid, team=world.teams["B"]).status_code == 403        # no move to another team
    assert _owner(pool, world, eid) == world.users["alice"]
    assert not _entries(pool, eid)


def test_a_deleted_leavers_record_keeps_its_rule(client, world, pool, left):
    gone = _make(client, world, base=10, write=10)
    assert client.delete("/api/v2/experiments/%d" % gone, headers=world.h("alice")).status_code in (200, 204)
    left()
    assert _reassign(client, world, gone).status_code == 403
    assert _owner(pool, world, gone) == world.users["alice"]


def _locked_state(pool, eid):
    with pool.tx(readonly=True) as tx:
        r = tx.all("SELECT locked, locked_by, title FROM oap.records WHERE kind_id = 1 AND id = :i", i=eid)[0]
    return bool(r["locked"]), r["locked_by"], r["title"]


def test_a_locked_leavers_record_is_reassigned_and_stays_locked_with_its_contents_unread(client, world, pool, left):
    """Step 5.2: its leaver-owner was the only reader, so its administrator can neither read nor unlock it; the owner alone
    changes, the lock and the contents stay as they were, and the answer names no contents."""
    locked = _make(client, world, base=10, write=10)
    assert client.patch("/api/v2/experiments/%d" % locked, json={"action": "lock"},
                        headers=world.h("alice")).status_code == 200
    before = _locked_state(pool, locked)
    left()
    assert client.get("/api/v2/experiments/%d" % locked, headers=world.h("admin")).status_code in (403, 404)   # unreadable to the admin
    assert client.patch("/api/v2/experiments/%d" % locked, json={"action": "forceunlock"},
                        headers=world.h("admin")).status_code in (403, 404)                                 # nor unlockable
    r = _reassign(client, world, locked)
    assert r.status_code == 200, r.text
    assert set(r.json()) == {"id", "team", "userid", "reassigned"}, r.json()
    assert _owner(pool, world, locked) == world.users["bob"]
    assert _locked_state(pool, locked) == before                                                            # still locked, same title
    rows = _entries(pool, locked)
    assert len(rows) == 1 and rows[0]["detail"]["reassigned"] == "owner left the team" and rows[0]["detail"]["by"] == world.users["admin"], rows


def test_a_locked_record_of_a_member_takes_no_such_way(client, world, pool, left):
    """The way stays narrow: a locked record whose owner is still a member is not reassigned by an administrator."""
    locked = _make(client, world, base=10, write=10)
    assert client.patch("/api/v2/experiments/%d" % locked, json={"action": "lock"},
                        headers=world.h("alice")).status_code == 200
    assert _reassign(client, world, locked).status_code in (403, 404, 423)
    assert _owner(pool, world, locked) == world.users["alice"]


def test_planted_fault_without_the_membership_check_a_members_locked_record_is_taken(client, world, pool, monkeypatch):
    """The deliberate break for the locked case: were every owner thought gone, an administrator would take a current
    member's locked record. So the refusal above comes from the membership check."""
    locked = _make(client, world, base=10, write=10)
    assert client.patch("/api/v2/experiments/%d" % locked, json={"action": "lock"},
                        headers=world.h("alice")).status_code == 200
    monkeypatch.setattr(S, "_is_member", lambda tx, user, team: user != world.users["alice"])
    assert _reassign(client, world, locked).status_code == 200
    assert _owner(pool, world, locked) == world.users["bob"], "this fault would not have been caught"


def test_planted_fault_without_the_membership_check_a_members_record_is_taken(client, world, pool, monkeypatch):
    """The deliberate break: if the platform thought every owner had left, an admin could take a current member's
    owner-only record. So the refusal above comes from the membership check, not from something else in the test."""
    eid = _make(client, world, base=10, write=10)
    monkeypatch.setattr(S, "_is_member", lambda tx, user, team: user != world.users["alice"])
    assert _reassign(client, world, eid).status_code == 200
    monkeypatch.undo()
    assert _owner(pool, world, eid) == world.users["bob"]
    with pool.tx() as tx:                   # put it back for the rest of the file
        tx.run("UPDATE oap.records SET owner_id = :u WHERE kind_id = 1 AND id = :i", u=world.users["alice"], i=eid)


def test_planted_fault_without_the_admin_check_a_member_takes_a_leavers_record(client, world, pool, left, monkeypatch):
    """The second deliberate break: with the caller's administration of the team not asked, a plain member could take a
    leaver's record. So the refusal for non-admins comes from that check."""
    eid = _make(client, world, base=10, write=10)
    left()
    real = S._leavers_record

    def no_admin_check(tx, p, kind, rec_id, body):
        import dataclasses
        p2 = dataclasses.replace(p, admin_teams=frozenset(p.admin_teams | p.member_teams))
        return real(tx, p2, kind, rec_id, body)
    monkeypatch.setattr(S, "_leavers_record", no_admin_check)
    assert _reassign(client, world, eid, who="bob").status_code == 200
    assert _owner(pool, world, eid) == world.users["bob"]
