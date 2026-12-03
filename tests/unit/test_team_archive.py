# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Archiving and restoring a whole team (POST /api/v2/oap/teams/{team_id}/archive): a sysadmin who
is not an admin of the team archives every record, every membership and the team's visibility, the
counts match and the audit log holds the action and each change; a restore puts back exactly the
earlier states; a second call changes nothing; team admins and members are refused 403; a wrong
confirm is refused 400 and changes nothing; read-only mode refuses a sysadmin who is not
write-exempt and not one who is; nothing is ever deleted."""
import pytest

from oap.auth import apikeys

READ_ONLY = "This is a read-only preview of LabLynx.One 3.x."
URL = "/api/v2/oap/teams/%d/archive"


def _snapshot(pool, tid):
    """Everything the archive may touch, and everything it must never remove."""
    with pool.tx() as tx:
        return {
            "records": {r["rid"]: r["state"] for r in tx.all("SELECT rid, state FROM oap.records WHERE team_id = :t",
                                                              t=tid)},
            "memberships": {r["user_id"]: r["is_archived"] for r in
                            tx.all("SELECT user_id, is_archived FROM oap.memberships WHERE team_id = :t", t=tid)},
            "visible": tx.val("SELECT visible FROM oap.teams WHERE id = :t", t=tid),
            "accounts": {r["id"]: r["archived_at"] is not None for r in tx.all(
                "SELECT u.id, u.archived_at FROM oap.users u JOIN oap.memberships m ON m.user_id = u.id "
                "WHERE m.team_id = :t", t=tid)},
            "totals": tx.one("SELECT (SELECT count(*) FROM oap.records) AS records, "
                             "(SELECT count(*) FROM oap.memberships) AS memberships, "
                             "(SELECT count(*) FROM oap.teams) AS teams, (SELECT count(*) FROM oap.users) AS users"),
        }


def _audit_after(pool, since, tid):
    with pool.tx() as tx:
        return tx.all("SELECT * FROM oap.audit_events WHERE id > :i AND team_id = :t ORDER BY id", i=since, t=tid)


def _head(pool):
    with pool.tx() as tx:
        return tx.val("SELECT coalesce(max(id), 0) FROM oap.audit_events")


class Team:
    """One team: a team admin, a member who belongs to no other team, a member who also belongs to
    team A, a membership already archived, and six records of all four kinds in every state."""

    def __init__(self, cfg, pool, world, name, visible=True):
        pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
        self.keys, self.users, self.name = {}, {}, name
        with pool.tx() as tx:
            self.id = tx.val("INSERT INTO oap.teams (name, visible) VALUES (:n, :v) RETURNING id", n=name, v=visible)
            for who, admin, archived in (("tadmin", True, False), ("solo", False, False), ("twoteams", False, False),
                                         ("gone", False, True)):
                uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, :f, 'T', true) "
                             "RETURNING id", e="%s.%d@example.com" % (who, self.id), f=who)
                self.users[who] = uid
                tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_archived) VALUES (:u, :t, :a, :x)",
                       u=uid, t=self.id, a=admin, x=archived)
                _kid, self.keys[who] = apikeys.create(tx, pepper, uid, self.id, who, can_write=True)
            tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=self.users["twoteams"],
                   t=world.teams["A"])
            owner = world.users["alice"]
            self.rids = {}
            for i, (kind, state) in enumerate(((1, 1), (1, 1), (1, 2), (1, 3), (2, 1), (2, 2), (3, 1), (4, 1))):
                self.rids[i] = tx.val(
                    "INSERT INTO oap.records (kind_id, id, elabid, team_id, owner_id, created_by, title, state) "
                    "VALUES (:k, :id, :e, :t, :u, :u, 'archive test', :s) RETURNING rid",
                    k=kind, id=800000 + self.id * 10 + i, e="20261029-%040d" % (self.id * 10 + i), t=self.id,
                    u=owner, s=state)

    def h(self, who):
        return {"Authorization": self.keys[who]}


@pytest.fixture
def team(cfg, pool, world, request):
    return Team(cfg, pool, world, "Archive %s" % request.node.name[:40])


def _post(client, world, tid, action, confirm, who="sys", headers=None):
    return client.post(URL % tid, json={"action": action, "confirm": confirm}, headers=headers or world.h(who))


# ------------------------------------------------------------------------------ archive, restore
def test_a_sysadmin_who_is_not_a_team_admin_archives_everything_with_matching_counts_and_audit(client, world,
                                                                                                pool, team):
    before = _snapshot(pool, team.id)
    with pool.tx() as tx:
        assert not tx.val("SELECT is_admin FROM oap.memberships WHERE user_id = :u AND team_id = :t",
                          u=world.users["sys"], t=team.id)                         # not even a member
    head = _head(pool)
    r = _post(client, world, team.id, "archive", team.name)
    assert r.status_code == 200, r.text
    after = _snapshot(pool, team.id)
    to_archive = [rid for rid, s in before["records"].items() if s not in (2, 3)]
    active = [u for u, a in before["memberships"].items() if not a]
    assert r.json() == {"action": "archive", "team_id": team.id, "records": len(to_archive),
                        "memberships": len(active), "visibility": 1}
    assert len(to_archive) == 5 and len(active) == 3
    assert all(s == 2 for rid, s in after["records"].items() if before["records"][rid] != 3)   # every record archived
    assert after["records"][team.rids[3]] == 3                                     # a deleted one stays deleted
    assert all(after["memberships"].values())                                      # every membership archived
    assert after["visible"] is False                                               # the team hidden
    # the audit log: the action once, then each record and each membership changed, nothing else
    rows = _audit_after(pool, head, team.id)
    actions = [a for a in rows if a["category"] == "team.archive"]
    assert len(actions) == 1 and actions[0]["detail"]["records"] == 5 and actions[0]["detail"]["memberships"] == 3
    assert actions[0]["actor_user_id"] == world.users["sys"] and actions[0]["detail"]["team_name"] == team.name
    rec = [a for a in rows if a["category"] == "record.update"]
    assert sorted(a["rid"] for a in rec) == sorted(to_archive)
    assert all(a["target"] == "state" and a["new_value"] == "2" for a in rec)
    assert {a["rid"]: a["old_value"] for a in rec} == {rid: str(before["records"][rid]) for rid in to_archive}
    mem = [a for a in rows if a["category"] == "membership.update"]
    assert sorted(a["detail"]["userid"] for a in mem) == sorted(active)
    assert all(a["target"] == "is_archived" and a["old_value"] == "0" and a["new_value"] == "1" for a in mem)
    assert len(rows) == 1 + len(to_archive) + len(active)
    # a person with no other team is archived as an account; one with another team is not
    assert after["accounts"][team.users["solo"]] and after["accounts"][team.users["tadmin"]]
    assert not after["accounts"][team.users["twoteams"]]


def test_restore_puts_back_exactly_the_earlier_states(client, world, pool, team):
    before = _snapshot(pool, team.id)
    assert _post(client, world, team.id, "archive", team.name).status_code == 200
    head = _head(pool)
    r = _post(client, world, team.id, "restore", team.name)
    assert r.status_code == 200, r.text
    after = _snapshot(pool, team.id)
    assert after == before                                                     # records, memberships, visibility, accounts
    assert after["records"][team.rids[2]] == 2 and after["records"][team.rids[5]] == 2   # already archived: stays archived
    assert after["records"][team.rids[3]] == 3                                 # already deleted: stays deleted
    assert after["memberships"][team.users["gone"]] is True                    # already archived: stays archived
    assert r.json() == {"action": "restore", "team_id": team.id, "records": 5, "memberships": 3, "visibility": 1}
    rows = _audit_after(pool, head, team.id)
    assert [a["category"] for a in rows].count("team.restore") == 1
    assert len([a for a in rows if a["category"] == "record.update" and a["new_value"] == "1"]) == 5
    assert len([a for a in rows if a["category"] == "membership.update" and a["new_value"] == "0"]) == 3
    assert len(rows) == 1 + 5 + 3
    with pool.tx() as tx:
        arch = tx.one("SELECT * FROM oap.team_archives WHERE team_id = :t", t=team.id)
        assert arch["restored_at"] is not None and arch["restored_by"] == world.users["sys"]


def test_a_team_hidden_before_the_archive_stays_hidden_after_the_restore(client, world, pool, cfg):
    t = Team(cfg, pool, world, "Archive already hidden", visible=False)
    r = _post(client, world, t.id, "archive", t.name)
    assert r.status_code == 200 and r.json()["visibility"] == 0
    r = _post(client, world, t.id, "restore", t.name)
    assert r.status_code == 200 and r.json()["visibility"] == 0
    assert _snapshot(pool, t.id)["visible"] is False


def test_a_second_identical_call_changes_nothing(client, world, pool, team):
    assert _post(client, world, team.id, "archive", team.name).status_code == 200
    snap, head = _snapshot(pool, team.id), _head(pool)
    r = _post(client, world, team.id, "archive", team.name)
    assert r.status_code == 200
    assert r.json() == {"action": "archive", "team_id": team.id, "records": 0, "memberships": 0, "visibility": 0}
    assert _snapshot(pool, team.id) == snap and _head(pool) == head            # no change, no audit row
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.team_archives WHERE team_id = :t", t=team.id) == 1
    assert _post(client, world, team.id, "restore", team.name).json()["records"] == 5
    snap, head = _snapshot(pool, team.id), _head(pool)
    r = _post(client, world, team.id, "restore", team.name)
    assert r.status_code == 200 and r.json()["records"] == r.json()["memberships"] == r.json()["visibility"] == 0
    assert _snapshot(pool, team.id) == snap and _head(pool) == head


def test_a_restore_leaves_a_record_changed_since_the_archive_as_it_is(client, world, pool, team):
    assert _post(client, world, team.id, "archive", team.name).status_code == 200
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET state = 3 WHERE rid = :r", r=team.rids[0])   # deleted while archived
    r = _post(client, world, team.id, "restore", team.name)
    assert r.json()["records"] == 4
    assert _snapshot(pool, team.id)["records"][team.rids[0]] == 3


def test_a_sysadmin_who_is_a_plain_member_of_the_team_can_archive_it_and_is_not_archived(client, world, pool, team):
    with pool.tx() as tx:
        # another site administrator without an end date remains (#103 R92 (2)); without one, this archive is refused
        other = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) VALUES "
                       "('archive.other.admin@example.com', 'O', 'A', true, true) RETURNING id")
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=other, t=world.teams["A"])
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=world.users["sys"], t=team.id)
        tx.run("UPDATE oap.memberships SET is_archived = true WHERE user_id = :u AND team_id = :c",
               u=world.users["sys"], c=world.teams["C"])                         # this team is their only one
    try:
        r = _post(client, world, team.id, "archive", team.name)
        assert r.status_code == 200 and r.json()["memberships"] == 4
        with pool.tx() as tx:
            assert tx.val("SELECT archived_at FROM oap.users WHERE id = :u", u=world.users["sys"]) is None
        assert _post(client, world, team.id, "restore", team.name).status_code == 200   # and can still restore
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET is_sysadmin = false WHERE id = :u", u=other)
            tx.run("UPDATE oap.memberships SET is_archived = false WHERE user_id = :u AND team_id = :c",
                   u=world.users["sys"], c=world.teams["C"])
            tx.run("UPDATE oap.memberships SET is_archived = true WHERE user_id = :u AND team_id = :t",
                   u=world.users["sys"], t=team.id)


# ------------------------------------------------------------------------------------- refusals
def test_a_team_admin_or_member_is_refused_403_and_nothing_changes(client, world, pool, team):
    snap, head = _snapshot(pool, team.id), _head(pool)
    for who in ("tadmin", "solo", "twoteams"):
        for action in ("archive", "restore"):
            r = _post(client, world, team.id, action, team.name, headers=team.h(who))
            assert r.status_code == 403, (who, action, r.text)
    for who in ("admin", "alice", "alice_ro", "sys_site"):          # another team's admin, a member, read-only keys
        assert _post(client, world, team.id, "archive", team.name, who=who).status_code == 403, who
    assert _snapshot(pool, team.id) == snap and _head(pool) == head


def test_a_wrong_confirm_is_refused_400_and_changes_nothing(client, world, pool, team):
    snap, head = _snapshot(pool, team.id), _head(pool)
    for confirm in ("", "no", team.name.lower(), team.name + " ", team.name[:-1]):
        r = _post(client, world, team.id, "archive", confirm)
        assert r.status_code == 400 and "confirm" in r.json()["message"], (confirm, r.text)
    r = client.post(URL % team.id, json={"action": "archive"}, headers=world.h("sys"))
    assert r.status_code == 400
    r = client.post(URL % team.id, json={"action": "remove", "confirm": team.name}, headers=world.h("sys"))
    assert r.status_code == 400 and "action" in r.json()["message"]
    assert client.post(URL % 999999, json={"action": "archive", "confirm": "x"},
                       headers=world.h("sys")).status_code == 404
    assert _snapshot(pool, team.id) == snap and _head(pool) == head
    _post(client, world, team.id, "archive", team.name)
    snap = _snapshot(pool, team.id)
    assert _post(client, world, team.id, "restore", "wrong").status_code == 400
    assert _snapshot(pool, team.id) == snap                                    # a wrong confirm on restore too


@pytest.fixture
def read_only(pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        yield
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")
            tx.run("UPDATE oap.users SET write_exempt = false WHERE email = 'sys@example.com'")


def test_read_only_refuses_a_sysadmin_who_is_not_write_exempt_and_not_one_who_is(client, world, pool, team,
                                                                                 read_only):
    snap = _snapshot(pool, team.id)
    r = _post(client, world, team.id, "archive", team.name)
    assert r.status_code == 403 and r.json()["message"] == READ_ONLY
    assert _snapshot(pool, team.id) == snap
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET write_exempt = true WHERE id = :u", u=world.users["sys"])
    r = _post(client, world, team.id, "archive", team.name)
    assert r.status_code == 200 and r.json()["records"] == 5
    assert _post(client, world, team.id, "restore", team.name).status_code == 200
    assert _snapshot(pool, team.id) == snap


# ---------------------------------------------------------------------------------- nothing deleted
def test_nothing_is_deleted_by_archive_or_restore(client, world, pool, team):
    before = _snapshot(pool, team.id)
    assert _post(client, world, team.id, "archive", team.name).status_code == 200
    mid = _snapshot(pool, team.id)
    assert mid["totals"] == before["totals"]
    assert set(mid["records"]) == set(before["records"]) and set(mid["memberships"]) == set(before["memberships"])
    assert _post(client, world, team.id, "archive", team.name).status_code == 200
    assert _post(client, world, team.id, "restore", team.name).status_code == 200
    after = _snapshot(pool, team.id)
    assert after["totals"] == before["totals"] and set(after["records"]) == set(before["records"])
    # archive it again: a new archive, and the first one's memory is kept, not replaced
    assert _post(client, world, team.id, "archive", team.name).status_code == 200
    with pool.tx() as tx:
        rows = tx.all("SELECT id, restored_at FROM oap.team_archives WHERE team_id = :t ORDER BY id", t=team.id)
        assert len(rows) == 2 and rows[0]["restored_at"] is not None and rows[1]["restored_at"] is None
        assert tx.val("SELECT count(*) FROM oap.team_archive_records x JOIN oap.team_archives a "
                      "ON a.id = x.archive_id WHERE a.team_id = :t", t=team.id) == 10
