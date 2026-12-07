# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""#103 R36 and R38, step 5.12 (H-06): access ends with team membership. A person who has left a team keeps no access to the
records they own there and no longer reads the contents of what they did there in the audit log. A record shared with them by
name stays shared, the team's administrators reach the record as before, and joining the team again brings the access back."""
import pytest


def _make(client, world, who="alice", base=10, write=10):
    r = client.post("/api/v2/experiments", json={"title": "leaver"}, headers=world.h(who))
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    r = client.patch("/api/v2/experiments/%d" % eid, json={"canread": {"base": base}, "canwrite": {"base": write}},
                     headers=world.h(who))
    assert r.status_code == 200, r.text
    return eid


@pytest.fixture
def left(pool, world):
    """alice belongs to team B as well (a person stays in at least one team), then leaves team A."""
    u, a, b = world.users["alice"], world.teams["A"], world.teams["B"]
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t) ON CONFLICT DO NOTHING", u=u, t=b)

    def leave():
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=u, t=a)

    def rejoin():
        with pool.tx() as tx:
            tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t) ON CONFLICT DO NOTHING", u=u, t=a)
    yield leave, rejoin
    rejoin()
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=u, t=b)


def test_an_owner_who_left_the_team_reaches_nothing_they_owned_there_and_regains_it_on_rejoining(client, world, left):
    leave, rejoin = left
    private = _make(client, world, base=10, write=10)
    shared = _make(client, world, base=30, write=20)
    for eid in (private, shared):
        assert client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice")).status_code == 200
    leave()
    for eid in (private, shared):
        assert client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice")).status_code in (403, 404), eid
        assert client.patch("/api/v2/experiments/%d" % eid, json={"title": "still mine"},
                            headers=world.h("alice")).status_code in (403, 404), eid
        assert client.delete("/api/v2/experiments/%d" % eid, headers=world.h("alice")).status_code in (403, 404), eid
    listed = {e["id"] for e in client.get("/api/v2/experiments", params={"limit": 200}, headers=world.h("alice")).json()}
    assert private not in listed and shared not in listed
    rejoin()
    for eid in (private, shared):
        assert client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice")).status_code == 200


def test_the_team_administrators_still_reach_what_a_leaver_owned_and_other_members_are_unchanged(client, world, left):
    leave, _ = left
    shared = _make(client, world, base=30, write=20)
    leave()
    assert client.get("/api/v2/experiments/%d" % shared, headers=world.h("admin")).status_code == 200
    assert client.get("/api/v2/experiments/%d" % shared, headers=world.h("bob")).status_code == 200
    assert client.patch("/api/v2/experiments/%d" % shared, json={"title": "kept by the team"},
                        headers=world.h("admin")).status_code == 200


def test_a_record_shared_with_the_leaver_by_name_stays_shared(client, world, left):
    leave, _ = left
    eid = _make(client, world, who="bob", base=10, write=10)
    r = client.patch("/api/v2/experiments/%d" % eid, json={"canread": {"base": 10, "users": [world.users["alice"]]}},
                     headers=world.h("bob"))
    assert r.status_code == 200, r.text
    leave()
    assert client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice")).status_code == 200


def test_a_leaver_cannot_unlock_a_record_they_owned(client, world, left):
    leave, rejoin = left
    eid = _make(client, world, base=30, write=30)
    assert client.patch("/api/v2/experiments/%d" % eid, json={"action": "lock"}, headers=world.h("alice")).status_code == 200
    leave()
    assert client.patch("/api/v2/experiments/%d" % eid, json={"action": "lock"},
                        headers=world.h("alice")).status_code in (403, 404)
    rejoin()


def test_the_contents_of_a_leavers_own_audit_events_in_the_old_team_are_no_longer_theirs(client, world, left):
    leave, rejoin = left
    eid = _make(client, world, base=10, write=10)
    client.patch("/api/v2/experiments/%d" % eid, json={"title": "secret-patient-title-h06"}, headers=world.h("alice"))

    def seen():
        return client.get("/api/v2/oap/audit", params={"limit": 1000}, headers=world.h("alice")).text
    assert "secret-patient-title-h06" in seen()
    leave()
    assert "secret-patient-title-h06" not in seen()
    rejoin()
    assert "secret-patient-title-h06" in seen()


def test_a_sites_administrator_is_not_made_less_able_by_this(client, world):
    eid = _make(client, world, base=40, write=20)
    assert client.get("/api/v2/experiments/%d" % eid, headers=world.h("sys_site")).status_code == 200
