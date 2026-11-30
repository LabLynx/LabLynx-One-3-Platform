# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the 2.x notebook's names; a line naming one of the platform's own routes is not covered
"""Who may unlock a locked record, as the 3.0.0 User Manual states it (Experiments in the Notebook, "Lock an
experiment"): only the person who locked it, its owner or a team admin. Anybody else who may edit the record is
refused, and a locked record refuses an edit until it is unlocked. Touches no live system: a scratch database made
for this file (conftest.py) and dropped at its end."""


def _make(client, world):
    h = world.h("alice")
    r = client.post("/api/v2/experiments", json={"title": "unlock who"}, headers=h)
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    r = client.patch("/api/v2/experiments/%d" % eid, json={"canwrite": {"base": 30}}, headers=h)   # the team may edit
    assert r.status_code == 200, r.text
    return eid


def _lock(client, world, eid, who):
    return client.patch("/api/v2/experiments/%d" % eid, json={"action": "lock"}, headers=world.h(who))


def _locked(client, world, eid):
    return int(client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice")).json()["locked"])


def test_locked_record_refuses_an_edit(client, world):
    eid = _make(client, world)
    assert _lock(client, world, eid, "alice").status_code == 200
    r = client.patch("/api/v2/experiments/%d" % eid, json={"title": "changed"}, headers=world.h("alice"))
    assert r.status_code == 423, r.text


def test_a_team_member_who_did_not_lock_it_cannot_unlock(client, world):
    eid = _make(client, world)
    assert _lock(client, world, eid, "alice").status_code == 200          # the owner locks it
    assert _lock(client, world, eid, "bob").status_code == 403            # bob may edit it, but neither locked nor owns it
    assert _locked(client, world, eid) == 1


def test_the_locker_the_owner_and_a_team_admin_can_unlock(client, world):
    eid = _make(client, world)
    assert _lock(client, world, eid, "bob").status_code == 200            # bob locks it
    assert _lock(client, world, eid, "bob").status_code == 200            # and the one who locked it unlocks it
    assert _locked(client, world, eid) == 0
    assert _lock(client, world, eid, "bob").status_code == 200
    assert _lock(client, world, eid, "alice").status_code == 200          # the owner unlocks what bob locked
    assert _locked(client, world, eid) == 0
    assert _lock(client, world, eid, "bob").status_code == 200
    assert _lock(client, world, eid, "admin").status_code == 200          # the team admin unlocks it
    assert _locked(client, world, eid) == 0
