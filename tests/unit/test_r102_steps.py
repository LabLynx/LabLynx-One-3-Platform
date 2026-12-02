# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R102 (1), (2): the server protects locked templates' steps and finished steps, as the screen does."""
import pytest


def _record(client, world, kind="experiments", who="alice"):
    r = client.post("/api/v2/%s" % kind, json={"title": "R102 %s" % kind, "canwrite": '{"base": 30}'},
                    headers=world.h(who))
    assert r.status_code == 201, r.text
    rid = int(r.headers["location"].rsplit("/", 1)[1])
    s = client.post("/api/v2/%s/%d/steps" % (kind, rid), json={"body": "a step"}, headers=world.h(who))
    assert s.status_code == 201, s.text
    steps = client.get("/api/v2/%s/%d/steps" % (kind, rid), headers=world.h(who)).json()
    return rid, steps[-1]["id"]


def _step(client, world, rid, sid, who, body, kind="experiments"):
    return client.patch("/api/v2/%s/%d/steps/%d" % (kind, rid, sid), json=body, headers=world.h(who))


@pytest.mark.parametrize("change", [{"finished": 0}, {"action": "finish"}, {"body": "changed"}, {"deadline": ""}])
def test_r102_a_finished_step_is_changed_or_undone_only_by_who_finished_it(client, world, pool, change):
    rid, sid = _record(client, world)
    assert _step(client, world, rid, sid, "alice", {"action": "finish"}).status_code == 200
    for other in ("bob", "admin"):                          # another member, and the team's administrator
        r = _step(client, world, rid, sid, other, change)
        assert r.status_code == 403, (other, r.status_code, r.text)
    r = client.delete("/api/v2/experiments/%d/steps/%d" % (rid, sid), headers=world.h("admin"))
    assert r.status_code == 403
    assert _step(client, world, rid, sid, "alice", change).status_code == 200


def test_r102_an_unfinished_step_is_still_changed_by_any_writer(client, world):
    rid, sid = _record(client, world)
    assert _step(client, world, rid, sid, "bob", {"body": "bob's change"}).status_code == 200


def test_r102_a_signed_records_finished_step_cannot_be_undone_even_by_who_finished_it(client, world, pool):
    rid, sid = _record(client, world)
    assert _step(client, world, rid, sid, "alice", {"action": "finish"}).status_code == 200
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET signature_count = 1 WHERE kind_id = 1 AND id = :i", i=rid)
    r = _step(client, world, rid, sid, "alice", {"finished": 0})
    assert r.status_code == 403 and "signed" in r.text


def test_r102_a_locked_templates_steps_cannot_be_changed_or_removed(client, world, pool):
    rid, sid = _record(client, world, kind="experiments_templates")
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET locked = true, locked_by = :u, locked_at = now() WHERE id = :i AND kind_id = "
               "(SELECT id FROM oap.record_kinds WHERE code = 'experiments_templates')", u=world.users["alice"], i=rid)
    assert _step(client, world, rid, sid, "alice", {"body": "x"}, kind="experiments_templates").status_code == 423
    r = client.delete("/api/v2/experiments_templates/%d/steps/%d" % (rid, sid), headers=world.h("alice"))
    assert r.status_code == 423
