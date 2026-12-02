# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R102 (3), #9 R10: only a system administrator creates, changes or removes a formula, on every route and import."""
import json

import pytest

from oap.records import formulas as F

FX = "[fx: Length * Width -> mm2, 1 dp]"


def meta(desc=FX, extra=None):
    fields = {"Length": {"type": "number", "value": "2"}, "Width": {"type": "number", "value": "3"},
              "Area": {"type": "number", "value": "", "description": "Area. " + desc if desc else "Area."}}
    fields.update(extra or {})
    return {"extra_fields": fields}


def _make(client, world, who, kind="experiments", m=None, **more):
    body = dict({"title": "R102 fx"}, **more)
    if m is not None:
        body["metadata"] = json.dumps(m)
    return client.post("/api/v2/%s" % kind, json=body, headers=world.h(who))


def _id(r):
    return int(r.headers["location"].rsplit("/", 1)[1])


def _patch(client, world, who, kind, rid, m):
    return client.patch("/api/v2/%s/%d" % (kind, rid), json={"metadata": json.dumps(m)}, headers=world.h(who))


def test_tokens_are_read_from_descriptions_and_fx_used_is_not_a_formula():
    assert F.of(meta()) == {"Area": (FX,)}
    assert F.of(meta("[fx-used: Material > Minimum = 250 MPa on 2026-08-25]")) == {}


def test_only_a_system_administrator_creates_a_record_or_template_with_a_formula(client, world):
    assert _make(client, world, "alice", "experiments_templates", meta()).status_code == 403
    assert _make(client, world, "alice", "experiments", meta()).status_code == 403     # an import's create too
    assert _make(client, world, "sys", "experiments_templates", meta(), team=None).status_code == 201


def test_a_save_that_keeps_every_formula_is_not_a_formula_change(client, world):
    rid = _id(_make(client, world, "sys", "experiments_templates", meta()))
    assert _patch(client, world, "sys", "experiments_templates", rid, meta()).status_code == 200


@pytest.fixture
def owned(client, world, pool):
    """An experiment of alice's that already holds a formula (put there by a system administrator's template)."""
    tid = _id(_make(client, world, "sys", "experiments_templates", meta()))
    with pool.tx() as tx:                      # the template in alice's team, as a site administrator would place it
        tx.run("UPDATE oap.records SET team_id = :t, canread_base = 30 WHERE kind_id = 3 AND id = :i",
               t=world.teams["A"], i=tid)
    r = client.post("/api/v2/experiments", json={"title": "from template", "template": tid}, headers=world.h("alice"))
    assert r.status_code == 201, r.text                              # the server copies the formula unchanged
    rid = _id(r)
    body = client.get("/api/v2/experiments/%d" % rid, headers=world.h("alice")).json()
    assert F.of(json.loads(body["metadata"])) == {"Area": (FX,)}
    return rid


def test_a_member_cannot_change_or_remove_a_formula_but_values_save(client, world, owned):
    assert _patch(client, world, "alice", "experiments", owned, meta("[fx: Length + Width -> mm, 0 dp]")).status_code == 403
    assert _patch(client, world, "alice", "experiments", owned, meta(desc="")).status_code == 403   # formula removed
    m = meta()
    m["extra_fields"]["Length"]["value"] = "5"
    assert _patch(client, world, "alice", "experiments", owned, m).status_code == 200


def test_a_member_may_delete_the_whole_calculated_field_from_their_own_unlocked_unsigned_record(client, world, pool,
                                                                                                  owned):
    m = meta()
    del m["extra_fields"]["Area"]
    assert _patch(client, world, "bob", "experiments", owned, m).status_code == 403         # not bob's own
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET signature_count = 1 WHERE kind_id = 1 AND id = :i", i=owned)
    assert _patch(client, world, "alice", "experiments", owned, m).status_code == 403       # signed
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET signature_count = 0 WHERE kind_id = 1 AND id = :i", i=owned)
    assert _patch(client, world, "alice", "experiments", owned, m).status_code == 200
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'formula.remove_field' AND record_id = :i",
                      i=owned) == 1


def test_a_system_administrators_formula_change_is_audited(client, world, pool):
    rid = _id(_make(client, world, "sys", "experiments_templates", meta()))
    assert _patch(client, world, "sys", "experiments_templates", rid, meta("[fx: Length + 1 -> mm, 0 dp]")).status_code == 200
    with pool.tx(readonly=True) as tx:
        row = tx.one("SELECT old_value, new_value FROM oap.audit_events WHERE category = 'formula.change' "
                     "AND record_id = :i ORDER BY id DESC LIMIT 1", i=rid)
    assert row["old_value"] == FX and "Length + 1" in row["new_value"]


def test_a_copy_keeps_the_formula_for_its_owner(client, world, owned):
    r = client.post("/api/v2/experiments/%d" % owned, json={"action": "duplicate"}, headers=world.h("alice"))
    assert r.status_code == 201
