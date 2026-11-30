# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""A step locked in its template ('Lock in records') is locked in every record made from it.

2.x copies a step's is_immutable when a record is made from a template, and when a record is duplicated, so the
record shows the step read-only and refuses an edit of its text. The Platform copied the step and dropped the lock."""

TEMPLATE_OF = {"experiments": "experiments_templates", "items": "items_types"}


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _steps(client, h, kind, rid):
    return client.get("/api/v2/%s/%d/steps" % (kind, rid), headers=h).json()


def _template_with_steps(client, h, kind):
    tpl = TEMPLATE_OF[kind]
    tid = _id(client.post("/api/v2/%s" % tpl, json={"title": "locked %s" % tpl}, headers=h))
    for text in ("Locked step", "Open step"):
        assert client.post("/api/v2/%s/%d/steps" % (tpl, tid), json={"body": text}, headers=h).status_code == 201
    locked = [s for s in _steps(client, h, tpl, tid) if s["body"] == "Locked step"][0]
    r = client.patch("/api/v2/%s/%d/steps/%d" % (tpl, tid, locked["id"]), json={"is_immutable": 1}, headers=h)
    assert r.status_code == 200, r.text
    return tid


def test_a_record_from_a_template_keeps_its_locked_step_locked(client, world):
    h = world.h("admin")
    for kind in TEMPLATE_OF:
        tid = _template_with_steps(client, h, kind)
        rid = _id(client.post("/api/v2/%s" % kind, json={"template": tid, "title": "From it"}, headers=h))
        got = {s["body"]: s for s in _steps(client, h, kind, rid)}
        assert set(got) == {"Locked step", "Open step"}, (kind, got)
        assert int(got["Locked step"]["is_immutable"]) == 1 and int(got["Open step"]["is_immutable"]) == 0, (kind, got)
        r = client.patch("/api/v2/%s/%d/steps/%d" % (kind, rid, got["Locked step"]["id"]), json={"body": "changed"}, headers=h)
        assert r.status_code == 403, (kind, r.status_code, r.text)
        assert client.patch("/api/v2/%s/%d/steps/%d" % (kind, rid, got["Open step"]["id"]), json={"body": "changed"},
                            headers=h).status_code == 200


def test_a_duplicate_keeps_a_locked_step_locked(client, world):
    h = world.h("admin")
    tid = _template_with_steps(client, h, "experiments")
    rid = _id(client.post("/api/v2/experiments", json={"template": tid, "title": "Source"}, headers=h))
    r = client.post("/api/v2/experiments/%d" % rid, json={"action": "duplicate"}, headers=h)
    assert r.status_code == 201, r.text
    dup = int(r.headers["location"].rsplit("/", 1)[-1])
    got = {s["body"]: int(s["is_immutable"]) for s in _steps(client, h, "experiments", dup)}
    assert got == {"Locked step": 1, "Open step": 0}, got
