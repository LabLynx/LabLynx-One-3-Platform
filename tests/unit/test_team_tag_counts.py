# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""A team's tag list counts every use of a tag, a deleted record's too, as 2.x does. 2.x
counts the tag's rows in tags2entity, which a soft delete leaves in place; the platform counted live records only,
so a team's tags read 30 where 2.x read 90."""
import uuid


def _new(client, h):
    r = client.post("/api/v2/experiments", json={"title": "tag count"}, headers=h)
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _count(client, h, tag):
    rows = client.get("/api/v2/teams/current/tags", headers=h).json()
    return [t["item_count"] for t in rows if t["tag"] == tag]


def test_a_deleted_records_use_of_a_tag_is_still_counted(client, world):
    h = world.h("alice")
    tag = "zz-r38-%s" % uuid.uuid4().hex[:8]
    ids = [_new(client, h) for _ in range(3)]
    for eid in ids:
        assert client.post("/api/v2/experiments/%d/tags" % eid, json={"tag": tag}, headers=h).status_code == 201
    assert _count(client, h, tag) == [3]
    assert client.delete("/api/v2/experiments/%d" % ids[0], headers=h).status_code == 204
    assert _count(client, h, tag) == [3]


def test_a_tag_taken_off_a_record_is_no_longer_counted(client, world):
    h = world.h("alice")
    tag = "zz-r38-%s" % uuid.uuid4().hex[:8]
    eid = _new(client, h)
    assert client.post("/api/v2/experiments/%d/tags" % eid, json={"tag": tag}, headers=h).status_code == 201
    tid = [t for t in client.get("/api/v2/experiments/%d/tags" % eid, headers=h).json() if t["tag"] == tag][0]["tag_id"]
    assert client.delete("/api/v2/experiments/%d/tags/%d" % (eid, tid), headers=h).status_code == 204
    assert _count(client, h, tag) in ([0], [])
