# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""A tag new to the team, put on several records at the same moment, is made once and every record gets it.

Found 2026-12-09 (work list D.4626, 5.14 re-run t4, Data Import R13 and R30): an import writes its rows several at a
time, and each row's tag is attached in its own request. When the tag was new to the team, each request looked for it,
found none and inserted it; the second insert broke the team's one-name-per-tag rule and answered 500. The record had
been made already, so the import reported the row skipped while the record stood without its tag. Scratch databases
only: one for this file from conftest."""
import concurrent.futures as cf
import uuid


def _new(client, h):
    r = client.post("/api/v2/experiments", json={"title": "new tag at once"}, headers=h)
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def test_one_new_tag_on_many_records_at_once_all_succeed_with_one_tag(client, world):
    h = world.h("alice")
    for _round in range(4):
        tag = "zz-d4626-%s" % uuid.uuid4().hex[:8]
        ids = [_new(client, h) for _ in range(8)]

        def one(eid):
            return client.post("/api/v2/experiments/%d/tags" % eid, json={"tag": tag}, headers=h).status_code

        with cf.ThreadPoolExecutor(8) as ex:
            codes = list(ex.map(one, ids))
        assert codes.count(201) == 8, codes
        rows = [t for t in client.get("/api/v2/teams/current/tags", headers=h).json() if t["tag"] == tag]
        assert len(rows) == 1 and rows[0]["item_count"] == 8, rows
        for eid in ids:
            assert [t["tag"] for t in client.get("/api/v2/experiments/%d/tags" % eid, headers=h).json()] == [tag]
