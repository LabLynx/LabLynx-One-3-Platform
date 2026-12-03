# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - reads a record's history through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names
"""A record's history in 2.x's order (a known divergence: 2.x orders its changelog to the second only).

What was read on 2.x with SELECT only, on 2026-11-09: 2.x's changelog is ordered by created_at, a time to the
second, and rows that share a second come in arrival order, oldest first (experiment 11845: 66599 'CFU per m3' to 66603
'Sampled', all at 10:11:27, listed in that order; resource 4125: 21267 'title' to 21270 'metadata' at 14:32:45, the same).
The platform listed them by id alone, newest first, so a migrated record's same-second rows came in reverse, and a row
copied from 2.x after a native one sat above it although it is older. The parity walk of 2026-11-08 found it on every
experiment, resource and template page in every role.
"""
import json

import pytest


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rstrip("/").rsplit("/", 1)[-1])


def _copied(pool, eid, rows):
    """Rows as the migration from 2.x writes them: origin 2x-import, each with its 2.x time, in 2.x id order."""
    with pool.tx() as tx:
        rid = tx.val("SELECT rid FROM oap.records WHERE kind_id = 1 AND id = :i", i=eid)
        for target, value, at in rows:
            tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))",
                   p=json.dumps({"actor_kind": "system", "category": "record.update", "kind_id": 1, "record_id": eid, "rid": rid,
                                 "target": target, "new_value": value, "origin": "2x-import", "orig_at": at}))


COPIED = [("created", "made", "2026-10-16T15:09:23+00:00"),
          ("metadata_CFU", "0", "2026-10-16T15:11:27+00:00"),
          ("metadata_Result", "Within", "2026-10-16T15:11:27+00:00"),
          ("metadata_Sampled", "2026-10-16", "2026-10-16T15:11:27+00:00"),
          ("metadata_Sampled by", "4124", "2026-10-21T19:12:29+00:00")]
AS_2X = ["metadata_Sampled by", "metadata_CFU", "metadata_Result", "metadata_Sampled", "created"]


def test_rows_copied_from_2x_that_share_a_second_come_oldest_first_as_on_2x(client, world, pool):
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "copied history"}, headers=h))
    _copied(pool, eid, COPIED)
    whole = client.get("/api/v2/experiments/%d" % eid, headers=h).json()["changelog"]
    paged = client.get("/api/v2/oap/entries/%d/changelog" % eid, params={"limit": 1000}, headers=h).json()["entries"]
    for log in (whole, paged):
        copied = [e["target"] for e in log if e["origin"] == "2x-import"]
        assert copied == AS_2X, copied
        # the record made here today is newer than everything copied, and comes first; the copied rows follow by their own time
        assert log[0]["origin"] != "2x-import" and [e["origin"] == "2x-import" for e in log[1:]] == [True] * len(COPIED)


def test_the_bite_id_order_alone_reverses_the_same_second_rows(client, world, pool):
    """The fault this guards against, kept visible: newest id first lists the 10:11:27 rows in the reverse of 2.x's order."""
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "copied history bite"}, headers=h))
    _copied(pool, eid, COPIED)
    with pool.tx() as tx:
        by_id = [r["target"] for r in tx.all("SELECT target FROM oap.audit_events a JOIN oap.records r ON r.rid = a.rid "
                                             "WHERE r.kind_id = 1 AND r.id = :i AND a.origin = '2x-import' ORDER BY a.id DESC", i=eid)]
    assert by_id != AS_2X and by_id[1:4] == list(reversed(AS_2X[1:4]))


def test_rows_written_here_stay_newest_first(client, world):
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "N1"}, headers=h))
    client.patch("/api/v2/experiments/%d" % eid, json={"title": "N2", "rating": 4}, headers=h)
    client.patch("/api/v2/experiments/%d" % eid, json={"title": "N3"}, headers=h)
    log = client.get("/api/v2/experiments/%d" % eid, headers=h).json()["changelog"]
    assert [e["id"] for e in log] == sorted((e["id"] for e in log), reverse=True)
    assert log[0]["content"] == "N3" and log[-1]["target"] == "created"


@pytest.mark.parametrize("size", (1, 2, 3))
def test_the_cursor_reads_the_whole_history_once_in_order(client, world, pool, size):
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "paged %d" % size}, headers=h))
    _copied(pool, eid, COPIED)
    whole = client.get("/api/v2/oap/entries/%d/changelog" % eid, params={"limit": 1000}, headers=h).json()["entries"]
    seen, cursor = [], None
    for _ in range(20):
        params = {"limit": size}
        if cursor:
            params["cursor"] = cursor
        r = client.get("/api/v2/oap/entries/%d/changelog" % eid, params=params, headers=h).json()
        seen += r["entries"]
        cursor = r["next"]
        if not cursor:
            break
    assert [e["id"] for e in seen] == [e["id"] for e in whole]


def test_a_notes_location_starts_at_the_note(client, world):
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "noted here"}, headers=h))
    r = client.post("/api/v2/oap/entries/%d/notes" % eid, json={"target": "title", "text": "Why it changed"}, headers=h)
    assert r.status_code == 201
    loc = r.headers["location"]
    page = client.get(loc[loc.index("/api/v2/"):], headers=h).json()["entries"]
    assert page[0]["content"] == "Why it changed" and page[0]["target"] == "title"
