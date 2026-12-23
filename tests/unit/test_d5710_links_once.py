# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""D.5710: a full list works out each row's link fields once, and its access entry reuses the list's own check of the
linked records instead of reading and checking them all again. Same records named, same answer (#103 R117, R107 (2))."""
import json

from oap.records import private_links as PL

ENTRIES = "/api/v2/experiments"


def _id(r):
    assert r.status_code in (200, 201), r.text
    return int(r.headers["Location"].rstrip("/").rsplit("/", 1)[1])


def test_a_full_list_reads_each_rows_link_fields_once_and_checks_linked_records_once(client, world, monkeypatch):
    h = world.h("alice")
    items = [_id(client.post("/api/v2/items", json={"title": "Linked %d" % i}, headers=h)) for i in range(3)]
    made = []
    for e in range(6):
        ef = {"Material": {"type": "items", "value": items[e % 3]}, "Note": {"type": "text", "value": "n"}}
        rid = _id(client.post(ENTRIES, json={"title": "D.5710 %d" % e}, headers=h))
        assert client.patch("%s/%d" % (ENTRIES, rid), json={"metadata": json.dumps({"extra_fields": ef})},
                            headers=h).status_code == 200
        made.append(rid)
    calls, fetched = [], []
    real_links = PL._links
    monkeypatch.setattr(PL, "_links", lambda fields: calls.append(1) or real_links(fields))
    from oap.records import service as S
    real_fetch_many = S.fetch_many
    monkeypatch.setattr(S, "fetch_many", lambda tx, p, kind, ids, full=True: fetched.append(len(ids)) or
                        real_fetch_many(tx, p, kind, ids, full))
    r = client.get(ENTRIES + "?limit=-1&full=1", headers=h)
    assert r.status_code == 200
    rows = [x for x in r.json() if x["id"] in made]
    assert len(rows) == 6
    n = len(r.json())
    assert len(calls) == n, "each row's link fields are worked out once (%d rows, %d times)" % (n, len(calls))
    assert len(fetched) == 1, "the linked records are read once for the list and its access entry (%s)" % fetched

