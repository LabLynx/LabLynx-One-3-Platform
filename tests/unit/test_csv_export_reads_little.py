# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""A CSV export reads only what it prints (under load, the export queue grew all run).

A CSV prints CSV_COLUMNS and the extra fields. It read each record whole: its history, comments, steps, files, links and
booking row, one statement each per record. Now the records are read in one statement and only the parts the CSV prints.
The file is unchanged: title, tags and extra fields are in it."""
import json

from oap import db


def _spy(monkeypatch):
    seen = []
    for name in ("one", "all"):
        real = getattr(db.Tx, name)

        def wrap(self, sql, _real=real, **params):
            seen.append(sql)
            return _real(self, sql, **params)
        monkeypatch.setattr(db.Tx, name, wrap)
    return seen


def test_a_csv_export_reads_only_what_it_prints(client, world, monkeypatch):
    h = world.h("alice")
    meta = json.dumps({"extra_fields": {"Lot": {"type": "text", "value": "L-77"}}})
    r = client.post("/api/v2/experiments", json={"title": "csv one", "metadata": meta}, headers=h)
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    assert client.post("/api/v2/experiments/%d/tags" % eid, json={"tag": "qc"}, headers=h).status_code in (200, 201)
    client.post("/api/v2/experiments/%d/comments" % eid, json={"comment": "not in a csv"}, headers=h)
    seen = _spy(monkeypatch)
    r = client.get("/api/v2/experiments/%d" % eid, params={"format": "csv"}, headers=h)
    assert r.status_code == 200, r.text
    text = r.content.decode("utf-8-sig")
    assert "csv one" in text and "qc" in text and "L-77" in text, text[:300]
    # the record read itself (one statement for the lot, "= ANY(:ids)") counts its parts in subqueries; no part is read
    parts = [s for s in seen if "ANY(:ids)" not in s
             and any(t in s for t in ("oap.comments", "oap.steps", "oap.uploads", "audit_events"))]
    assert parts == [], [p[:80] for p in parts]
