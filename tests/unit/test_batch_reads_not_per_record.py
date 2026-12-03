# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies, fields and tables keep the earlier product's names
"""Two batch paths no longer read once per record.

* Creating an export checked each record it names with its own statement (fetch), up to 100,000; it now reads them in
  one statement per kind and refuses the first the caller may not read, in the order named, as before.
* A batch read of resources read each resource's booking row even when no booking field was asked for; it now
  reads it only when one is."""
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


def _made(client, world, path, n, who="alice"):
    out = []
    for i in range(n):
        r = client.post(path, json={"title": "batch %d" % i}, headers=world.h(who))
        assert r.status_code == 201, r.text
        out.append(int(r.headers["location"].rsplit("/", 1)[-1]))
    return out


def test_an_export_checks_its_records_in_one_statement(client, world, monkeypatch):
    ids = _made(client, world, "/api/v2/experiments", 6)
    seen = _spy(monkeypatch)
    r = client.post("/api/v2/exports", json={"format": "json", "experiments": ids}, headers=world.h("alice"))
    assert r.status_code in (200, 201), r.text
    reads = [s for s in seen if "FROM oap.records r" in s and "r.id = :id" in s]
    assert reads == [], "an export read %d records one statement at a time" % len(reads)


def test_an_export_still_refuses_a_record_the_caller_may_not_read(client, world):
    mine = _made(client, world, "/api/v2/experiments", 1)
    theirs = _made(client, world, "/api/v2/experiments", 1, who="bea")       # team B
    r = client.post("/api/v2/exports", json={"format": "json", "experiments": mine + theirs}, headers=world.h("alice"))
    assert r.status_code in (403, 404), r.text
    r = client.post("/api/v2/exports", json={"format": "json", "experiments": mine + [999999]}, headers=world.h("alice"))
    assert r.status_code == 404, r.text


def test_a_batch_read_of_titles_reads_no_booking_rows(client, world, monkeypatch):
    ids = _made(client, world, "/api/v2/items", 4)
    seen = _spy(monkeypatch)
    r = client.post("/api/v2/oap/items/batch-read", json={"ids": ids, "fields": ["id", "title"]}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    assert [x["title"] for x in r.json()["records"]] == ["batch %d" % i for i in range(4)]
    assert not [s for s in seen if "resource_booking" in s], "booking rows read for a batch read of titles"
    seen.clear()
    r = client.post("/api/v2/oap/items/batch-read", json={"ids": ids[:1], "fields": ["id", "is_bookable"]},  # Compatibility API field
                    headers=world.h("alice"))
    assert r.status_code == 200 and r.json()["records"][0]["is_bookable"] in (0, False), r.text
    assert [s for s in seen if "resource_booking" in s], "a booking field asked for must still be read"
