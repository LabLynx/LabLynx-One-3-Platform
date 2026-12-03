# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives records and their parts through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names
"""A batch read reads a record's parts for all its records at once.

A batch read asking for comments, steps, uploads or links read them one statement per record (1,000 records asking for
their uploads: 1,000 statements). Now each part asked for is one statement for all the records, and every record's
answer is exactly what reading that record alone answers, in the same order."""
from oap import db

PARTS = ["comments", "steps", "uploads", "experiments_links", "items_links", "related_experiments_links",
         "related_items_links"]


def _spy(monkeypatch):
    """Every statement but the record rows' own (fetch_many, whose row carries the last comment and the next step)."""
    seen = []
    for name in ("one", "all", "val", "run"):
        real = getattr(db.Tx, name)

        def wrap(self, sql, _real=real, **params):
            if "AS recent_comment" not in sql:
                seen.append(sql)
            return _real(self, sql, **params)
        monkeypatch.setattr(db.Tx, name, wrap)
    return seen


def _made(client, world, path, n, who="alice"):
    out = []
    for i in range(n):
        r = client.post(path, json={"title": "parts %d" % i}, headers=world.h(who))
        assert r.status_code == 201, r.text
        out.append(int(r.headers["location"].rsplit("/", 1)[-1]))
    return out


def _world(client, world):
    exps = _made(client, world, "/api/v2/experiments", 5)
    items = _made(client, world, "/api/v2/items", 3)
    h = world.h("alice")
    for n, e in enumerate(exps[:4]):
        for k in range(n % 3 + 1):
            assert client.post("/api/v2/experiments/%d/comments" % e, json={"comment": "note %d.%d" % (n, k)},
                               headers=h).status_code in (200, 201)
            assert client.post("/api/v2/experiments/%d/steps" % e, json={"body": "step %d.%d" % (n, k)},
                               headers=h).status_code in (200, 201)
        for i in items[:n % 3 + 1]:
            assert client.post("/api/v2/experiments/%d/items_links/%d" % (e, i), json={}, headers=h).status_code in (200, 201)
        assert client.post("/api/v2/experiments/%d/experiments_links/%d" % (e, exps[4]), json={},
                           headers=h).status_code in (200, 201)
        r = client.post("/api/v2/experiments/%d/uploads" % e, headers=h,
                        files={"file": ("f%d.csv" % n, b"a,b\n1,2\n", "text/csv")})
        assert r.status_code in (200, 201), r.text
    return exps, items


def test_each_part_is_one_statement_for_all_the_records(client, world, monkeypatch):
    exps, _items = _world(client, world)
    seen = _spy(monkeypatch)
    r = client.post("/api/v2/oap/entries/batch-read", json={"ids": exps, "fields": ["id"] + PARTS},
                    headers=world.h("alice"))
    assert r.status_code == 200, r.text
    for table in ("oap.comments", "oap.steps", "oap.uploads"):
        reads = [s for s in seen if ("FROM " + table) in s and "rid" in s]
        assert len(reads) == 1, "%s read %d times for %d records" % (table, len(reads), len(exps))
    links = [s for s in seen if "FROM oap.record_links lk" in s]
    assert len(links) == 4, "links read %d times; one statement per kind of link" % len(links)


def test_every_record_answers_as_it_does_alone(client, world):
    exps, items = _world(client, world)
    h = world.h("alice")
    for kind, ids in (("experiments", exps), ("items", items)):
        own = {"experiments": "entries"}.get(kind, kind)           # the platform's own name for the kind
        got = client.post("/api/v2/oap/%s/batch-read" % own, json={"ids": ids + [999999], "fields": ["id"] + PARTS},
                          headers=h).json()
        assert got["missing"] == [999999]
        assert [x["id"] for x in got["records"]] == ids
        for rec in got["records"]:
            alone = client.get("/api/v2/%s/%d" % (kind, rec["id"]), headers=h).json()
            for f in PARTS:
                assert rec[f] == alone[f], "%s %d: %s differs from reading the record alone" % (kind, rec["id"], f)
    one = client.post("/api/v2/oap/entries/batch-read", json={"ids": exps, "fields": ["id"] + PARTS}, headers=h).json()
    assert sum(len(x["comments"]) for x in one["records"]) == 1 + 2 + 3 + 1
    assert sum(len(x["items_links"]) for x in one["records"]) == 1 + 2 + 3 + 1
    assert sum(len(x["uploads"]) for x in one["records"]) == 4
    assert len([x for x in one["records"] if x["id"] == exps[4]][0]["related_experiments_links"]) == 4


def test_parts_not_asked_for_are_not_read(client, world, monkeypatch):
    exps, _items = _world(client, world)
    seen = _spy(monkeypatch)
    r = client.post("/api/v2/oap/entries/batch-read", json={"ids": exps, "fields": ["id", "title"]},
                    headers=world.h("alice"))
    assert r.status_code == 200, r.text
    assert not [s for s in seen if "FROM oap.comments" in s or "FROM oap.steps" in s or "FROM oap.uploads" in s
                or "FROM oap.record_links" in s]
