# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""The extended search grammar, one case per form: each search shows exactly the records expected, and
a search that cannot be read answers 400."""
import pytest


@pytest.fixture(scope="module")
def recs(client, world, pool):
    """Three records that differ in every field the grammar reads."""
    h, hb = world.h("admin"), world.h("bob")
    ids = {}
    for name, who, title, body in (("one", h, "Alpha water", "<p>first body</p>"), ("two", h, "Beta oil", "<p>second body</p>"),
                                   ("three", hb, "Gamma water 1", "<p>third body</p>")):
        r = client.post("/api/v2/experiments", json={"title": title, "body": body}, headers=who)
        assert r.status_code == 201
        ids[name] = int(r.headers["location"].rsplit("/", 1)[-1])
    st = client.post("/api/v2/teams/current/experiments_status", json={"name": "Running late", "color": "29AEB9"}, headers=h)
    cat = client.post("/api/v2/teams/current/experiments_categories", json={"name": "Assay", "color": "4A90D9"}, headers=h)
    sid, cid = (int(x.headers["location"].rsplit("/", 1)[-1]) for x in (st, cat))
    one, two, three = "/api/v2/experiments/%d" % ids["one"], "/api/v2/experiments/%d" % ids["two"], "/api/v2/experiments/%d" % ids["three"]
    assert client.patch(one, json={"status": sid, "category": cid, "rating": 4, "date": "2026-01-10", "custom_id": 77,
                                   "metadata": {"extra_fields": {"Lot": {"type": "text", "value": "L-42"}}}}, headers=h).status_code == 200
    assert client.patch(two, json={"rating": 1, "date": "2026-03-05"}, headers=h).status_code == 200
    assert client.patch(three, json={"date": "2026-06-20"}, headers=hb).status_code == 200
    assert client.post(one + "/tags", json={"tag": "needle"}, headers=h).status_code == 201
    assert client.post(two + "/uploads", files={"file": ("trace.csv", b"a,b\n", "text/csv")}, headers=h).status_code == 201
    assert client.patch(two, json={"action": "lock"}, headers=h).status_code == 200
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET timestamped = TRUE WHERE id = :i", i=ids["three"])
        ids["elabid"] = tx.val("SELECT elabid FROM oap.records WHERE id = :i", i=ids["one"])
    return ids


CASES = (
    ("a bare word is a substring", "water", {"one", "three"}),
    ("a bare token is a substring, so 1 is contains 1: every elabid here holds a 1", "1", {"one", "two", "three"}),
    ("a bare token that only one title holds", "gamma", {"three"}),
    ("a quoted phrase", '"gamma water"', {"three"}),
    ("title", "title:beta", {"two"}),
    ("body", "body:second", {"two"}),
    ("status, quoted", 'status:"running late"', {"one"}),
    ("category", "category:assay", {"one"}),
    ("date range", "date:2026-01-01..2026-03-31", {"one", "two"}),
    ("date after", "date:>2026-03-05", {"three"}),
    ("date on or before", "date:<=2026-03-05", {"one", "two"}),
    ("tag", "tag:needle", {"one"}),
    ("author", "author:bob", {"three"}),
    ("rating", "rating:4", {"one"}),
    ("rating at least", "rating:>=1", {"one", "two"}),
    ("rating range", "rating:1..4", {"one", "two"}),
    ("locked", "locked:yes", {"two"}),
    ("timestamped", "timestamped:yes", {"three"}),
    ("custom id", "custom_id:77", {"one"}),
    ("attachment by name", "attachment:trace", {"two"}),
    ("attachment yes", "attachment:yes", {"two"}),
    ("extra field", 'extrafield."Lot":L-42', {"one"}),
    ("group of the owner", "group:readers", {"three"}),
    ("AND", "water AND rating:4", {"one"}),
    ("juxtaposition means AND", "water rating:4", {"one"}),
    ("OR", "title:alpha OR title:beta", {"one", "two"}),
    ("NOT", "water NOT tag:needle", {"three"}),
    ("parentheses", "(title:alpha OR title:beta) AND locked:yes", {"two"}),
    ("AND binds tighter than OR", "title:alpha OR title:beta AND locked:no", {"one"}),
)


def _search(client, world, text):
    return client.get("/api/v2/experiments", params={"extended": text, "limit": 100}, headers=world.h("admin"))


@pytest.mark.parametrize("what,text,want", CASES, ids=[c[0] for c in CASES])
def test_a_grammar_form_shows_the_expected_records(client, world, recs, what, text, want):
    r = _search(client, world, text)
    assert r.status_code == 200, r.text
    got = {x["id"] for x in r.json()} & {recs["one"], recs["two"], recs["three"]}
    assert got == {recs[n] for n in want}, what


def test_elabid_and_id_filters(client, world, recs):
    for text in ("elabid:%s" % recs["elabid"], "id:%d" % recs["one"]):
        assert [x["id"] for x in _search(client, world, text).json()] == [recs["one"]]


@pytest.mark.parametrize("text", ["(water", "water)", "locked:perhaps", "rating:many", "date:not-a-date", 'extrafield:x'])
def test_a_search_that_cannot_be_read_answers_400(client, world, recs, text):
    assert _search(client, world, text).status_code == 400
