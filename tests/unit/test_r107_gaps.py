# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The recording gaps of #103 R107 that step 5.10 left open, each closed so that R107 (2) holds: every record an answer shows
is named in an entry saved before anything is sent, and if it can't be recorded nothing is sent.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import json

import pytest

from oap.audit import access

from test_acting_reads import ENTRIES, Sealed, sealed  # noqa: F401  (sealed is a fixture)
from test_access_recording import _fail, _kind, _named, _since
from test_charter_v11_gaps import _top


# ------------------------------------------------------------------------------------ (5) an export download asks again
def test_an_export_download_asks_again_whether_the_person_may_read_each_record(sealed, pool, world, cfg):
    from oap.worker import runner
    eid = sealed.reach.record("Shared for now", "alice", ENTRIES, 30, 30)
    r = sealed.client.post("/api/v2/exports", json={"format": "csv", "experiments": [eid]}, headers=world.h("bob"))
    assert r.status_code == 201, r.text
    runner.run(cfg, once=True)
    url = r.headers["location"].split("testserver", 1)[-1]
    top = _top(pool)
    assert sealed.client.get(url, params={"format": "binary"}, headers=world.h("bob")).status_code == 200
    assert len(_since(pool, top)) == 1
    sealed.reach.permit(ENTRIES, eid, 10, 10)            # the record is closed to everyone but its owner
    top = _top(pool)
    got = sealed.client.get(url, params={"format": "binary"}, headers=world.h("bob"))
    assert got.status_code in (403, 404) and b"Shared for now" not in got.content
    assert _since(pool, top) == []                      # a refused download is no access to a record


# ------------------------------------------------------------------------------------ (2) the structured query
QUERY = "/api/v2/oap/query"


def _mine(sealed, pool, n=3):
    """n records of team A that alice made, each with its own title, and the ids."""
    return [sealed.reach.record("Grouped %d" % i, "alice", ENTRIES, 30, 30) for i in range(n)]


def test_a_grouped_query_names_every_record_in_each_group_it_shows(sealed, pool, world):
    ids = _mine(sealed, pool)
    top = _top(pool)
    r = sealed.client.post(QUERY, json={"from": "entries", "group_by": ["team"], "aggregates": ["count"],
                                        "where": [{"field": "id", "op": ">=", "value": min(ids)}]}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["columns"] == ["team", "count"] and all(len(x) == 2 for x in body["rows"])     # the answer is as asked
    rows = _since(pool, top)
    assert all(x["detail"]["access"] == "search" for x in rows)
    named = {i for k, i in _named(rows)}
    assert set(ids) <= named and len(named) == sum(x[1] for x in body["rows"])


def test_a_total_with_no_grouping_names_the_records_it_adds_up(sealed, pool, world):
    ids = _mine(sealed, pool)
    top = _top(pool)
    r = sealed.client.post(QUERY, json={"from": "entries", "aggregates": ["count"],
                                        "where": [{"field": "id", "op": ">=", "value": min(ids)}]}, headers=world.h("alice"))
    assert r.status_code == 200 and r.json()["columns"] == ["count"]
    named = _named(_since(pool, top))
    assert {i for k, i in named} >= set(ids) and len(set(named)) == r.json()["rows"][0][0]


def test_a_group_that_the_page_cuts_off_is_not_named(sealed, pool, world):
    a, b, c = _mine(sealed, pool)
    top = _top(pool)
    r = sealed.client.post(QUERY, json={"from": "entries", "group_by": ["title"], "aggregates": ["count"],
                                        "where": [{"field": "id", "op": ">=", "value": a}], "order_by": [{"field": "title"}],
                                        "limit": 1}, headers=world.h("alice"))
    assert r.status_code == 200 and len(r.json()["rows"]) == 1 and r.json()["next"] is not None
    shown = r.json()["rows"][0]
    named = {i for k, i in _named(_since(pool, top))}
    assert len(named) == shown[1]
    assert (a in named) == (shown[0] == "Grouped 0")


def test_a_query_of_fifty_fields_without_the_id_names_its_records(sealed, pool, world):
    ids = _mine(sealed, pool)
    top = _top(pool)
    r = sealed.client.post(QUERY, json={"from": "entries", "select": ["title"] * 50,
                                        "where": [{"field": "id", "op": ">=", "value": min(ids)}]}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    assert "id" not in r.json()["columns"] and len(r.json()["columns"]) == 50
    named = [i for k, i in _named(_since(pool, top))]
    assert set(ids) <= set(named) and len(named) == len(r.json()["rows"])


def test_a_query_that_cant_be_recorded_sends_nothing_whether_it_groups_or_not(sealed, world, monkeypatch):
    _fail(monkeypatch)
    for body in ({"from": "entries", "aggregates": ["count"]}, {"from": "entries", "group_by": ["team"], "aggregates": ["count"]},
                 {"from": "entries", "select": ["title"] * 50}):
        r = sealed.client.post(QUERY, json=body, headers=world.h("alice"))
        assert r.status_code == 503 and "rows" not in r.json()


# ------------------------------------------------------------------------------------ (2) the area extra-fields answer
AREA = "/api/v2/oap/entries/extra-fields"


def test_the_area_extra_fields_answer_names_the_records_whose_values_and_counts_it_shows(sealed, pool, world):
    bare = sealed.reach.record("Has no extra fields", "alice", ENTRIES, 30, 30)
    for _ in range(2):                                   # the second answer is the kept one, and names the same records
        top = _top(pool)
        r = sealed.client.get(AREA, headers=world.h("alice"))
        assert r.status_code == 200, r.text
        names = [f["name"] for f in r.json()["fields"]]
        assert "Batch" in names
        rows = _since(pool, top)
        assert len(rows) == 1 and rows[0]["detail"]["access"] == "report"
        named = {i for k, i in _named(rows)}
        assert sealed.entry in named and bare not in named
        batch = next(f for f in r.json()["fields"] if f["name"] == "Batch")
        assert batch["records"] <= len(named)


def test_a_record_the_reader_cant_open_is_not_named_in_the_area_answer(sealed, pool, world):
    hidden = sealed.reach.record("Closed", "alice", ENTRIES, 10, 10)
    assert sealed.client.patch("%s/%d" % (ENTRIES, hidden), json={"metadata": json.dumps({"extra_fields": {"Secret": {"type": "text", "value": "x"}}})},
                               headers=world.h("alice")).status_code == 200
    top = _top(pool)
    r = sealed.client.get(AREA, headers=world.h("bob"))
    assert r.status_code == 200 and "Secret" not in [f["name"] for f in r.json()["fields"]]
    assert hidden not in {i for k, i in _named(_since(pool, top))}


def test_if_the_area_answer_cant_be_recorded_nothing_is_returned(sealed, world, monkeypatch):
    _fail(monkeypatch)
    r = sealed.client.get(AREA, headers=world.h("alice"))
    assert r.status_code == 503 and b"Batch" not in r.content


# ------------------------------------------------------------------------------------ (2) lists name the linked records
def _linked(client, world, pool, title):
    from test_r117_private_links import _experiment
    from test_charter_v11_gaps import _id
    mine = _id(client.post("/api/v2/items", json={"title": title}, headers=world.h("alice")))
    return _experiment(client, world, pool, mine), mine


def _named_by_last(pool, top):
    from test_r117_private_links import _entries_since
    rows = _entries_since(pool, top)
    return rows, {tuple(x) for r in rows for x in r["detail"]["records"]}


def test_a_list_with_full_names_the_linked_records_whose_values_it_shows_and_a_plain_list_does_not(client, world, pool):
    rid, mine = _linked(client, world, pool, "Linked for a list")
    top = _top(pool)
    r = client.get("/api/v2/experiments", params={"full": 1, "limit": 200}, headers=world.h("alice"))
    assert r.status_code == 200 and rid in [x["id"] for x in r.json()]
    rows, named = _named_by_last(pool, top)
    assert (1, rid) in named and (2, mine) in named
    top = _top(pool)
    assert client.get("/api/v2/experiments", params={"limit": 200}, headers=world.h("alice")).status_code == 200
    rows, named = _named_by_last(pool, top)
    assert (1, rid) in named and (2, mine) not in named


def test_a_search_names_the_linked_records_whose_values_it_shows(client, world, pool):
    rid, mine = _linked(client, world, pool, "Linked for a search")
    top = _top(pool)
    r = client.get("/api/v2/experiments", params={"q": "R117 test"}, headers=world.h("alice"))
    assert r.status_code == 200 and rid in [x["id"] for x in r.json()]
    rows, named = _named_by_last(pool, top)
    assert (2, mine) in named and rows[0]["detail"]["access"] == "search"


def test_a_long_list_names_the_linked_records_in_entries_that_are_all_saved_first(client, world, pool, monkeypatch):
    rid, mine = _linked(client, world, pool, "Linked for a long list")
    monkeypatch.setattr(access, "MOST_PER_ENTRY", 2)
    top = _top(pool)
    r = client.get("/api/v2/experiments", params={"full": 1, "limit": 200}, headers=world.h("alice"))
    assert r.status_code == 200 and len(r.json()) > 2
    rows, named = _named_by_last(pool, top)
    assert len(rows) > 1 and (2, mine) in named and {(1, x["id"]) for x in r.json()} <= named


def test_a_query_that_shows_an_extra_field_names_the_linked_record_too(client, world, pool):
    rid, mine = _linked(client, world, pool, "Linked for a query")
    top = _top(pool)
    r = client.post("/api/v2/oap/query", json={"from": "entries", "select": ["title", "meta:Strength"],
                                               "where": [{"field": "id", "op": "=", "value": rid}]}, headers=world.h("alice"))
    assert r.status_code == 200 and len(r.json()["rows"]) == 1, r.text
    rows, named = _named_by_last(pool, top)
    assert (1, rid) in named and (2, mine) in named
    top = _top(pool)
    assert client.post("/api/v2/oap/query", json={"from": "entries", "select": ["title"], "where": [{"field": "id", "op": "=", "value": rid}]},
                       headers=world.h("alice")).status_code == 200
    rows, named = _named_by_last(pool, top)
    assert (2, mine) not in named
