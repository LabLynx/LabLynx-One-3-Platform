# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives record, people and compound lists through the Compatibility API (Charter Article 8), whose paths and parameters keep the earlier product's names
"""A mistyped list never quietly reads as another list: an approved divergence from 2.x.

On 2.x an unknown order or sort, a limit that is not a number and a limit over 10,000 fall back to the default without
saying so. The platform answers 400 to each, and to a limit below -1, and the refused read changes nothing.

limit=-1 asks for everything: it answers what limit=10000 answers,
everything up to 10,000 rows, the most one list answers, and a larger list comes back cut at 10,000. 2.x answers its
default 15 rows. 0, 10,000 and an offset beside a limit still read as before (test_small_rows.py)."""
import pytest

from oap.people import service as people
from oap.records import service as records

RECORD_LISTS = ("/api/v2/experiments", "/api/v2/items", "/api/v2/experiments_templates", "/api/v2/items_types")
OTHER_LISTS = ("/api/v2/users", "/api/v2/compounds", "/api/v2/extra_fields_keys")
REFUSED = ({"order": "nonsense"}, {"sort": "nonsense"}, {"limit": "abc"}, {"limit": "-2"}, {"limit": "10001"},
           {"limit": "1.5"})


@pytest.fixture(scope="module")
def own(cfg, world):
    """A server of its own that answers a fault as the API would, so a 500 shows as a 500. One for the whole file:
    each server holds its own database connections, and one per test ran the database out of them."""
    from fastapi.testclient import TestClient
    from oap.main import create_app
    with TestClient(create_app(cfg), raise_server_exceptions=False) as c:
        yield c


def _counts(pool):
    with pool.tx(readonly=True) as tx:
        # a read changes nothing; it is recorded (#103 R107), so the reads' own entries are not counted as a change
        return tx.one("SELECT (SELECT count(*) FROM oap.records) AS records, "
                      "(SELECT count(*) FROM oap.audit_events WHERE category NOT LIKE 'read.%') AS events, "
                      "(SELECT max(modified_at) FROM oap.records) AS changed")


@pytest.mark.parametrize("path", RECORD_LISTS)
@pytest.mark.parametrize("params", REFUSED, ids=lambda p: "%s=%s" % next(iter(p.items())))
def test_a_record_list_with_a_bad_parameter_answers_400_and_changes_nothing(own, world, pool, path, params):
    before = _counts(pool)
    r = own.get(path, params=params, headers=world.h("alice"))
    assert r.status_code == 400, r.text
    assert next(iter(params)) in r.json()["message"]
    assert _counts(pool) == before


@pytest.mark.parametrize("path", OTHER_LISTS)
@pytest.mark.parametrize("params", [p for p in REFUSED if "limit" in p], ids=lambda p: "%s=%s" % next(iter(p.items())))
def test_another_list_with_a_bad_limit_answers_400_not_500(own, world, pool, path, params):
    before = _counts(pool)
    r = own.get(path, params=params, headers=world.h("alice"))
    assert r.status_code == 400, r.text
    assert _counts(pool) == before


@pytest.mark.parametrize("path", ("/api/v2/users", "/api/v2/compounds"))
def test_a_negative_offset_answers_400_not_500(own, world, path):
    assert own.get(path, params={"limit": 5, "offset": -1}, headers=world.h("alice")).status_code == 400


@pytest.mark.parametrize("path", RECORD_LISTS + OTHER_LISTS)
@pytest.mark.parametrize("limit", ("0", "1", "10000"))
def test_the_edges_of_the_range_still_read(own, world, path, limit):
    r = own.get(path, params={"limit": limit}, headers=world.h("alice"))
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("order", ("id", "date", "title", "lastchange", "category", "status", "rating", "customid", "user"))
@pytest.mark.parametrize("sort", ("asc", "desc", "ASC"))
def test_every_order_and_sort_2x_names_still_reads(own, world, order, sort):
    r = own.get("/api/v2/experiments", params={"order": order, "sort": sort, "limit": 5}, headers=world.h("alice"))
    assert r.status_code == 200, r.text


def _rows(r):
    assert r.status_code == 200, r.text
    body = r.json()
    return body if isinstance(body, list) else list(body.values())


@pytest.fixture(scope="module")
def sixteen(own, world):
    """More records than 2.x's default 15, so a list that answered the default would show it."""
    h = world.h("alice")
    for n in range(16):
        assert own.post("/api/v2/experiments", json={"title": "limit minus one %d" % n}, headers=h).status_code == 201
    return 16


def test_limit_minus_one_answers_more_than_2x_default_of_15(own, world, sixteen):
    r = own.get("/api/v2/experiments", params={"limit": "-1"}, headers=world.h("alice"))
    assert len(_rows(r)) > 15


@pytest.mark.parametrize("path", RECORD_LISTS + OTHER_LISTS)
def test_limit_minus_one_answers_what_the_most_one_list_answers(own, world, pool, sixteen, path):
    """-1 reads as 10,000, the most one list answers, and the read changes nothing."""
    h = world.h("alice")
    before = _counts(pool)
    everything = own.get(path, params={"limit": "-1"}, headers=h)
    assert everything.status_code == 200, everything.text
    assert everything.json() == own.get(path, params={"limit": str(records.MOST_ROWS)}, headers=h).json()
    assert _counts(pool) == before


@pytest.mark.parametrize("path", ("/api/v2/experiments", "/api/v2/users"))
def test_a_list_larger_than_the_most_one_list_answers_comes_back_cut_there(own, world, sixteen, monkeypatch, path):
    """The cut without 10,000 real rows: the most one list answers is lowered to 2, and a list holding more comes back
    with exactly 2, the first 2 of the whole list, where a limit over the most is still refused."""
    h = world.h("alice")
    whole = _rows(own.get(path, params={"limit": "100"}, headers=h))
    assert len(whole) > 2, whole
    monkeypatch.setattr(records, "MOST_ROWS", 2)
    monkeypatch.setattr(people, "MOST_ROWS", 2)
    cut = _rows(own.get(path, params={"limit": "-1"}, headers=h))
    assert cut == whole[:2]
    assert own.get(path, params={"limit": "3"}, headers=h).status_code == 400
