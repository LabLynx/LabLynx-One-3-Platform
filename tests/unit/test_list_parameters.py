# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives record, people and compound lists through the Compatibility API (Charter Article 8), whose paths and parameters are eLabFTW's names
"""A mistyped list never quietly reads as another list: an approved divergence from 2.x.

On 2.x an unknown order or sort, a limit that is not a number and a limit over 10,000 fall back to the default without
saying so. The platform answers 400 to each, and to a limit below -1, and the refused read changes nothing.

limit=-1 is left out on purpose: what it answers is an open question, not yet decided. 0, 10,000 and an offset
beside a limit still read as before (test_small_rows.py)."""
import pytest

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
        return tx.one("SELECT (SELECT count(*) FROM oap.records) AS records, (SELECT count(*) FROM oap.audit_events) AS events, "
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
