# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The three lists of the API agree (#103 R10, R11): the routes the Platform serves, the design catalog
(docs/design/endpoints.json) and the published contract (docs/api-contract.json).

Every served route has a live catalog entry with its method and path, and every live catalog entry is served. Every
catalog entry is in the published contract under the same number, with the same method, path and every other field
the contract carries, and the contract names nothing the catalog lacks. A served route kept out of the catalog
(tools/oap_api_reference.py NOT_IN_CATALOG) or a catalog entry kept out of the contract (UNPUBLISHED) is read from an
explicit list with its reason; nothing is skipped silently. The planted faults below show each disagreement is caught.
No database."""
import copy
import json
import os
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tools"))
import oap_api_reference as R  # noqa: E402
from oap import apidocs  # noqa: E402


def _json(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="module")
def three():
    return apidocs.served(R.make_app()), _json("docs", "design", "endpoints.json"), _json("docs", "api-contract.json")


def test_the_served_routes_the_catalog_and_the_published_contract_agree(three):
    routes, catalog, published = three
    assert R.agreement(routes, catalog, published) == []


def test_the_published_contract_is_exactly_what_the_catalog_gives(three):
    _routes, catalog, published = three
    assert published == R.contract(catalog)
    with open(R.CONTRACT, encoding="utf-8") as fh:
        assert fh.read() == R.text_of(R.contract(catalog))


def test_everything_left_out_is_listed_with_a_reason(three):
    routes, catalog, _published = three
    served = {(m, p) for m, p, *_ in routes}
    for key, why in R.NOT_IN_CATALOG.items():
        assert str(why).strip() and key in served, key           # a reason, and it names a route really served
    ids = {e["id"] for e in catalog}
    for i, why in R.UNPUBLISHED.items():
        assert str(why).strip() and i in ids, i


# ---------------------------------------------------------------------------------------- planted faults
def _entry(published, i):
    return next(p for p in published if p["id"] == i)


def test_planted_an_entry_missing_from_the_contract_is_found(three):
    routes, catalog, published = three
    cut = [p for p in published if p["id"] != "X-95"]
    assert any("X-95 GET /api/v2/oap/drafts is in the catalog and missing" in b for b in R.agreement(routes, catalog, cut))


@pytest.mark.parametrize("key,value", [("method", "POST"), ("path", "/api/v2/oap/draft-list"), ("codes", "200")])
def test_planted_a_contract_entry_that_differs_from_the_catalog_is_found(three, key, value):
    routes, catalog, published = three
    bad = copy.deepcopy(published)
    _entry(bad, "X-95")[key] = value
    assert "X-95: docs/api-contract.json's %s is not the catalog's" % key in R.agreement(routes, catalog, bad)


def test_planted_a_renumbered_contract_entry_is_found(three):
    routes, catalog, published = three
    bad = copy.deepcopy(published)
    _entry(bad, "X-95")["id"] = "X-950"
    out = R.agreement(routes, catalog, bad)
    assert "X-950 is in docs/api-contract.json and not in the catalog" in out
    assert any(b.startswith("X-95 GET /api/v2/oap/drafts is in the catalog and missing") for b in out)


def test_planted_a_contract_entry_named_twice_is_found(three):
    routes, catalog, published = three
    assert "X-95 is named twice in docs/api-contract.json" in R.agreement(routes, catalog,
                                                                          published + [_entry(published, "X-95")])


def test_planted_a_served_route_outside_the_catalog_is_found(three):
    routes, catalog, published = three
    ghost = ("GET", "/api/v2/oap/ghost", None, None, True)
    assert "GET /api/v2/oap/ghost is served and not in the catalog" in R.agreement(routes + [ghost], catalog, published)


def test_planted_a_catalog_entry_not_served_or_served_under_another_method_is_found(three):
    routes, catalog, published = three
    cut = [r for r in routes if not (r[0] == "GET" and r[1] == "/api/v2/oap/drafts")]
    assert "X-95 GET /api/v2/oap/drafts is in the catalog and not served" in R.agreement(cut, catalog, published)
    moved = cut + [("POST", "/api/v2/oap/drafts") + tuple(next(r for r in routes if r[1] == "/api/v2/oap/drafts")[2:])]
    out = R.agreement(moved, catalog, published)
    assert "POST /api/v2/oap/drafts is served and not in the catalog" in out
    assert "X-95 GET /api/v2/oap/drafts is in the catalog and not served" in out


def test_planted_a_catalog_entry_whose_path_or_number_changes_is_found(three):
    routes, catalog, published = three
    bad = copy.deepcopy(catalog)
    next(e for e in bad if e["id"] == "X-95")["path"] = "/api/v2/oap/draft-list"
    out = R.agreement(routes, bad, published)
    assert "X-95 GET /api/v2/oap/draft-list is in the catalog and not served" in out
    assert "GET /api/v2/oap/drafts is served and not in the catalog" in out
    assert "X-95: docs/api-contract.json's path is not the catalog's" in out
    bad = copy.deepcopy(catalog)
    next(e for e in bad if e["id"] == "X-95")["id"] = "X-96"
    out = R.agreement(routes, bad, published)
    assert any(b.startswith("X-96 GET /api/v2/oap/drafts is in the catalog and missing") for b in out)
    assert "X-95 is in docs/api-contract.json and not in the catalog" in out


def test_planted_an_unpublished_entry_without_a_reason_or_still_published_is_found(three, monkeypatch):
    routes, catalog, published = three
    monkeypatch.setattr(R, "UNPUBLISHED", {"X-95": ""})
    out = R.agreement(routes, catalog, published)
    assert "X-95 is listed as unpublished with no reason" in out
    assert "X-95 is listed as unpublished and is in docs/api-contract.json" in out
    monkeypatch.setattr(R, "UNPUBLISHED", {"X-95": "an internal route"})
    assert R.agreement(routes, catalog, [p for p in published if p["id"] != "X-95"]) == []


def test_planted_a_route_left_out_of_the_catalog_without_a_reason_is_found(three, monkeypatch):
    routes, catalog, published = three
    monkeypatch.setattr(R, "NOT_IN_CATALOG", {**R.NOT_IN_CATALOG, ("GET", "/healthz"): " "})
    assert "GET /healthz is left out of the catalog with no reason" in R.agreement(routes, catalog, published)
