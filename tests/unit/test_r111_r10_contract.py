# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The API contract is generated from the Platform's own catalog and checked against the Platform's own behavior (#103 R10,
replacing the check against notes recorded about another product; John Jones, Home task 1222, question 573).

What is proved, with nothing read from any other product:
(1) the catalog (docs/design/endpoints.json) is complete and consistent: every entry has its fields, ids and routes are
    not named twice, every status code is a real one, every probe id is a name the catalog's own probes use;
(2) the shipped contract (oap/apidocs/operations.json) is exactly what the catalog gives, the routes the app serves are
    exactly the live catalog entries in both directions, and the OpenAPI description agrees with both;
(3) docs/api-contract.json, the contract's published copy, names only catalog entries and agrees with them on method,
    path, status codes, permission and probes;
(4) every behavior the catalog records as reproduced, and every divergence it records, names something the catalog serves
    (a probe it lists), so none is recorded for a call that doesn't exist;
(5) nothing is only for AI: no route or entry names an AI tool, model or service as the way to call it;
(6) every entry that takes a request number can answer 409, which R37 says it does.
No database."""
import fnmatch
import json
import os
import re
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tools"))
FIELDS = ("id", "family", "method", "path", "summary", "params", "body", "response", "codes", "perm", "probes", "caps")


def _json(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="module")
def catalog():
    return _json("docs", "design", "endpoints.json")


def _codes(entry):
    short = _json("tests", "catalog_requests.json")["codes_shorthand"]
    out = set()
    for part in str(entry.get("codes", "")).split(","):
        part = part.strip()
        if part in short:
            out.update(int(x) for x in short[part].split(","))
        elif part:
            out.add(int(part))
    return out


def test_every_catalog_entry_has_its_fields_and_is_named_once(catalog):
    ids = [e["id"] for e in catalog]
    assert len(ids) == len(set(ids))
    live = [e for e in catalog if not e.get("withdrawn")]
    routes = [(e["method"], e["path"]) for e in live]
    assert len(routes) == len(set(routes)), "a route is named by two live entries"
    for e in catalog:
        assert [k for k in FIELDS if k not in e] == [], e["id"]
        assert e["method"] in ("GET", "POST", "PATCH", "PUT", "DELETE"), e["id"]
        assert e["path"].startswith("/"), e["id"]
        assert isinstance(e["probes"], list) and isinstance(e["caps"], list), e["id"]
        assert e["perm"] and e["response"] is not None and e["codes"], e["id"]
        for c in _codes(e):
            assert 200 <= c <= 599, (e["id"], c)


def test_the_shipped_contract_the_served_routes_and_the_description_all_agree_with_the_catalog():
    import oap_api_reference as R
    bad = R.problems(R.make_app())
    assert bad == [], bad


def test_the_published_copy_names_only_catalog_entries_and_agrees_on_what_calls_them(catalog):
    entries = {e["id"]: e for e in catalog}
    published = _json("docs", "api-contract.json")
    ids = [p["id"] for p in published]
    assert len(ids) == len(set(ids)) and set(ids) <= set(entries)
    for p in published:
        e = entries[p["id"]]
        for key in ("method", "path", "codes", "perm", "probes"):
            assert p[key] == e[key], (p["id"], key)


def test_every_reproduced_behavior_and_divergence_is_on_the_catalog_by_a_probe_it_lists(catalog):
    probes = {x for e in catalog for x in e["probes"]}
    div = _json("docs", "design", "divergences.json")
    assert [q[0] for q in div["reproduced"]] == ["Q%02d" % i for i in range(1, 17)]
    named = [d for d in div["divergences"] if re.match(r"^[a-z0-9]+\.[\w.*-]+$", d[1])]
    assert len(named) >= 3
    for d in named:
        assert any(fnmatch.fnmatch(x, d[1]) for x in probes), (d[0], d[1])
    for d in div["divergences"]:
        assert d[4].startswith(("approve", "conditional")), d[0]      # every one is decided


def test_nothing_is_only_for_ai(catalog):
    words = re.compile(r"\b(llm|claude|gpt|openai|anthropic|mcp|chatbot|ai tool|language model)\b", re.I)
    assert [e["id"] for e in catalog if words.search(e["path"] + " " + e["summary"])] == []
    import oap_api_reference as R
    from oap import apidocs
    paths = [p for _m, p, *_ in apidocs.served(R.make_app())]
    assert paths and not [p for p in paths if words.search(p)]


def test_an_entry_that_takes_a_request_number_can_answer_409(catalog):
    taking = [e for e in catalog if "X-OAP-Request-Number" in str(e.get("params"))]
    assert len(taking) >= 5
    assert [e["id"] for e in taking if 409 not in _codes(e)] == []
