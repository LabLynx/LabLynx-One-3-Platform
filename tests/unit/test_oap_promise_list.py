# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The 1.x promise list (#103 R91 (3), R10): tools/oap_promise_list.py."""
import hashlib
import importlib.util
import json
import os

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
_spec = importlib.util.spec_from_file_location("oap_promise_list", os.path.join(REPO, "tools", "oap_promise_list.py"))
P = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P)


@pytest.fixture(scope="module")
def built():
    return P.build()


def test_every_catalog_route_is_listed_with_its_inputs_and_answers(built):
    doc, _problems = built
    with open(P.CATALOG, encoding="utf-8") as fh:
        catalog = json.load(fh)
    assert [e["id"] for e in doc["routes"]] == [e["id"] for e in catalog]
    for e, c in zip(doc["routes"], catalog):
        assert (e["method"], e["path"], e["params"], e["response"]) == (c["method"], c["path"], c.get("params", ""),
                                                                         c.get("response", ""))
        assert e["covered"] is True or e["reason"]


def test_routes_held_out_of_the_release_are_not_covered_and_say_why(built):
    doc, _problems = built
    held = {e["id"]: e for e in doc["routes"] if not e["covered"] and "#123" in (e["reason"] or "")}
    assert set(held) == {"X-%d" % n for n in range(32, 41)}
    assert all("#123" in e["reason"] for e in held.values())


def test_names_with_an_end_date_are_listed_and_never_covered(built):
    doc, _problems = built
    names = {n["name"] for n in doc["end_dated_names"]}
    assert "/api/v2/occ/..." in names and "occ_session" in names
    assert all(n["ends"] == "2027-01-28" for n in doc["end_dated_names"])
    bad = json.loads(json.dumps(doc))
    bad["routes"].append({"id": "Z-1", "method": "GET", "path": "/api/v2/occ/teams", "covered": True, "reason": None})
    assert any("Z-1 is covered and has an end date" in r for r in P.release_refusals(bad, "/nonexistent", "/nonexistent"))


def test_a_difference_between_the_catalog_and_the_api_is_found(built, monkeypatch):
    real = P._routes
    served = real()
    gone = next(r for r in served if r[1] == "/api/v2/oap/audit/verify")
    monkeypatch.setattr(P, "_routes", lambda: (served - {gone}) | {("GET", "/api/v2/oap/not-in-the-catalog", None)})
    _doc, problems = P.build()
    assert any("X-03" in p and "not served" in p for p in problems)
    assert any("/api/v2/oap/not-in-the-catalog" in p for p in problems)


def test_the_catalog_and_the_running_api_agree(built):
    _doc, problems = built
    assert problems == []


def test_withdrawn_routes_are_never_covered_and_must_not_be_served(built, monkeypatch):
    doc, _problems = built
    withdrawn = {e["id"]: e for e in doc["routes"] if e["reason"] and e["reason"].startswith("Withdrawn")}
    assert set(withdrawn) == {"X-17", "X-18", "X-19"} and not any(e["covered"] for e in withdrawn.values())
    served = P._routes()
    monkeypatch.setattr(P, "_routes", lambda: served | {("GET", "/api/v2/oap/sync", None)})
    _doc, problems = P.build()
    assert any("X-17" in p and "withdrawn and still served" in p for p in problems)


def test_the_release_is_refused_without_john_jones_s_recorded_approval_of_exactly_this_list(built, tmp_path):
    doc, _problems = built
    promise = tmp_path / "promise.json"
    promise.write_text(P.text_of(doc))
    approval = tmp_path / "approval.json"
    refused = P.release_refusals(doc, str(approval), str(promise))
    assert any("no recorded approval" in r for r in refused)
    approval.write_text(json.dumps({"approved_by": "Someone Else", "approved_at": "2026-12-02",
                                    "sha256": hashlib.sha256(promise.read_bytes()).hexdigest()}))
    assert any("not John Jones's approval" in r for r in P.release_refusals(doc, str(approval), str(promise)))
    approval.write_text(json.dumps({"approved_by": "John Jones", "approved_at": "2026-12-02", "sha256": "0" * 64}))
    assert any("not John Jones's approval" in r for r in P.release_refusals(doc, str(approval), str(promise)))
    approval.write_text(json.dumps({"approved_by": "John Jones", "approved_at": "2026-12-02",
                                    "sha256": hashlib.sha256(promise.read_bytes()).hexdigest()}))
    assert P.release_refusals(doc, str(approval), str(promise)) == []     # every listed change is built (D.4103)
    # The approval alone isn't enough: a listed change that isn't built still refuses the release.
    import copy
    unbuilt = copy.deepcopy(doc)
    unbuilt["listed_changes"][0]["built"] = False
    promise.write_text(P.text_of(unbuilt))
    approval.write_text(json.dumps({"approved_by": "John Jones", "approved_at": "2026-12-02",
                                    "sha256": hashlib.sha256(promise.read_bytes()).hexdigest()}))
    left = P.release_refusals(unbuilt, str(approval), str(promise))
    assert left and all(r.startswith("listed change not built") for r in left)


def test_the_committed_list_is_what_the_catalog_and_api_give_now(built):
    doc, _problems = built
    with open(P.OUT, encoding="utf-8") as fh:
        assert fh.read() == P.text_of(doc), "run tools/oap_promise_list.py --write"
