# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads this repository's catalog, promise list and release map; no database, network or server)
# oap-vocabulary: compatibility-api - reads the promise list and catalog, whose paths keep the Compatibility API's names
"""A20 for 3 alone (#103 R111, R26, R3; John Jones, Home task 1207, question 556, option A): the release's scope is the
Platform's own function list, and no release step of 3 requires a function because it is missing from 3 or needs a decision on
each missing one.

The frozen function list is docs/oap-1x-promise.json. From it, the catalog (docs/design/endpoints.json), the running
platform's route table and the release map alone, this file proves:
* every name on the list is a live catalog function the platform serves, or a function that carries its own recorded
  decision not to carry it (withdrawn or held out of the release, with the reason), so nothing is "missing" without a decision
  already written; the list and the catalog name the same functions, each once;
* the release asks for no decision per missing function: the release map leaves nothing out, names no check that judges
  functions by a comparison, and the release check has no step that asks whether a function is there because something
  else has it.
(The clause about the Projects module, a required '3.x line' on every specification, is the workspace's and is tested there.)
Nothing here is read from, or compared with, any other system."""
import json
import os
import re

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _json(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return json.load(fh)


def problems_of(listed, catalog):
    out, ids = [], [r["id"] for r in listed]
    live = {e["id"]: e for e in catalog if not e.get("withdrawn")}
    for r in listed:
        if r["covered"]:
            e = live.get(r["id"])
            if e is None or (e["method"], e["path"]) != (r["method"], r["path"]):
                out.append("%s is on the list as carried and is no live function" % r["id"])
        elif not str(r.get("reason") or "").strip():
            out.append("%s is not carried and no decision says why" % r["id"])
    out += ["%s is listed %d times" % (i, ids.count(i)) for i in sorted(set(ids)) if ids.count(i) > 1]
    out += ["%s is a catalog function and is not on the list" % e["id"] for e in catalog if e["id"] not in ids]
    out += ["%s is listed and the catalog lacks it" % i for i in ids if i not in {e["id"] for e in catalog}]
    return out


@pytest.fixture(scope="module")
def lists():
    return _json("docs", "oap-1x-promise.json")["routes"], _json("docs", "design", "endpoints.json")


def test_every_name_on_the_list_is_a_live_function_or_carries_its_own_decision(lists):
    listed, catalog = lists
    assert len(listed) == len(catalog) >= 200
    assert problems_of(listed, catalog) == []


def test_the_list_is_what_the_running_platform_serves():
    import importlib.util
    spec = importlib.util.spec_from_file_location("oap_promise_list", os.path.join(REPO, "tools", "oap_promise_list.py"))
    P = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(P)
    doc, found = P.build()
    assert found == []
    assert doc["routes"] == _json("docs", "oap-1x-promise.json")["routes"]


def test_the_release_asks_for_no_decision_per_missing_function():
    rmap = _json("build", "oap-1.0.0-requirements.json")
    assert rmap["left_out"] == {}                         # no requirement is dropped because a function is missing
    for req, spec in rmap["in_release"].items():
        for check in (spec.get("checks") or []) + (spec.get("partial") or []):
            assert not re.search(r"parity|missing[_-]function", check, re.I), (req, check)
    with open(os.path.join(REPO, "tools", "release", "oap_release_check.py"), encoding="utf-8") as fh:
        steps = fh.read().split("def check(", 1)[1].lower()
    assert "parity" not in steps and "lacks" not in steps and "missing function" not in steps


# ------------------------------------------------------------------------------------------ planted faults
def test_planted_a_function_with_no_decision_or_a_list_out_of_step_with_the_catalog_is_found(lists):
    listed, catalog = lists
    assert problems_of(listed, catalog) == []
    assert problems_of([r for r in listed if r["id"] != "REC-01"], catalog) == [
        "REC-01 is a catalog function and is not on the list"]
    assert problems_of(listed + [dict(listed[0], id="ZZ-01")], catalog)
    assert problems_of(listed + [dict(listed[0])], catalog)                                    # listed twice
    held = [dict(r, covered=False, reason="") if r["id"] == "REC-01" else r for r in listed]
    assert problems_of(held, catalog) == ["REC-01 is not carried and no decision says why"]
    moved = [dict(r, path="/api/v2/elsewhere") if r["id"] == "REC-01" else r for r in listed]
    assert problems_of(moved, catalog)
