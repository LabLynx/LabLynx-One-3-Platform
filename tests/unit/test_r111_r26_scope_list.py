# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - reads the Platform's own catalog and promise list, whose paths keep the Compatibility API's names
"""The Platform's release scope is its own list, and no release step needs a function of another product (#103 R26 and
the Platform's half of its replacement; John Jones, Home task 1207, question 556, option A).

The frozen list is docs/oap-1x-promise.json: every function name the Platform offers. The replacement of the parity check
proves, from that list and the catalog alone:
(1) every name on the list maps to a function of the Platform: a live catalog entry the app serves, with the same method
    and path; or carries a recorded decision that it isn't carried (withdrawn, or held out of the release) with its reason;
(2) no catalog entry is missing from the list, and none is listed that the catalog lacks;
(3) the release has no parity step: the release check, the map and the tools name no requirement that a function be present
    because another product has it, no entry of the release is left out for a missing function, and no function is
    judged missing by comparison.
(The part of R26 that lives in the Projects module, a required '3.x line' on every specification, is a test of the
workspace's Projects module and not of this repository.) Nothing here reads any other product. No database."""
import json
import os
import re
import subprocess

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _json(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="module")
def lists():
    return _json("docs", "oap-1x-promise.json")["routes"], _json("docs", "design", "endpoints.json")


def unmapped(listed, catalog):
    """Names on the list that map to no function and carry no decision, and the two lists' differences."""
    live = {e["id"]: e for e in catalog if not e.get("withdrawn")}
    problems = []
    for r in listed:
        e = live.get(r["id"])
        if r["covered"]:
            if e is None or (e["method"], e["path"]) != (r["method"], r["path"]):
                problems.append("%s %s %s maps to no live function" % (r["id"], r["method"], r["path"]))
        elif not str(r.get("reason") or "").strip():
            problems.append("%s is not carried and records no decision" % r["id"])
    ids = [r["id"] for r in listed]
    problems += ["%s is listed twice" % i for i in set(ids) if ids.count(i) > 1]
    problems += ["%s is a function of the catalog and is not on the list" % e["id"] for e in catalog if e["id"] not in ids]
    problems += ["%s is on the list and not in the catalog" % i for i in ids if i not in {e["id"] for e in catalog}]
    return problems


def test_every_name_on_the_list_is_a_function_of_the_platform_or_a_recorded_decision_not_to_carry_it(lists):
    listed, catalog = lists
    assert len(listed) >= 200 and sum(1 for r in listed if r["covered"]) >= 200
    assert unmapped(listed, catalog) == []


def test_every_function_the_app_serves_is_on_the_list():
    import sys
    sys.path.insert(0, os.path.join(REPO, "tools"))
    import oap_api_reference as R
    from oap import apidocs
    listed = _json("docs", "oap-1x-promise.json")["routes"]
    covered = listed                       # a route held out of the release is still on the list, with its reason
    served = [(m, p, rx) for m, p, rx, *_ in apidocs.served(R.make_app()) if (m, p) not in R.HIDDEN | R.SELF
              and not p.startswith("/api/v2/occ")]
    missing = [(m, p) for m, p, rx in served if not any(r["method"] == m and apidocs.fits(r["path"], p, rx) for r in covered)]
    assert missing == [], missing


def test_a_name_with_no_function_and_a_list_that_loses_or_adds_a_function_are_found(lists):
    listed, catalog = lists
    cut = [r for r in listed if r["id"] != "REC-01"]
    assert unmapped(cut, catalog) == ["REC-01 is a function of the catalog and is not on the list"]
    ghost = listed + [dict(listed[0], id="ZZZ-01", path="/api/v2/nothing")]
    assert len(unmapped(ghost, catalog)) == 2        # it maps to no function and the catalog lacks it
    silent = [dict(r, reason="") if not r["covered"] else r for r in listed]
    assert any("records no decision" in p for p in unmapped(silent, catalog))


def test_no_release_step_requires_a_function_because_another_product_has_it():
    rmap = _json("build", "oap-1.0.0-requirements.json")
    assert rmap["left_out"] == {}                                # no requirement is dropped for a function that is missing
    blob = json.dumps({req: spec.get("checks") for req, spec in rmap["in_release"].items()}).lower()
    assert "parity" not in blob     # no release check is named for a comparison of functions
    files = subprocess.run(["git", "-C", REPO, "ls-files", "tools", "build"], capture_output=True, text=True,
                           check=True).stdout.split()
    assert not [f for f in files if re.search(r"parity|missing[-_]function", os.path.basename(f), re.I)]
    with open(os.path.join(REPO, "tools", "release", "oap_release_check.py"), encoding="utf-8") as fh:
        text = fh.read()
    body = text.split("def check(", 1)[1]
    assert "parity" not in body.lower() and "lacks" not in body.lower()
