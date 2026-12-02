# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabLynx OAP 1.0.0's release check (#103 R91 (2)): tools/release/oap_release_check.py."""
import importlib.util
import json
import os
import re

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_spec = importlib.util.spec_from_file_location("oap_release_check", os.path.join(REPO, "tools", "release", "oap_release_check.py"))
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)

MAP = {"version": "1.0.0", "setups": ["hosted", "own-server"],
       "in_release": {"R86": {"checks": ["tests/unit/test_a.py::test_one", "tests/unit/test_a.py::test_p"]},
                      "R87": {"checks": ["tests/unit/test_b.py::"]}},
       "left_out": {}}


def junit(path, cases):
    body = "".join('<testcase classname="%s" name="%s">%s</testcase>' % (c, n, {"passed": "", "failed": "<failure/>",
                   "skipped": "<skipped/>", "error": "<error/>"}[o]) for (c, n), o in cases.items())
    path.write_text('<?xml version="1.0"?><testsuites><testsuite>%s</testsuite></testsuites>' % body)
    return str(path)


GOOD = {("tests.unit.test_a", "test_one"): "passed", ("tests.unit.test_a", "test_p[x]"): "passed",
        ("tests.unit.test_a", "test_p[y]"): "passed", ("tests.unit.test_b", "test_any"): "passed"}


def _files(tmp_path, hosted=GOOD, own=GOOD, rmap=MAP, cases=("PLT-1", "PLT-2"), result=None, evidence=None):
    m = tmp_path / "map.json"
    m.write_text(json.dumps(rmap))
    runs = {}
    if hosted is not None:
        runs["hosted"] = junit(tmp_path / "h.xml", hosted)
    if own is not None:
        runs["own-server"] = junit(tmp_path / "o.xml", own)
    cp = tmp_path / "cases.json"
    cp.write_text(json.dumps({"platform": {"cases": [{"id": c} for c in cases]}}))
    rp = tmp_path / "result.json"
    rp.write_text(json.dumps(result if result is not None else {"version": "1.0.0", "cases": {c: "pass" for c in cases}}))
    ep = tmp_path / "evidence.json"
    ep.write_text(json.dumps(evidence if evidence is not None else
                             {"release": "1.0.0", "conditions": [{"item": "10.6 (2)", "evidence": "security-tests/1.0.0"}]}))
    return dict(version="1.0.0", run_files=runs, cases_path=str(cp), result_path=str(rp), evidence_path=str(ep),
                map_path=str(m), promise=False)


def test_everything_passing_on_both_setups_passes(tmp_path):
    assert C.check(**_files(tmp_path)) == []


@pytest.mark.parametrize("outcome", ["failed", "skipped", "error"])
def test_a_check_that_did_not_pass_on_one_setup_refuses_and_names_it(tmp_path, outcome):
    own = dict(GOOD)
    own[("tests.unit.test_a", "test_p[y]")] = outcome
    out = C.check(**_files(tmp_path, own=own))
    assert out == ["R86: tests/unit/test_a.py::test_p[y] %s on the own-server setup" % outcome]


def test_a_check_that_never_ran_and_a_missing_setup_refuse(tmp_path):
    hosted = {k: v for k, v in GOOD.items() if k[0] != "tests.unit.test_b"}
    out = C.check(**_files(tmp_path, hosted=hosted, own=None))
    assert "no run for the own-server setup" in out
    assert "R87: tests/unit/test_b.py:: did not run on the hosted setup" in out


def test_a_requirement_with_no_checks_is_named(tmp_path):
    rmap = json.loads(json.dumps(MAP))
    rmap["in_release"]["R92"] = {"checks": []}
    assert C.check(**_files(tmp_path, rmap=rmap)) == ["R92 has no checks"]


def test_a_requirement_left_out_needs_john_jones_s_recorded_approval(tmp_path):
    rmap = json.loads(json.dumps(MAP))
    rmap["in_release"]["R92"] = {"checks": []}
    rmap["left_out"]["R92"] = {"approved_by": "Someone Else", "approved_at": "2026-12-02", "why": "w"}
    assert C.check(**_files(tmp_path, rmap=rmap)) == ["R92 is left out of the release without John Jones's recorded approval"]
    rmap["left_out"]["R92"]["approved_by"] = "John Jones"
    assert C.check(**_files(tmp_path, rmap=rmap)) == []


def test_the_qualification_set_must_pass_in_full_for_this_version(tmp_path):
    out = C.check(**_files(tmp_path, result={"version": "1.0.0", "cases": {"PLT-1": "pass", "PLT-2": "fail"}}))
    assert out == ["#115 PLT-2: fail"]
    out = C.check(**_files(tmp_path, result={"version": "1.0.0", "cases": {"PLT-1": "pass"}}))
    assert out == ["#115 PLT-2: not run"]
    out = C.check(**_files(tmp_path, result={"version": "0.3.0", "cases": {"PLT-1": "pass", "PLT-2": "pass"}}))
    assert out == ["the #115 result is for 0.3.0, not 1.0.0"]


def test_charter_evidence_must_be_for_this_release(tmp_path):
    assert C.check(**_files(tmp_path, evidence={"release": "1.0.0", "conditions": []})) == \
        ["no Charter 10.6 condition has evidence"]
    assert "the Charter 10.6 evidence is for 1.0.1, not 1.0.0" in C.check(**_files(tmp_path, evidence={
        "release": "1.0.1", "conditions": [{"item": "10.6 (2)", "evidence": "x"}]}))


def test_a_version_other_than_the_codes_is_refused(tmp_path):
    args = _files(tmp_path)
    args["version"] = "1.0.1"
    assert any("the release is 1.0.1" in r for r in C.check(**args))


def test_the_real_map_names_only_tests_that_exist():
    rmap = json.load(open(C.MAP, encoding="utf-8"))
    assert rmap["version"] == "1.0.0" and rmap["setups"] == ["hosted", "own-server"]
    assert {"R42", "R72", "R91"} <= set(rmap["in_release"])
    assert {"R%d" % n for n in list(range(86, 91)) + list(range(92, 105)) + list(range(107, 122))} <= set(rmap["in_release"])
    for req, spec in rmap["in_release"].items():
        for check in spec["checks"]:
            path, _sep, name = check.partition("::")
            text = open(os.path.join(REPO, path), encoding="utf-8").read()
            if name:
                assert re.search(r"^def %s\(" % re.escape(name.split("[")[0]), text, re.M), (req, check)


def test_today_the_real_release_check_refuses_and_names_every_requirement_without_checks(tmp_path):
    args = _files(tmp_path)
    args["map_path"] = C.MAP
    out = C.check(**args)
    rmap = json.load(open(C.MAP, encoding="utf-8"))
    empty = [r for r, s in rmap["in_release"].items() if not s["checks"]]
    assert empty and all("%s has no checks" % r in out for r in empty)


def test_a_requirement_owing_part_to_another_step_is_refused_and_names_it(tmp_path):
    rmap = json.loads(json.dumps(MAP))
    rmap["in_release"]["R86"]["owed_to_steps"] = ["5.11: the write lock"]
    assert C.check(**_files(tmp_path, rmap=rmap)) == ["R86 still owes 5.11: the write lock"]
