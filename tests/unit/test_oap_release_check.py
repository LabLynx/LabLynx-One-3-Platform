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
       "left_out": {},
       "rulings_required": ["R86"],
       "rulings": {"R86": {"decision": "does_not_compare", "decided_by": "John Jones", "decided_at": "2026-12-03",
                           "source": "Home task 1211", "reason": "r", "item_text_sha256": "ab"}},
       "comparisons": {"R3": {"state": "moved", "to": "the migration tool's release", "approved_by": "John Jones",
                              "approved_at": "2026-12-04", "source": "Home task 1"},
                       "A7": {"state": "replaced", "by": ["R87"], "approved_by": "John Jones",
                              "approved_at": "2026-12-04", "source": "Home task 1"}}}


@pytest.fixture(autouse=True)
def _small_r111_lists(monkeypatch):
    """The made-up maps use short stand-ins for R111's lists; the real lists are tested against the real map below."""
    monkeypatch.setattr(C, "R111_UNSETTLED", ("R86",))
    monkeypatch.setattr(C, "R111_COMPARISONS", ("R3", "A7"))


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


def _ruled(tmp_path, **changes):
    rmap = json.loads(json.dumps(MAP))
    rmap["rulings_required"] = ["R86", "R87"]
    base = {"decided_by": "John Jones", "decided_at": "2026-12-03", "source": "Home task 1211", "reason": "r",
            "item_text_sha256": "ab"}
    rmap["rulings"] = {"R86": dict(base, decision="does_not_compare"),
                       "R87": dict(base, decision="compares",
                                   replacement={"spec": "#103 v38", "status": "approved",
                                                "approved_by": "John Jones", "approved_at": "2026-12-04"})}
    for key, fn in changes.items():
        fn(rmap)
    return C.check(**_files(tmp_path, rmap=rmap))


def test_rulings_complete_with_an_approved_replacement_pass(tmp_path):
    assert _ruled(tmp_path) == []


def test_an_item_with_no_ruling_is_named(tmp_path):
    assert _ruled(tmp_path, a=lambda m: m["rulings"].pop("R86")) == ["R111: R86 has no ruling"]


def test_a_ruling_by_anyone_else_or_without_its_reason_refuses(tmp_path):
    out = _ruled(tmp_path, a=lambda m: m["rulings"]["R86"].update(decided_by="Claude", reason=""))
    assert "R111: the ruling on R86 is not John Jones's" in out
    assert "R111: the ruling on R86 has no reason" in out


def test_a_comparison_whose_replacement_is_only_a_draft_refuses(tmp_path):
    out = _ruled(tmp_path, a=lambda m: m["rulings"]["R87"]["replacement"].update(status="drafted"))
    assert out == ["R111: R87 compares and its replacement (#103 v38) is not approved by John Jones"]


def test_a_comparison_with_no_replacement_refuses_unless_left_out_with_approval(tmp_path):
    def drop(m):
        m["rulings"]["R87"].pop("replacement")
    assert _ruled(tmp_path, a=drop) == ["R111: R87 compares and has no replacement named"]

    def leave(m):
        drop(m)
        m["left_out"]["R87"] = {"approved_by": "John Jones", "approved_at": "2026-12-04", "why": "w"}
    assert _ruled(tmp_path, a=leave) == []


def test_a_comparison_with_an_approved_replacement_but_no_checks_refuses(tmp_path):
    out = _ruled(tmp_path, a=lambda m: m["in_release"]["R87"].update(checks=[]))
    assert "R111: R87's approved replacement has no checks in the map" in out


def test_an_item_ruled_not_to_compare_keeps_every_test_and_cannot_be_left_out(tmp_path):
    out = _ruled(tmp_path, a=lambda m: m["in_release"]["R86"].update(checks=[]))
    assert "R111: R86 is ruled not to compare and must stay a full requirement with all its checks" in out

    def leave(m):
        m["left_out"]["R86"] = {"approved_by": "John Jones", "approved_at": "2026-12-04", "why": "w"}
    assert "R111: R86 is ruled not to compare, so it can't be left out of the release" in _ruled(tmp_path, a=leave)


def test_an_unknown_decision_and_a_stray_ruling_refuse(tmp_path):
    out = _ruled(tmp_path, a=lambda m: m["rulings"]["R86"].update(decision="maybe"),
                 b=lambda m: m["rulings"].update(R99={}))
    assert any("says 'maybe'" in o for o in out)
    assert "R111: R99 has a ruling but is not in rulings_required" in out


def test_a_map_with_no_rulings_list_refuses(tmp_path):
    out = _ruled(tmp_path, a=lambda m: m.pop("rulings_required"))
    assert out == ["R111: the map lists no item that needs a ruling"]


def test_the_real_map_records_john_jones_s_four_rulings():
    rmap = json.load(open(os.path.join(REPO, "build", "oap-1.0.0-requirements.json")))
    r = rmap["rulings"]
    assert sorted(rmap["rulings_required"]) == ["R28", "R42", "R44", "R49"]
    assert {k: r[k]["decision"] for k in r} == {"R28": "compares", "R42": "does_not_compare",
                                                "R44": "does_not_compare", "R49": "compares"}
    assert all(v["decided_by"] == "John Jones" and v["decided_at"] == "2026-12-03" and "1211" in v["source"] for v in r.values())
    # #103 v38, the replacement for R28 and R49, is approved by John Jones (2026-12-03, Home task 1222, question 573)
    for req in ("R28", "R49"):
        rep = r[req]["replacement"]
        assert (rep["spec"], rep["status"], rep["approved_by"]) == ("#103 v38", "approved", "John Jones")
        assert rep["approved_at"].startswith("2026-12-03") and "1222" in rep["source"]
    out = C.ruling_refusals(rmap)
    assert not any("is not approved by" in o for o in out)
    # the two ruled not to compare stay full requirements with their checks, in the release
    for req in ("R42", "R44"):
        assert rmap["in_release"][req]["checks"] and req not in rmap.get("left_out", {})
    assert not any("R42" in o or "R44" in o for o in out)


def _cmp(tmp_path, fn):
    rmap = json.loads(json.dumps(MAP))
    fn(rmap)
    return C.check(**_files(tmp_path, rmap=rmap))


def test_a_map_that_lists_fewer_unsettled_items_than_r111_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "R111_UNSETTLED", ("R86", "R28"))
    assert C.check(**_files(tmp_path)) == ["R111: R28 needs John Jones's ruling and the map doesn't list it"]


def test_every_comparison_r111_names_must_be_listed_and_none_other(tmp_path):
    assert _cmp(tmp_path, lambda m: m["comparisons"].pop("R3")) == \
        ["R111: R3 compares 3 with the earlier product and the map doesn't list it"]
    assert _cmp(tmp_path, lambda m: m.pop("comparisons")) == \
        ["R111: the map lists none of the comparisons R111 keeps required"]
    assert _cmp(tmp_path, lambda m: m["comparisons"].update(R9={"state": "undecided"})) == \
        ["R111: R9 is listed as a comparison but R111 doesn't name it"]


def test_an_undecided_comparison_stays_required_and_blocks(tmp_path):
    assert _cmp(tmp_path, lambda m: m["comparisons"].update(R3={"state": "undecided"})) == \
        ["R111: R3 compares 3 with the earlier product and stays required: no decision by John Jones is on record"]


def test_a_replacement_or_move_needs_john_jones_s_approval_by_name(tmp_path):
    out = _cmp(tmp_path, lambda m: m["comparisons"]["A7"].update(approved_by="Claude"))
    assert out == ["R111: A7's 3-only replacement is not approved by John Jones by name"]
    out = _cmp(tmp_path, lambda m: m["comparisons"]["R3"].pop("source"))
    assert out == ["R111: R3's move is not approved by John Jones by name"]
    out = _cmp(tmp_path, lambda m: m["comparisons"]["R3"].pop("to"))
    assert out == ["R111: R3 is moved and names no release it moves to"]
    out = _cmp(tmp_path, lambda m: m["comparisons"]["A7"].pop("by"))
    assert out == ["R111: A7's replacement names no 3-only requirement or test"]
    out = _cmp(tmp_path, lambda m: m["comparisons"]["A7"].update(state="dropped"))
    assert out == ["R111: A7's state is 'dropped', not one of undecided, replaced, moved"]


def test_a_replacement_in_this_release_must_have_its_checks(tmp_path):
    out = _cmp(tmp_path, lambda m: m["in_release"]["R87"].update(checks=[]))
    assert "R111: A7's replacement R87 has no checks in the map" in out


def test_a_comparison_never_enters_or_leaves_the_release_without_its_approved_decision(tmp_path):
    def enter(m):
        m["comparisons"]["R3"] = {"state": "undecided"}
        m["in_release"]["R3"] = {"checks": ["tests/unit/test_b.py::"]}
    assert "R111: R3 compares 3 with the earlier product and is in this release without an approved 3-only replacement" \
        in _cmp(tmp_path, enter)

    def leave(m):
        m["comparisons"]["A7"] = {"state": "undecided"}
        m["left_out"]["A7"] = {"approved_by": "John Jones", "approved_at": "2026-12-04", "why": "w"}
    assert "R111: A7 is a comparison and is left out without its move approved by name" in _cmp(tmp_path, leave)


def test_no_check_is_made_manual_or_marked_not_required(tmp_path):
    out = _cmp(tmp_path, lambda m: m["in_release"]["R86"].update(not_required=True))
    assert out == ["R111: R86 carries 'not_required', which the map doesn't allow (no check is manual, skipped or "
                   "not required)"]
    out = _cmp(tmp_path, lambda m: m["in_release"]["R87"]["checks"].append("manual: a person looks at the screen"))
    assert "R111: R87's check 'manual: a person looks at the screen' is not a test (a pytest node id under tests/)" in out


# Each line is put together here so this file, itself a check of R111, never holds the words it looks for.
@pytest.mark.parametrize("line", ["host = os.environ['ELN_" + "DB_HOST']", "base = os.environ.get('ELN_" + "API_BASE')",
                                  "subprocess.run(['eln-" + "query', 'SELECT 1'])",
                                  "URL = 'https://demo-" + "teams.lablynx.one/'", "import pym" + "ysql"])
def test_a_check_that_reaches_the_earlier_product_is_refused(tmp_path, line):
    (tmp_path / "tests" / "unit").mkdir(parents=True)
    (tmp_path / "tests" / "unit" / "test_a.py").write_text("def test_one():\n    %s\n" % line)
    out = C.check_refusals(MAP, str(tmp_path))
    assert len(out) == 1 and out[0].startswith("R111: tests/unit/test_a.py (a check of R86) reaches the earlier product")
    (tmp_path / "tests" / "unit" / "test_a.py").write_text("def test_one():\n    assert True\n")
    assert C.check_refusals(MAP, str(tmp_path)) == []


def test_before_the_test_seal_only_r111_is_checked_and_a_refusal_stops_it(tmp_path, capsys):
    m = tmp_path / "map.json"
    m.write_text(json.dumps(MAP))
    assert C.main(["--version", "1.0.0", "--before-test-seal", "--map", str(m)]) == 0
    rmap = json.loads(json.dumps(MAP))
    rmap["comparisons"]["R3"] = {"state": "undecided"}
    m.write_text(json.dumps(rmap))
    assert C.main(["--version", "1.0.0", "--before-test-seal", "--map", str(m)]) == 1
    printed = capsys.readouterr().out
    assert "refused: R111: R3 compares 3 with the earlier product and stays required" in printed
    assert "before the first test-sealed copy (#103 R111): REFUSED (1 refusal(s))" in printed


def test_the_real_map_lists_every_comparison_r111_names_and_blocks_each_undecided_one(monkeypatch):
    monkeypatch.undo()
    rmap = json.load(open(os.path.join(REPO, "build", "oap-1.0.0-requirements.json")))
    assert C.R111_UNSETTLED == ("R28", "R42", "R44", "R49") and len(C.R111_COMPARISONS) == 43
    assert set(rmap["comparisons"]) == set(C.R111_COMPARISONS)
    out = C.comparison_refusals(rmap)
    undecided = [k for k, v in rmap["comparisons"].items() if v["state"] == "undecided"]
    assert all("R111: %s compares 3 with the earlier product and stays required: no decision by John Jones is on record"
               % k in out for k in undecided)
    assert not any(k in rmap["in_release"] or k in rmap.get("left_out", {}) for k in undecided)
    assert C.check_refusals(rmap) == []
