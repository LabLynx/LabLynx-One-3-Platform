# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabLynx OAP's calculated-field evaluator (#9 R24, R25, R26, R63, R77, R81; #103 R117, R91 (3)): every one of #9
R81's worked examples, numbers written exactly as JavaScript writes them, and hostile formulas refused within their
bounds. No database."""
import json
import os
import time

import pytest

from oap.records import evaluator as E

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES = os.path.join(HERE, "..", "..", "docs", "design", "calculated-fields-examples.json")


def _examples():
    with open(EXAMPLES, encoding="utf-8") as fh:
        return json.load(fh)["examples"]


def _record(ex):
    fields = {k: dict(v) for k, v in ex["fields"].items()}
    meta = {"extra_fields": fields}
    for i, (g, members) in enumerate((ex.get("groups") or {}).items()):
        meta.setdefault("lablynx", {}).setdefault("extra_fields_groups", []).append({"id": i + 1, "name": g})
        for m in members:
            fields[m]["group_id"] = i + 1
    fields["Out"] = {"type": ex.get("out_type", "number"), "value": "", "description": "[fx: %s]" % ex["formula"]}
    return meta


def _linked(ex):
    got = ex.get("linked") or {}

    def linked(via, field):
        v = got.get("%s > %s" % (via, field))
        return E.UNAVAILABLE if v == "unavailable" else v
    return linked


def work(meta, **kw):
    r = E.work_out(meta, **kw)["Out"]
    return r if isinstance(r, E.Broken) else E.answer(r)


@pytest.mark.parametrize("ex", _examples(), ids=lambda e: e["id"])
def test_r81_every_worked_example_gives_exactly_its_answer(ex):
    got = work(_record(ex), entered=ex["entered"], linked=_linked(ex))
    assert got == ex["answer"], (ex["formula"], got)


def test_r81_the_worked_examples_cover_every_rule_they_are_for():
    reqs = " ".join(e["requirement"] for e in _examples())
    for r in ("R24", "R25", "R26", "R63", "R77", "R15", "R16", "R31", "R32", "R33", "R35", "R36", "R37", "R38", "R40",
              "R67"):
        assert r + "," in reqs + "," or r + " " in reqs + " ", r
    ids = [e["id"] for e in _examples()]
    assert len(ids) == len(set(ids))


# Written by JavaScript (node 22: String(x), x.toFixed(0), x.toFixed(2), x.toFixed(5)) and kept here as they came.
JS = [[0.125, "0.125", "0", "0.13", "0.12500"], [1.005, "1.005", "1", "1.00", "1.00500"],
      [-0.001, "-0.001", "-0", "-0.00", "-0.00100"], [0.30000000000000004, "0.30000000000000004", "0", "0.30", "0.30000"],
      [1e-7, "1e-7", "0", "0.00", "0.00000"], [1e+21, "1e+21", "1e+21", "1e+21", "1e+21"],
      [123456789012345680000, "123456789012345680000", "123456789012345683968", "123456789012345683968.00",
       "123456789012345683968.00000"], [2.5, "2.5", "3", "2.50", "2.50000"], [-2.5, "-2.5", "-3", "-2.50", "-2.50000"],
      [1.45, "1.45", "1", "1.45", "1.45000"], [8.345, "8.345", "8", "8.35", "8.34500"],
      [-8.345, "-8.345", "-8", "-8.35", "-8.34500"], [0.3333333333333333, "0.3333333333333333", "0", "0.33", "0.33333"],
      [100, "100", "100", "100.00", "100.00000"], [0.000001, "0.000001", "0", "0.00", "0.00000"],
      [1.23e-18, "1.23e-18", "0", "0.00", "0.00000"], [5e-324, "5e-324", "0", "0.00", "0.00000"],
      [1.7976931348623157e+308, "1.7976931348623157e+308"] + ["1.7976931348623157e+308"] * 3,
      [0.000001234, "0.000001234", "0", "0.00", "0.00000"], [-1.5e-7, "-1.5e-7", "-0", "-0.00", "-0.00000"],
      [4.35, "4.35", "4", "4.35", "4.35000"], [12345.6789, "12345.6789", "12346", "12345.68", "12345.67890"],
      [999999999999999900000, "999999999999999900000", "999999999999999868928", "999999999999999868928.00",
       "999999999999999868928.00000"]]


@pytest.mark.parametrize("row", JS, ids=lambda r: r[1])
def test_r81_r63_numbers_are_written_exactly_as_javascript_writes_them(row):
    x = float(row[0])
    assert E.js_str(x) == row[1]
    assert [E.to_fixed(x, d) for d in (0, 2, 5)] == row[2:]


def test_r81_math_round_goes_half_up_as_javascript_does():
    assert [E.js_round(x) for x in (2.5, -2.5, 0.49999999999999994, -0.5, 1.4999999999999998)] == [3, -2, 0, 0, 1]


def test_r25_a_blank_input_is_never_zero_and_a_typed_zero_is_a_zero():
    meta = {"extra_fields": {"A": {"type": "number", "value": ""}, "B": {"type": "number", "value": "0"},
                             "Out": {"type": "number", "description": "[fx: A + B -> 2 dp]"}}}
    assert work(meta) == {"value": None, "state": "missing", "inputs": ["A"]}
    meta["extra_fields"]["A"]["value"] = "0"
    assert work(meta) == {"value": "0.00"}


def test_r25_r77_a_formula_that_uses_a_missing_or_no_numbers_result_is_missing_and_names_it():
    for state in ("missing", "no numbers"):
        for form in ("Prior * 2", "total of Prior, X", "average of Prior, X", "minimum of Prior, X",
                     "maximum of Prior, X"):
            meta = {"extra_fields": {
                "Prior": {"type": "text", "value": None, "state": state, "description": "[fx: total of P, Q]"},
                "P": {"type": "text", "value": "<1"}, "Q": {"type": "text", "value": "n/a"},
                "X": {"type": "number", "value": "4"},
                "Out": {"type": "number", "description": "[fx: %s]" % form}}}
            got = E.work_out(meta, only={"Out"})["Out"]
            assert E.answer(got) == {"value": None, "state": "missing", "inputs": ["Prior"]}, (state, form)


def test_r25_a_chain_reads_the_answer_as_it_is_stored():
    meta = {"extra_fields": {"A": {"type": "number", "value": "10"}, "B": {"type": "number", "value": "3"},
                             "Ratio": {"type": "number", "position": 2, "description": "[fx: A / B -> 2 dp]"},
                             "Twice": {"type": "number", "position": 1, "description": "[fx: Ratio * 2]"}}}
    got = E.work_out(meta)
    assert E.answer(got["Ratio"]) == {"value": "3.33"}
    assert E.answer(got["Twice"]) == {"value": "6.66"}       # the stored 3.33, in dependency order, not list order
    meta["extra_fields"]["B"]["value"] = ""
    got = E.work_out(meta)
    assert E.answer(got["Twice"]) == {"value": None, "state": "missing", "inputs": ["Ratio"]}


def test_r24_not_started_is_its_own_state_for_every_formula():
    meta = {"extra_fields": {"A": {"type": "number", "value": ""},
                             "Out": {"type": "number", "description": "[fx: A / 0]"},
                             "T": {"type": "text", "description": '[fx: if A > 1 then "x" else "y"]'}}}
    got = E.work_out(meta, entered=False)
    assert {k: E.answer(v) for k, v in got.items()} == {"Out": {"value": None, "state": "not started"},
                                                         "T": {"value": None, "state": "not started"}}


def test_r117_a_linked_value_with_no_copy_is_never_worked_out_and_neither_is_what_reads_it():
    meta = {"extra_fields": {"Material": {"type": "items", "value": "5"}, "F": {"type": "number", "value": "2"},
                             "S": {"type": "number", "description": "[fx: Material > Strength * F]"},
                             "R": {"type": "number", "description": "[fx: S / F]"}}}
    got = E.work_out(meta, linked=lambda via, f: None)
    assert isinstance(got["S"], E.Broken) and isinstance(got["R"], E.Broken)
    got = E.work_out(meta, linked=lambda via, f: "250")
    assert E.answer(got["S"]) == {"value": "500"} and E.answer(got["R"]) == {"value": "250"}


def test_r117_frozen_copies_are_read_from_the_fx_used_tokens():
    meta = {"extra_fields": {"S": {"type": "number", "description":
                                   "Mine. [fx: Material > Minimum * 1] [fx-used: Material > Minimum = 250 MPa on 2026-08-25]"}}}
    assert E.frozen_copies(meta) == {"Material > Minimum": "250"}


def test_r40_unavailable_answer():
    assert E.answer(E.R("unavailable")) == {"value": None, "state": "unavailable"}


def test_words_every_output_uses():
    assert E.words({"value": None, "state": "missing", "inputs": ["A", "B"]}) == "Missing value: A, B"
    assert E.words({"value": None, "state": "no numbers", "left_out": 2, "entries": 2}) == \
        "No numbers to use (2 of 2 entries left out)"
    assert E.words({"value": None, "state": "not started"}) == ""
    assert E.words({"value": "5"}) is None


# ------------------------------------------------------------------------------------------------- hostile formulas
def _one(formula, fields=None, **kw):
    meta = {"extra_fields": dict(fields or {"A": {"type": "number", "value": "2"}})}
    meta["extra_fields"]["Out"] = {"type": "number", "description": "[fx: %s]" % formula}
    return E.work_out(meta, **kw)["Out"]


HOSTILE = [
    "__import__('os').system('id')",
    "A.__class__.__mro__",
    "A; import os",
    "eval(A)",
    "exec('x=1')",
    "{0.__class__}",
    "%s%s%s%n",
    "A ** 999999",
    "lambda: 1",
    "A if 1 else 2",
    "open('/etc/passwd')",
    "A\x00 + 1",
    "SELECT 1; DROP TABLE oap.records",
    "A @ 2",
    "A + + + ",
    ")A(",
    "\"unterminated",
    "A > > > A",
    "if then else",
    "total of A",
    'total of group ""',
    "round A to 999 dp",
    "A plus 1e9 days",
    "days from to",
]


@pytest.mark.parametrize("formula", HOSTILE)
def test_a_hostile_formula_is_refused_or_read_as_plain_names_and_nothing_runs(formula, tmp_path, monkeypatch):
    import builtins
    for name in ("eval", "exec", "compile", "__import__"):
        monkeypatch.setattr(E, name, None, raising=False)
    real_eval, calls = builtins.eval, []
    monkeypatch.setattr(builtins, "eval", lambda *a, **k: calls.append(a) or real_eval(*a, **k))
    got = _one(formula)
    assert calls == []
    # never an answer worked out from it: refused (a reason in words), or missing a field the record doesn't have
    assert isinstance(got, E.Broken) and str(got), (formula, got)


def test_a_formula_longer_than_the_cap_is_refused_saying_why():
    got = _one("A + " * 120 + "A")
    assert isinstance(got, E.Broken) and "longer than 400 characters" in str(got)


def test_deep_brackets_and_minus_signs_are_refused_not_a_recursion_error():
    for f in ("(" * 60 + "A" + ")" * 60, "-" * 150 + "A", "(" * 33 + "A" + ")" * 33, "-(" * 40 + "A" + ")" * 40):
        got = _one(f)
        assert isinstance(got, E.Broken) and "nest more than" in str(got), f
    assert E.answer(_one("(" * 30 + "A" + ")" * 30)) == {"value": "2"}


def test_too_many_parts_are_refused():
    got = _one("+".join(["1"] * 199))
    assert isinstance(got, E.Broken) and "parts" in str(got)
    got = _one("(" * 150 + "A" + ")" * 150)
    assert isinstance(got, E.Broken) and "parts" in str(got)


def test_nested_conditions_are_bounded():
    f = 'if A > 1 then ' * 40 + '"x"' + ' else "y"' * 40
    got = _one(f[:400])
    assert isinstance(got, E.Broken)


def test_numbers_that_overflow_show_error_div0_as_the_page_does_and_never_crash():
    big = {"A": {"type": "number", "value": "1e308"}, "B": {"type": "number", "value": "1e-308"}}
    for f in ("A * A", "A / B", "A + A", "A * A - A * A", "round A * 10 to 2 dp"):
        assert E.answer(_one(f, big)) == {"value": "Error, Div/0"}, f


def test_decimal_places_are_capped():
    got = _one("A -> 21 dp")
    assert isinstance(got, E.Broken) and "decimal places" in str(got)
    got = _one("A -> 99999999999999999999 dp")
    assert isinstance(got, E.Broken)
    assert E.answer(_one("A -> 20 dp")) == {"value": "2.00000000000000000000"}


def test_a_date_moved_off_the_calendar_is_refused():
    d = {"D": {"type": "date", "value": "9999-12-31"}, "N": {"type": "number", "value": "3650000"}}
    got = _one("D plus N days", d)
    assert isinstance(got, E.Broken) and "calendar" in str(got)
    got = _one("D plus 99999999 days", d)
    assert isinstance(got, E.Broken)


def test_joined_text_is_capped():
    fields = {"T": {"type": "text", "value": "x" * 3000}}
    got = _one("T + T + T + T", fields)
    assert isinstance(got, E.Broken) and "longer than" in str(got)


def test_a_circle_of_formulas_is_refused_and_names_it():
    meta = {"extra_fields": {"A": {"type": "number", "description": "[fx: B + 1]"},
                             "B": {"type": "number", "description": "[fx: A + 1]"},
                             "C": {"type": "number", "description": "[fx: C + 1]"},
                             "D": {"type": "number", "value": "1"},
                             "Fine": {"type": "number", "description": "[fx: D * 2]"}}}
    got = E.work_out(meta)
    assert isinstance(got["A"], E.Broken) and isinstance(got["B"], E.Broken) and isinstance(got["C"], E.Broken)
    assert "depends on itself" in str(got["A"])
    assert E.answer(got["Fine"]) == {"value": "2"}


def test_r20_r51_a_renamed_field_or_a_damaged_token_is_never_partly_worked_out():
    assert "no field of that name" in str(_one("Gone * 2"))
    meta = {"extra_fields": {"A": {"type": "number", "value": "1"},
                             "Out": {"type": "number", "description": "[fx: A * 2 -> mm"}}}
    assert "closing bracket" in str(E.work_out(meta)["Out"])
    meta["extra_fields"]["Out"]["description"] = "[fx: ]"
    assert "empty" in str(E.work_out(meta)["Out"])


def test_names_that_look_like_python_are_only_names():
    fields = {"__class__": {"type": "number", "value": "3"}, "{0}": {"type": "number", "value": "4"},
              "self": {"type": "number", "value": "5"}}
    assert E.answer(_one("__class__ * {0} + self", fields)) == {"value": "17"}


def test_too_many_fields_or_formulas_are_refused():
    many = {"F%d" % i: {"type": "number", "value": "1"} for i in range(E.MAX_FIELDS + 1)}
    with pytest.raises(E.Broken):
        E.work_out({"extra_fields": many})
    formulas = {"F%d" % i: {"type": "number", "description": "[fx: 1 + 1]"} for i in range(E.MAX_FORMULAS + 1)}
    with pytest.raises(E.Broken):
        E.work_out({"extra_fields": formulas})


def test_a_record_that_takes_too_long_is_refused_within_its_budget(monkeypatch):
    monkeypatch.setattr(E, "TIME_BUDGET", 0.05)
    fields = {"L%d" % i: {"type": "number", "value": "1", "group_id": 1} for i in range(1500)}
    for i in range(400):
        fields["T%d" % i] = {"type": "number", "description": '[fx: total of group "G"]'}
    meta = {"extra_fields": fields, "lablynx": {"extra_fields_groups": [{"id": 1, "name": "G"}]}}
    start = time.monotonic()
    with pytest.raises(E.Broken) as ex:
        E.work_out(meta)
    assert "longer than" in str(ex.value)
    assert time.monotonic() - start < 2.0


def test_the_named_forms_cost_little_on_their_worst_text():
    worst = ["if " + "a then " * 56 + "x", "days from " + "a to " * 78, "a plus " * 57 + "x", "round " + "a to " * 78,
             "total of " + "a, " * 130 + "b", "if " + " " * 390 + "x"]
    start = time.monotonic()
    for w in worst:
        _one(w[:400])
    assert time.monotonic() - start < 1.0


def test_metadata_of_the_wrong_shape_is_never_a_crash():
    for meta in (None, [], "x", {"extra_fields": []}, {"extra_fields": {"A": "x", "B": None, "Out": 5}},
                 {"extra_fields": {"Out": {"type": "number", "description": 7}}},
                 {"extra_fields": {"Out": {"type": "number", "description": "[fx: A]", "value": {"x": 1}},
                                   "A": {"type": "number", "value": ["1"]}}},
                 {"lablynx": {"extra_fields_groups": "x"}, "extra_fields": {}}):
        E.work_out(meta)
