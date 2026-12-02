# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The design's machine-readable records in docs/design (#103 R31): present, current and public."""
import importlib.util
import json
import os

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DESIGN = os.path.join(REPO, "docs", "design")
# Names from the product built on LabLynx OAP, its code or its screens, that this public repository never carries.
NOT_HERE = ("LabLynx.One", "OneData", "one-data", "oneconnector", "eln-ai-studio", "New UI", "Notebook")


def _load(name):
    with open(os.path.join(DESIGN, name), encoding="utf-8") as fh:
        return fh.read()


def test_the_design_records_carry_no_text_of_the_product_built_on_it():
    for name in ("divergences.json", "decisions.json", "traceability.json"):
        text = _load(name)
        assert not [w for w in NOT_HERE if w in text], name
        assert "AGPL-3.0-only" in json.loads(text)["_what"]


def test_divergences_hold_d01_to_d33_and_the_reproduced_behaviors():
    d = json.loads(_load("divergences.json"))
    ids = [row[0] for row in d["divergences"]]
    assert {"D%02d" % n for n in range(1, 34)} <= set(ids) and len(d["reproduced"]) >= 16


def test_every_decision_says_why_where_what_proves_it_and_who_confirmed_it():
    for dec in json.loads(_load("decisions.json"))["decisions"]:
        assert all(dec.get(k) for k in ("id", "requirement", "decision", "why", "where", "proof", "confirmed")), dec
        path, _sep, name = dec["proof"].partition("::")
        text = open(os.path.join(REPO, path), encoding="utf-8").read()
        assert "def %s(" % name in text, dec["id"]


def test_traceability_is_what_the_release_map_gives_now():
    spec = importlib.util.spec_from_file_location("oap_traceability", os.path.join(REPO, "tools", "oap_traceability.py"))
    T = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(T)
    assert _load("traceability.json") == T.text(), "run tools/oap_traceability.py --write"
