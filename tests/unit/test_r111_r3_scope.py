# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What the first release of the Platform is, stated for the Platform alone (#103 R3, replacing the comparison of release
scope with another product's feature set; John Jones, Home task 1222, question 573).

The scope sentence of R3 says: Enterprise and single-tenant; new installations only; the New UI only, with no Classic
screens; no signature stamps; a formula never treats a blank as zero; every view, search, download, export and printable
copy of records is recorded; no other apps, no multitenancy and no migration tools in it; no date is a condition.
Each clause is proved here from the Platform's own code, catalog and map. Nothing is read from, or compared with, any
other product. No database."""
import json
import os
import re
import subprocess

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MAP = os.path.join(REPO, "build", "oap-1.0.0-requirements.json")


def _tracked():
    out = subprocess.run(["git", "-C", REPO, "ls-files"], capture_output=True, text=True, check=True).stdout.split("\n")
    return [f for f in out if f]


def _text(path):
    with open(os.path.join(REPO, path), encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _code():
    return [f for f in _tracked() if f.startswith("oap/") and f.endswith((".py", ".sql", ".json"))]


def test_the_release_is_the_platforms_own_1_0_0_and_the_map_says_so():
    from oap import __version__
    with open(MAP, encoding="utf-8") as fh:
        rmap = json.load(fh)
    assert __version__ == "1.0.0" == rmap["version"]


def test_one_installation_is_one_organization_no_tenant_exists_in_code_or_schema():
    found = [f for f in _code() if re.search(r"tenant", _text(f), re.I)]
    assert found == [], found


def test_no_migration_or_replication_tool_is_part_of_the_platform():
    import argparse
    from oap import cli
    seen, real = [], argparse._SubParsersAction.add_parser

    def spy(self, name, **kw):
        seen.append(name)
        return real(self, name, **kw)
    argparse._SubParsersAction.add_parser = spy
    try:
        try:
            cli.main(["--help"])
        except SystemExit:
            pass
    finally:
        argparse._SubParsersAction.add_parser = real
    assert seen and not [n for n in seen if re.search(r"replicat|import-from|reconcil|migrate-from|copy-from", n)]
    modules = [f for f in _tracked() if f.startswith(("oap/", "tools/", "admin/", "host/")) and f.endswith(".py")]
    assert not [f for f in modules if re.search(r"replicat|reconcil|migrate_from|migration_tool", os.path.basename(f))]


def test_there_are_no_classic_screens_and_no_switch_to_them(client):
    paths = {getattr(r, "path", "") for r in _walk(client.app.routes)}
    assert paths and not [p for p in paths if re.search(r"classic", p, re.I)]
    assert not [f for f in _code() if re.search(r"classic[_ -]?(ui|screen|switch)", _text(f), re.I)]


def _walk(routes):
    for r in routes:
        inner = getattr(r, "original_router", None)
        yield from (_walk(inner.routes) if inner is not None else [r])


def test_the_platform_has_no_signature_stamp_on_a_form():
    stamps = [f for f in _code() if re.search(r"signature[_ ]stamp|labforms", _text(f), re.I)]
    assert stamps == []


def test_a_formula_never_treats_a_blank_as_zero():
    from oap.records import evaluator as E
    meta = {"extra_fields": {"A": {"type": "number", "value": ""}, "B": {"type": "number", "value": "0"},
                             "Out": {"type": "number", "description": "[fx: A + B -> 2 dp]"}}}
    r = E.work_out(meta)["Out"]
    assert not isinstance(r, E.Broken) and E.answer(r) == {"value": None, "state": "missing", "inputs": ["A"]}
    meta["extra_fields"]["A"]["value"] = "0"
    assert E.answer(E.work_out(meta)["Out"]) == {"value": "0.00"}


def test_every_kind_of_access_the_scope_names_is_a_recorded_kind():
    from oap.audit import access
    assert {"view", "search", "download", "export", "print"} <= set(access.KINDS)


def test_no_date_is_a_condition_of_the_release():
    with open(MAP, encoding="utf-8") as fh:
        rmap = json.load(fh)
    blob = json.dumps(rmap["in_release"])
    assert not re.search(r"\b20(2[7-9]|3\d)-\d\d-\d\d\b", blob)
