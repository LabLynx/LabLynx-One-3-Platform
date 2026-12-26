# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Platform's tables are only for what every app shares (John, 2026-12-25, #157 data line). Every table the migrations
make must be on the approved list, oap/migrations/platform-tables.json, with the shared concept that justifies it and who
approved it. A table that is not listed fails this test: an app's own records belong in app storage, never in a new Platform
table. Reads the migration files only; touches no database."""
import json
import os
import re
import shutil
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
MIGRATIONS = os.path.join(os.path.dirname(os.path.dirname(HERE)), "oap", "migrations")
LIST = os.path.join(MIGRATIONS, "platform-tables.json")
MAKE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([\w.]+)", re.I)
RETIRE = re.compile(r"drop\s+table\s+(?:if\s+exists\s+)?([\w.]+(?:\s*,\s*[\w.]+)*)", re.I)
# Since 3.0.3 (migration 0050, app storage, D.5805) no table may be left 'existing, review': every table is a shared concept.
STATUSES = ("shared",)


def _final(t):
    return "oap." + t.split(".", 1)[1] if t.startswith("occ.") else t


def created_tables(folder):
    """Every table the folder's migrations make and still keep, by final name (the first migration's occ schema is renamed
    oap). A table a later migration retires (as 0050 does for the tables carried into app storage) is not kept."""
    found = {}
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".sql"):
            continue
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            text = re.sub(r"--[^\n]*", "", f.read())
        events = [(m.start(), "make", [m.group(1)]) for m in MAKE.finditer(text)] + \
                 [(m.start(), "retire", [x.strip() for x in m.group(1).split(",")]) for m in RETIRE.finditer(text)]
        for _at, what, tables in sorted(events):
            for t in map(_final, tables):
                if what == "make":
                    found.setdefault(t, name)
                else:
                    found.pop(t, None)
    return found


def problems(folder, listfile):
    with open(listfile, encoding="utf-8") as f:
        listed = json.load(f)["tables"]
    made = created_tables(folder)
    out = []
    for table, migration in made.items():
        if table not in listed:
            out.append(f"{table} (made in {migration}) is not on the approved Platform table list. The Platform keeps "
                       f"tables only for what every app shares: people, teams, labs, licenses, files, audit trail. An "
                       f"app's own records belong in app storage, not a new Platform table. If this table is truly "
                       f"shared, add it to oap/migrations/platform-tables.json with its concept and who approved it.")
    for table, e in listed.items():
        if table not in made:
            out.append(f"{table} is on the list but no migration makes it")
        for k in ("concept", "status", "approved_by", "date"):
            if not e.get(k):
                out.append(f"{table}: list entry has no {k}")
        if e.get("status") not in STATUSES:
            out.append(f"{table}: status must be one of {STATUSES}")
    return out


def test_every_table_is_on_the_approved_list():
    found = problems(MIGRATIONS, LIST)
    assert not found, "\n".join(found)


def test_a_planted_new_table_is_refused_and_named():
    with tempfile.TemporaryDirectory() as d:
        for n in os.listdir(MIGRATIONS):
            shutil.copy(os.path.join(MIGRATIONS, n), d)
        with open(os.path.join(d, "9999_planted.sql"), "w") as f:
            f.write("CREATE" + " TABLE oap.some_app_records (id integer);\n")
        found = problems(d, LIST)
    assert len(found) == 1
    assert "oap.some_app_records" in found[0] and "app storage" in found[0]


def test_a_listed_table_without_an_approver_is_refused():
    with tempfile.TemporaryDirectory() as d:
        with open(LIST, encoding="utf-8") as f:
            data = json.load(f)
        data["tables"]["oap.labs"]["approved_by"] = ""
        p = os.path.join(d, "l.json")
        with open(p, "w") as f:
            json.dump(data, f)
        found = problems(MIGRATIONS, p)
    assert any("oap.labs" in x and "approved_by" in x for x in found)


APP_STORAGE_TABLES = ("oap.labportal_requests", "oap.labportal_messages", "oap.lab_staff", "oap.resource_booking",
                      "oap.events", "oap.storage_units", "oap.record_containers", "oap.compounds", "oap.record_compounds",
                      "oap.procurement_requests", "oap.todo_items", "oap.favorite_tags", "oap.pins", "oap.request_actions")


def test_no_table_is_left_existing_review():
    """D.5805, specification R9 (a): after app storage, no entry may still be marked 'existing, review'."""
    with open(LIST, encoding="utf-8") as f:
        review = [t for t, e in json.load(f)["tables"].items() if e["status"] != "shared"]
    assert review == [], "left 'existing, review': %s" % review


def test_the_fourteen_app_tables_are_retired_into_app_storage():
    """The LabPortal and core-app feature tables are no longer Platform tables: none is listed, each is named as retired into
    oap.app_records, no migration keeps it, and the store itself is listed as the shared concept 'app storage'."""
    with open(LIST, encoding="utf-8") as f:
        data = json.load(f)
    kept = created_tables(MIGRATIONS)
    for t in APP_STORAGE_TABLES:
        assert t not in data["tables"], t
        assert t not in kept, t
        assert data["retired"][t]["into"] == "oap.app_records", t
    assert sorted(data["retired"]) == sorted(APP_STORAGE_TABLES)
    assert data["tables"]["oap.app_records"]["concept"].startswith("app storage")
    assert "John" in data["tables"]["oap.app_records"]["approved_by"]
    assert kept["oap.app_records"] == "0050_app_records.sql"


def test_a_planted_existing_review_entry_is_refused():
    with tempfile.TemporaryDirectory() as d:
        with open(LIST, encoding="utf-8") as f:
            data = json.load(f)
        data["tables"]["oap.labs"]["status"] = "existing, review"
        p = os.path.join(d, "l.json")
        with open(p, "w") as f:
            json.dump(data, f)
        found = problems(MIGRATIONS, p)
    assert any("oap.labs" in x and "status" in x for x in found)


def test_the_shared_concepts_are_printed_for_the_reviewer(capsys):
    """Specification R9 (c): the test prints the list of shared concepts so a reviewer sees the line."""
    with open(LIST, encoding="utf-8") as f:
        concepts = sorted({e["concept"] for e in json.load(f)["tables"].values()})
    print("Shared concepts the Platform keeps tables for:\n  " + "\n  ".join(concepts))
    assert any(c.startswith("app storage") for c in concepts)
