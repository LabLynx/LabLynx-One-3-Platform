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
STATUSES = ("shared", "existing, review")


def created_tables(folder):
    """Every table the folder's migrations make, by final name (the first migration's occ schema is renamed oap)."""
    found = {}
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".sql"):
            continue
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            text = re.sub(r"--[^\n]*", "", f.read())
        for m in MAKE.finditer(text):
            t = m.group(1)
            t = "oap." + t.split(".", 1)[1] if t.startswith("occ.") else t
            found.setdefault(t, name)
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


def test_review_tables_are_visible():
    with open(LIST, encoding="utf-8") as f:
        review = [t for t, e in json.load(f)["tables"].items() if e["status"] == "existing, review"]
    assert review, "tables that predate the rule are marked existing, review, never hidden"
