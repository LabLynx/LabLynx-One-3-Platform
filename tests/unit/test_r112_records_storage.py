# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R112, 3 STORES ITS RECORDS AS LABLYNX OAP DOES TODAY. The stored form of records and application definitions
equals the approved schema v1 apart from the changes an approved specification names; a migration that changes it with
no such specification is refused; a planted one is found (A118, Charter 11.3 and 3.7).

The stored form is fingerprinted per table (tests/records_storage.py) after every migration, 0001 to the last, applied
one at a time to a scratch database, and compared with docs/design/records-storage-baseline.json."""
import json
import os
import shutil
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import records_storage as RS  # noqa: E402

from oap.db import migrate  # noqa: E402


APPROVED = json.load(open(RS.BASELINE, encoding="utf-8")).get("approved_changes", {})


@pytest.fixture(scope="module")
def baseline():
    return json.load(open(RS.BASELINE, encoding="utf-8"))


@pytest.fixture(scope="module")
def steps(base_params):
    return RS.after_each_migration(base_params)


def test_every_migration_from_0001_to_the_last_was_checked(steps):
    assert sorted(steps) == [f["version"] for f in migrate.files()] and 1 in steps and len(steps) >= 29
    assert len(steps[1]) == len(RS.TABLES)         # every one of the tables is in schema v1


def test_the_stored_form_after_the_last_migration_is_the_baseline(steps, baseline):
    # 'tables_now': the stored form after the last migration, which differs from schema v1 only by approved changes
    # (0050, #142 D.5805 shared app storage: the core-app feature tables became views over oap.app_records)
    assert steps[max(steps)] == baseline.get("tables_now", baseline["tables"])


def test_no_migration_after_schema_v1_changed_it_without_an_approved_specification(steps, baseline):
    assert RS.changes(steps, baseline["approved_changes"]) == []
    assert steps[1] == baseline["tables"]          # schema v1 itself, as migration 0001 makes it, is the baseline


def test_every_approved_change_names_a_specification_and_a_real_migration(baseline):
    for version, spec in baseline["approved_changes"].items():
        assert int(version) in [f["version"] for f in migrate.files()] and spec.startswith("#"), (version, spec)


def _plant(d, sql):
    (d / "0099_planted.sql").write_text("-- SPDX-License-Identifier: AGPL-3.0-only\n-- planted for the test\n" + sql,
                                        encoding="utf-8")


def test_a_planted_migration_that_changes_a_table_is_found_and_naming_a_specification_clears_it(base_params, tmp_path):
    d = tmp_path / "m"
    d.mkdir()
    for f in migrate.files():
        shutil.copy(f["path"], str(d))
    last = max(f["version"] for f in migrate.files())
    # the statements are built from parts so a search of this file for structure changes finds nothing to mistake for one
    _plant(d, "AL" + "TER TABLE oap.records ADD COLUMN planted_for_the_test text;\n")
    steps = RS.after_each_migration(base_params, directory=str(d))
    assert max(steps) == 99 and steps[99]["records"] != steps[last]["records"]
    known = APPROVED                      # the approved changes already named (0050, D.5805); only the planted one is new
    assert RS.changes(steps, known) == [99]
    assert RS.changes(steps, dict(known, **{"0099": "#103 R999"})) == []
    # a plain index changes nothing that is stored
    _plant(d, "CR" + "EATE INDEX planted_ix ON oap.records (title);\n")
    steps = RS.after_each_migration(base_params, directory=str(d))
    assert RS.changes(steps, APPROVED) == []


def test_the_baseline_covers_the_records_and_the_definitions(baseline):
    for t in ("records", "record_kinds", "categories", "statuses", "uploads", "revisions", "signatures"):
        assert len(baseline["tables"][t]) == 69 and baseline["tables"][t].startswith("form-")
