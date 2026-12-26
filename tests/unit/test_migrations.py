# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Migrations. Every database here is a scratch database,
named oap_scratch_*, dropped by the test that made it."""
import os
import shutil

import pytest

from oap import db
from oap.db import migrate, scratch


def test_fresh_build_has_schema_v1(base_params):
    with scratch.scratch(base_params, suffix="m1_%d" % os.getpid()) as name:
        con = db.connect(scratch.params_for(base_params, name))
        try:
            tables = con.run("SELECT count(*) FROM pg_tables WHERE schemaname = 'oap'")[0][0]
            cols = con.run("SELECT count(*) FROM information_schema.columns c JOIN pg_tables t "
                           "ON t.schemaname = c.table_schema AND t.tablename = c.table_name WHERE c.table_schema = 'oap'")[0][0]
            fks = con.run("SELECT count(*) FROM pg_constraint WHERE contype = 'f' AND connamespace = 'oap'::regnamespace")[0][0]
            rows = con.run("SELECT version, name, sha256 FROM oap.schema_migrations ORDER BY version")
        finally:
            con.close()
        assert tables == 85                                   # 0050 adds app_records and retires the fourteen app tables into it (3.0.3 app storage, D.5805: they are views over it now); schema v1 has 55 tables; 0049 lab_welcome and lab_welcome_files (#157 step 4); 0048 lab_entitlements, lab_staff, labportal_requests and labportal_messages (#157 step 3); 0047 labs, lab_teams, lab_admins and lab_web_names (#157 R8 to R13); 0045 store_sent (#111 R74); 0042 sealed_records (#103 R115 (3)); 0039 corrections (#103 R104); 0038 drafts (#103 R96); 0034 end_date_warnings (#103 R113); 0032 refused_tries (#103 R108); 0029 access_index (#103 R107); 0028 write_lock and write_lock_credentials (#103 R115); 0027 access_grants and access_grant_codes (#103 R114); 0019 store_requests; 0020 changes five defaults only; 0003 adds sync_stops; 0005 saml_replay; 0006 three team-archive tables; 0008 six for packages and the record; 0015 application_sessions; 0016 outside_addresses; 0017 unit_ceilings, units, unit_sharing; 0018 identifier_rules, sequences, record_identifiers; 0026 request_numbers (#103 R37)
        assert cols == 776                                    # 0050 adds 14 (app_records) and retires 114 (the fourteen app tables' columns, now views over app_records, D.5805); v1's 526; 0049 adds 20 (lab_welcome's 11 and lab_welcome_files' 9, #157 step 4); 0048 adds 33 (the four LabPortal tables and lab_teams.is_client, #157 step 3); 0047 adds 18 (the four lab tables, #157); 0046 adds 1 (sealed_records.seal, D.4151); 0045 adds 13 (store_sent's 12 and store_requests.by_host, #111 R74); 0042 adds 11 (sealed_records, #103 R115 (3)); 0041 adds 1 (refused_tries.payload, #103 R115 (5)); 0039 adds 11 (corrections, #103 R104); 0038 adds 7 (drafts, #103 R96); 0034 adds 6 (end_date_warnings, #103 R113); 0032 adds 13 (refused_tries, #103 R108); 0029 adds 4 (access_index, #103 R107); 0028 adds 20 (the installation write lock, #103 R115); 0027 adds 31 (access grants, #103 R114); 0026 adds 8 (request_numbers, #103 R37); 0025 adds 1 (api_keys.expires_at); 0024 adds 1 (idp_sources.signing_cert); 0019 adds 13; 0003 adds 7 in sync_stops and 2 more; 0004 adds 1; 0005 adds 2; 0006 adds 12; 0008 adds 42; 0010 adds 1; 0011 adds 1; 0015 adds 9; 0016 adds 8; 0017 adds 27; 0018 adds 15
        # 0002 adds functions and a trigger, no table or column
        assert fks > 60
        files = migrate.files()
        assert [(r[0], r[1], r[2]) for r in rows] == [(f["version"], f["name"], f["sha256"]) for f in files]  # each applied once, with its hash
        assert migrate.migrate(scratch.params_for(base_params, name), log=lambda *_: None) == []   # once only


def test_fresh_build_equals_a_migrated_database(base_params):
    """Migrations are reproducible: two databases built from the migrations compare equal, and a change
    typed by hand into one of them is found."""
    with scratch.scratch(base_params, suffix="m2_%d" % os.getpid()) as target:
        same, rep = scratch.compare_fresh(base_params, target, suffix="f1_%d" % os.getpid())
        assert same, rep["diff"][:40]
        assert rep["tables_fresh"] == rep["tables_target"] == 85
        con = db.connect(scratch.params_for(base_params, target))
        try:
            con.run("ALTER TABLE oap.tags ADD COLUMN hand_typed integer")   # scratch only: proves the check bites
        finally:
            con.close()
        same, rep = scratch.compare_fresh(base_params, target, suffix="f2_%d" % os.getpid())
        assert not same and any("hand_typed" in line for line in rep["diff"])


def _copy_migrations(tmp_path):
    d = tmp_path / "migrations"
    shutil.copytree(migrate.MIGRATIONS_DIR, d)
    return str(d)


def test_runner_refuses_changed_missing_and_late_files(base_params, tmp_path):
    with scratch.scratch(base_params, suffix="m3_%d" % os.getpid()) as name:
        p = scratch.params_for(base_params, name)
        d = _copy_migrations(tmp_path)
        with open(os.path.join(d, "0001_schema_v1.sql"), "a") as fh:
            fh.write("\n-- edited after it was applied\n")
        with pytest.raises(migrate.MigrationError, match="changed after it was applied"):
            migrate.migrate(p, d, log=lambda *_: None)
        os.remove(os.path.join(d, "0001_schema_v1.sql"))
        with pytest.raises(migrate.MigrationError, match="file is missing"):
            migrate.migrate(p, d, log=lambda *_: None)
        d2 = _copy_migrations(tmp_path / "late")
        with open(os.path.join(d2, "0000_late.sql"), "w") as fh:
            fh.write("SELECT 1;\n")
        with pytest.raises(migrate.MigrationError, match="numbered below"):
            migrate.migrate(p, d2, log=lambda *_: None)


def test_a_failing_migration_changes_nothing(base_params, tmp_path):
    with scratch.scratch(base_params, suffix="m4_%d" % os.getpid()) as name:
        p = scratch.params_for(base_params, name)
        d = _copy_migrations(tmp_path)
        head = max(f["version"] for f in migrate.files())
        with open(os.path.join(d, "%04d_broken.sql" % (head + 1)), "w") as fh:
            fh.write("CREATE TABLE oap.half_done (id int);\nSELECT * FROM oap.no_such_table;\n")
        with pytest.raises(db.DatabaseError):
            migrate.migrate(p, d, log=lambda *_: None)
        con = db.connect(p)
        try:
            assert con.run("SELECT to_regclass('oap.half_done') IS NULL")[0][0]
            assert con.run("SELECT max(version) FROM oap.schema_migrations")[0][0] == head
        finally:
            con.close()


def test_audit_log_is_append_only(base_params):
    """The audit log is append-only: UPDATE, DELETE and TRUNCATE on oap.audit_events each fail; rows chain."""
    with scratch.scratch(base_params, suffix="m5_%d" % os.getpid()) as name:
        con = db.connect(scratch.params_for(base_params, name))
        try:
            for i in range(3):
                con.run("SELECT oap.audit_append(CAST(:p AS jsonb))",
                        p=db.jsonb({"actor_kind": "system", "category": "test", "new_value": str(i)}))
            rows = con.run("SELECT prev_hash, hash FROM oap.audit_events ORDER BY id")
            assert rows[0][0] == b"\x00" * 32
            assert rows[1][0] == rows[0][1] and rows[2][0] == rows[1][1]
            for sql in ("UPDATE oap.audit_events SET new_value = 'x'", "DELETE FROM oap.audit_events",
                        "TRUNCATE oap.audit_events"):
                with pytest.raises(db.DatabaseError, match="append-only"):
                    con.run(sql)
        finally:
            con.close()


def test_no_scratch_database_left_behind(base_params):
    """Nothing is left behind: every scratch database this test run made is gone (the session's own
    one, oap_scratch_t<pid>, is dropped when the session ends). Every name this run makes carries
    its process id, so a parity run or another worktree's tests running at the same time do not
    make this fail."""
    pid = str(os.getpid())
    left = [n for n in scratch.leftovers(base_params) if pid in n and n != "oap_scratch_t" + pid]
    assert left == []


def test_a_killed_runs_scratch_database_is_swept_and_a_live_one_is_kept(base_params):
    """A run killed before its own drop leaves its scratch database; the next session sweeps it (conftest.sweep_abandoned).
    9999999 is above the largest process id Linux hands out (2^22), so no process by that number is running; this
    run's own process id is. Only the dead one is dropped."""
    import random
    import string
    from conftest import sweep_abandoned
    tail = "".join(random.choice(string.ascii_lowercase) for _ in range(10))     # unique, and no digits: no other process id
    dead = scratch.create(base_params, "sweep9999999_%s" % tail)
    live = scratch.create(base_params, "sweepl_%d" % os.getpid())
    try:
        gone = sweep_abandoned(base_params)
        left = scratch.leftovers(base_params)
        assert dead in gone and dead not in left
        assert live not in gone and live in left
    finally:
        for name in (dead, live):
            scratch.drop(base_params, name)
