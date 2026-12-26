# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Migrations 0047 to 0049 (labs, LabPortal, Welcome pages) apply to a database that is in use at 0046, and a second run
changes nothing.

A database in use at 0046 is the level every installed 3.0.3 site runs today. The scratch database is migrated with
0001 to 0046 only, given what a site in use has (a site administrator with a membership, teams, people, a lab-like client
team), then the newest files are applied: exactly 0047, 0048 and 0049 run, every row that was there is still there and
unchanged, and the new tables are empty. A second run applies nothing, and the schema and the ledger are the same as
after the first. Each test makes and drops its own scratch database."""
import os
import shutil

from oap import db
from oap.db import migrate, scratch

NEW = (47, 48, 49)
NEW_TABLES = ("labs", "lab_teams", "lab_admins", "lab_web_names", "lab_entitlements", "lab_staff",
              "labportal_requests", "labportal_messages", "lab_welcome", "lab_welcome_files")
KEPT = ("users", "teams", "memberships")


def _rows(con, table):
    return sorted(tuple(r) for r in con.run("SELECT * FROM oap.%s" % table))


def _ledger(con):
    return [tuple(r) for r in con.run("SELECT version, name, sha256 FROM oap.schema_migrations ORDER BY version")]


def test_0047_to_0049_apply_to_a_site_in_use_at_0046_and_again_change_nothing(base_params, tmp_path):
    with scratch.scratch(base_params, suffix="m4749_%d" % os.getpid(), migrated=False) as name:
        p = scratch.params_for(base_params, name)
        at_0046 = tmp_path / "at_0046"
        shutil.copytree(migrate.MIGRATIONS_DIR, at_0046)
        later = sorted(f["version"] for f in migrate.files() if f["version"] > 46)
        # newer files have their own tests (0050 app storage: test_app_storage_carry_0050.py); this one stops at 0049
        assert later[:len(NEW)] == list(NEW), later
        at_0049 = tmp_path / "at_0049"
        shutil.copytree(migrate.MIGRATIONS_DIR, at_0049)
        for f in migrate.files():
            if f["version"] > 46:
                os.remove(at_0046 / os.path.basename(f["path"]))
            if f["version"] > NEW[-1]:
                os.remove(at_0049 / os.path.basename(f["path"]))
        migrate.migrate(p, str(at_0046), log=lambda *_: None)

        con = db.connect(p)
        try:
            assert con.run("SELECT max(version) FROM oap.schema_migrations")[0][0] == 46
            admin = con.run("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                            "VALUES ('admin@example.org', 'Site', 'Admin', true, true) RETURNING id")[0][0]
            member = con.run("INSERT INTO oap.users (email, firstname, lastname, validated) "
                             "VALUES ('chemist@example.org', 'Lab', 'Chemist', true) RETURNING id")[0][0]
            teams = [con.run("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n=n)[0][0]
                     for n in ("Home team", "Ohio Lumex Lab", "Ohio Lumex - LabPortal")]
            for t in teams:
                con.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_archived) VALUES (:u, :t, true, false)",
                        u=admin, t=t)
            con.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_archived) VALUES (:u, :t, false, false)",
                    u=member, t=teams[1])
            before = {t: _rows(con, t) for t in KEPT}
            for t in NEW_TABLES:
                assert con.run("SELECT to_regclass('oap.%s')" % t)[0][0] is None, "%s exists before 0047" % t
        finally:
            con.close()

        assert migrate.migrate(p, str(at_0049), log=lambda *_: None) == list(NEW)   # exactly 0047, 0048, 0049 run
        con = db.connect(p)
        try:
            assert {t: _rows(con, t) for t in KEPT} == before                       # nothing that was there changed
            for t in NEW_TABLES:
                assert con.run("SELECT count(*) FROM oap.%s" % t)[0][0] == 0, "%s is not empty" % t
            assert con.run("SELECT column_default FROM information_schema.columns WHERE table_schema = 'oap' "
                           "AND table_name = 'lab_teams' AND column_name = 'is_client'")[0][0] == "false"
            ledger_once = _ledger(con)
        finally:
            con.close()
        schema_once = scratch.schema_dump(base_params, name)

        assert migrate.migrate(p, str(at_0049), log=lambda *_: None) == []          # again: nothing to apply
        con = db.connect(p)
        try:
            assert _ledger(con) == ledger_once
            assert {t: _rows(con, t) for t in KEPT} == before
        finally:
            con.close()
        assert scratch.schema_dump(base_params, name) == schema_once                # and no change to the structure
