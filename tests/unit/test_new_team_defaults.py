# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: elab-facing - these team settings keep the earlier product's column names, which the Compatibility API reads and writes as they are
"""Migration 0020: a new team lets its members do what a new 2.x team does.

Every users_canwrite_* setting of a team made after 0020 starts on, as on 2.x. A team that existed before 0020 keeps
exactly the settings it had. Each test runs on a scratch database it makes and drops."""
import os
import shutil

from oap import db
from oap.db import migrate, scratch

CANWRITE = ("users_canwrite_experiments", "users_canwrite_experiments_categories", "users_canwrite_experiments_status",
            "users_canwrite_experiments_templates", "users_canwrite_resources", "users_canwrite_resources_categories",
            "users_canwrite_resources_status", "users_canwrite_resources_templates")
CHANGED = ("users_canwrite_experiments_categories", "users_canwrite_experiments_status",
           "users_canwrite_resources_categories", "users_canwrite_resources_status", "users_canwrite_resources_templates")
MIGRATION = "0020_new_team_defaults_match_2x.sql"


def _settings(con, tid):
    row = con.run("SELECT %s FROM oap.teams WHERE id = :t" % ", ".join(CANWRITE), t=tid)[0]
    return dict(zip(CANWRITE, row))


def test_a_new_team_starts_with_every_member_permission_on(base_params):
    with scratch.scratch(base_params, suffix="ntd1_%d" % os.getpid()) as name:
        con = db.connect(scratch.params_for(base_params, name))
        try:
            tid = con.run("INSERT INTO oap.teams (name) VALUES ('New after 0020') RETURNING id")[0][0]
            assert _settings(con, tid) == {c: True for c in CANWRITE}
        finally:
            con.close()


def test_a_team_made_before_0020_keeps_its_settings(base_params, tmp_path):
    with scratch.scratch(base_params, suffix="ntd2_%d" % os.getpid(), migrated=False) as name:
        p = scratch.params_for(base_params, name)
        before = tmp_path / "before"
        shutil.copytree(migrate.MIGRATIONS_DIR, before)
        os.remove(before / MIGRATION)
        later = sorted(f["version"] for f in migrate.files() if f["version"] > 20)   # 0021 on: removed too, or 0020 is "late"
        for f in migrate.files():
            if f["version"] in later:
                os.remove(before / os.path.basename(f["path"]))
        migrate.migrate(p, str(before), log=lambda *_: None)
        con = db.connect(p)
        try:
            old = con.run("INSERT INTO oap.teams (name) VALUES ('Made before 0020') RETURNING id")[0][0]
            assert all(v is False for c, v in _settings(con, old).items() if c in CHANGED)   # schema v1's defaults
            mixed = con.run("INSERT INTO oap.teams (name, users_canwrite_resources_templates, users_canwrite_experiments) "
                            "VALUES ('Set by an admin', true, false) RETURNING id")[0][0]
            had = {t: _settings(con, t) for t in (old, mixed)}
        finally:
            con.close()
        assert migrate.migrate(p, log=lambda *_: None) == [20] + later            # 0020 applied now, and any after it
        con = db.connect(p)
        try:
            assert {t: _settings(con, t) for t in (old, mixed)} == had          # existing teams unchanged
            new = con.run("INSERT INTO oap.teams (name) VALUES ('Made after 0020') RETURNING id")[0][0]
            assert _settings(con, new) == {c: True for c in CANWRITE}
            assert con.run("SELECT max(version) FROM oap.schema_migrations")[0][0] == max([20] + later)
        finally:
            con.close()
