# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Comment-only rewording of an applied migration: an installation that recorded a listed
file's old fingerprint accepts the reworded file, and nothing else is loosened. Scratch databases only."""
import os
import shutil

import pytest

from oap import db
from oap.db import migrate, scratch

QUIET = dict(log=lambda *_: None)


def _record(params, version, sha):
    con = db.connect(params)
    try:
        con.run("UPDATE oap.schema_migrations SET sha256 = :s WHERE version = :v", s=sha, v=version)
    finally:
        con.close()


def _old(version):
    (key, pairs), = [(k, p) for k, p in migrate.REWORDED.items() if k[0] == version]
    (old, new), = pairs.items()
    return old, new


def test_every_listed_file_has_exactly_its_new_fingerprint():
    have = {(f["version"], f["name"]): f["sha256"] for f in migrate.files()}
    assert migrate.REWORDED, "the list is not empty"
    for key, pairs in migrate.REWORDED.items():
        assert key in have, key
        assert set(pairs.values()) == {have[key]}, key
        assert have[key] not in pairs, key


def test_a_fresh_install_records_the_new_fingerprint(base_params):
    with scratch.scratch(base_params, suffix="rw1_%d" % os.getpid()) as name:
        con = db.connect(scratch.params_for(base_params, name))
        try:
            rows = {r[0]: r[1] for r in con.run("SELECT version, sha256 FROM oap.schema_migrations")}
        finally:
            con.close()
        for (version, _name), pairs in migrate.REWORDED.items():
            assert rows[version] == list(pairs.values())[0]


def test_the_old_fingerprint_is_accepted_for_its_own_file_only(base_params, tmp_path):
    with scratch.scratch(base_params, suffix="rw2_%d" % os.getpid()) as name:
        p = scratch.params_for(base_params, name)
        for n in range(max(len(pairs) for pairs in migrate.REWORDED.values())):
            for (version, _name), pairs in migrate.REWORDED.items():
                olds = list(pairs)
                _record(p, version, olds[min(n, len(olds) - 1)])     # as an installation from before a rewording holds it
            assert migrate.migrate(p, **QUIET) == []         # accepted, nothing to apply
        same, rep = scratch.compare_fresh(base_params, name, suffix="rw2f_%d" % os.getpid())
        assert same, rep["diff"][:20] or (rep["migrations_fresh"], rep["migrations_target"])

        old4, new4 = _old(4)
        _record(p, 5, old4)                                  # 0004's old fingerprint on another file
        with pytest.raises(migrate.MigrationError, match="0005_.*changed after it was applied"):
            migrate.migrate(p, **QUIET)


def test_a_real_change_to_a_listed_file_is_still_refused(base_params, tmp_path):
    with scratch.scratch(base_params, suffix="rw3_%d" % os.getpid()) as name:
        p = scratch.params_for(base_params, name)
        old4, _new4 = _old(4)
        _record(p, 4, old4)
        d = str(tmp_path / "migrations")
        shutil.copytree(migrate.MIGRATIONS_DIR, d)
        f4 = [f for f in os.listdir(d) if f.startswith("0004_")][0]
        with open(os.path.join(d, f4), "a") as fh:
            fh.write("ALTER TABLE oap.api_keys ADD COLUMN planted text;\n")
        with pytest.raises(migrate.MigrationError, match="0004_.*changed after it was applied"):
            migrate.migrate(p, d, **QUIET)
        _record(p, 4, "0" * 64)                              # an unlisted fingerprint on the unchanged file
        with pytest.raises(migrate.MigrationError, match="0004_.*changed after it was applied"):
            migrate.migrate(p, **QUIET)
