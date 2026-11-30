# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Migration 0021: every btree index over a char(n) column is rebuilt once, as
PostgreSQL 18.7's release notes ask, and nothing in the schema changes.

  * it finds exactly the three such indexes the schema has (idp_certs_uq, record_access's primary key and
    record_access_principal_ix), by what they are and not by name;
  * applied, each of them is a new file on disk (pg_class.relfilenode moves), and the schema compares equal before and after;
  * run a second time it does the same and fails on nothing (idempotent); the runner records it once.

Every database here is a scratch database, named oap_scratch_*, dropped by the test that made it."""
import os

from oap import db
from oap.db import migrate, scratch

MIGRATION = os.path.join(migrate.MIGRATIONS_DIR, "0021_reindex_char_btree.sql")
EXPECTED = {"oap.idp_certs_uq", "oap.record_access_pkey", "oap.record_access_principal_ix"}
FOUND = ("SELECT DISTINCT n.nspname || '.' || c.relname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
         "JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_am am ON am.oid = c.relam "
         "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey) "
         "WHERE n.nspname = 'oap' AND am.amname = 'btree' AND a.atttypid = 'bpchar'::regtype")


def _files(con):
    return dict(con.run("SELECT n.nspname || '.' || c.relname, c.relfilenode FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE n.nspname || '.' || c.relname = ANY (:n)",
                        n=sorted(EXPECTED)))


def test_the_migration_rebuilds_exactly_the_char_btree_indexes_and_changes_no_schema(base_params):
    with scratch.scratch(base_params, suffix="r21_%d" % os.getpid()) as name:
        params = scratch.params_for(base_params, name)
        con = db.connect(params)
        try:
            found = {r[0] for r in con.run(FOUND)}
            recorded = con.run("SELECT name FROM oap.schema_migrations WHERE version = 21")
            before = _files(con)
            with open(MIGRATION, encoding="utf-8") as fh:
                sql = fh.read()
            con.run("BEGIN")
            con.execute_simple(sql)                         # a second run: the step is idempotent
            con.run("COMMIT")
            after = _files(con)
        finally:
            con.close()
        assert found == EXPECTED, found
        assert [r[0] for r in recorded] == ["reindex_char_btree"]
        assert set(before) == set(after) == EXPECTED and all(before[k] != after[k] for k in EXPECTED), (before, after)
        same, rep = scratch.compare_fresh(base_params, name, suffix="r21f_%d" % os.getpid())
        assert same, rep["diff"][:40]
        assert migrate.migrate(params, log=lambda *_: None) == []          # recorded once; nothing pending


def test_the_migration_changes_nothing_but_indexes():
    with open(MIGRATION, encoding="utf-8") as fh:
        body = "\n".join(l for l in fh.read().splitlines() if not l.lstrip().startswith("--")).upper()
    for word in ("CREATE ", "ALTER ", "DROP ", "INSERT ", "UPDATE ", "DELETE ", "TRUNCATE ", "CONCURRENTLY"):
        assert word not in body, word
    assert "REINDEX INDEX" in body
