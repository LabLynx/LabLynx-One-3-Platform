# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""How LabLynx OAP stores records and application definitions, as one fingerprint per table (#103 R112, Charter 11.3).

    ~/.local/venvs/oap/bin/python tests/records_storage.py --write     write docs/design/records-storage-baseline.json

A table's fingerprint is the SHA-256 of its stored form: every column (name, type, null rule, default, identity,
generated), every constraint (name and definition), every trigger and every unique index that backs no constraint. Plain
indexes are left out: they change how fast a list is found, never what is stored. The baseline holds the fingerprints of
schema v1 (docs/design/schema.sql, as migration 0001 makes it, the schema named oap as 0007 names it) and the migrations, if any, that an approved
specification named as changing them. The check applies the migrations one at a time to a scratch database and compares."""
import hashlib
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
BASELINE = os.path.join(REPO, "docs", "design", "records-storage-baseline.json")

# The records and the application definitions (kinds, categories, statuses), and everything a record holds.
TABLES = ("record_kinds", "categories", "statuses", "records", "record_access", "tags", "record_tags", "favorite_tags",
          "record_links", "comments", "steps", "file_blobs", "uploads", "revisions", "edit_locks", "pins",
          "request_actions", "signatures", "timestamps", "events", "resource_booking", "storage_units",
          "record_containers", "compounds", "record_compounds", "procurement_requests", "todo_items")

_COLUMNS = ("SELECT a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull, coalesce(pg_get_expr(d.adbin, d.adrelid), ''), "
            "a.attidentity::text, a.attgenerated::text FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum "
            "WHERE n.nspname IN ('oap', 'occ') AND c.relname = :t AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attname")
_CONSTRAINTS = ("SELECT k.conname, pg_get_constraintdef(k.oid) FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid "
                "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname IN ('oap', 'occ') AND c.relname = :t ORDER BY k.conname")
_TRIGGERS = ("SELECT g.tgname, pg_get_triggerdef(g.oid) FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid "
             "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname IN ('oap', 'occ') AND c.relname = :t AND NOT g.tgisinternal "
             "ORDER BY g.tgname")
_UNIQUES = ("SELECT i.indexrelid::regclass::text, pg_get_indexdef(i.indexrelid) FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname IN ('oap', 'occ') AND c.relname = :t AND i.indisunique "
            "AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid) ORDER BY 1")


def _same(value):
    """A value as text, with schema v1's own name for the schema (occ) read as the name 0007 gave it (oap)."""
    return str(value).replace("occ.", "oap.")


def fingerprints(con):
    """{table: sha256 hex} for each of TABLES that exists in the oap schema."""
    out = {}
    for t in TABLES:
        cols = [list(map(_same, r)) for r in con.run(_COLUMNS, t=t)]
        if not cols:
            continue
        form = {"columns": cols, "constraints": [list(map(_same, r)) for r in con.run(_CONSTRAINTS, t=t)],
                "triggers": [list(map(_same, r)) for r in con.run(_TRIGGERS, t=t)],
                "unique_indexes": [list(map(_same, r)) for r in con.run(_UNIQUES, t=t)]}
        out[t] = "form-" + hashlib.sha256(json.dumps(form, sort_keys=True).encode()).hexdigest()
    return out


def after_each_migration(base_params, directory=None, only_after=None):
    """Apply the migrations one at a time to a scratch database; {version: fingerprints after it}."""
    from oap.db import connect, migrate, scratch
    files = migrate.files(directory) if directory else migrate.files()
    result = {}
    name = scratch.create(base_params, "recstore_%d" % os.getpid())
    try:
        params = scratch.params_for(base_params, name)
        work = tempfile.mkdtemp(prefix="recstore")
        try:
            for f in files:
                shutil.copy(f["path"], work)
                migrate.migrate(params, directory=work, log=lambda *_: None)
                con = connect(params)
                try:
                    con.run("SET search_path = pg_catalog, public")      # every name shows its schema, the same way each time
                    result[f["version"]] = fingerprints(con)
                finally:
                    con.close()
        finally:
            shutil.rmtree(work, ignore_errors=True)
    finally:
        scratch.drop(base_params, name)
    return result


def changes(steps, approved):
    """The migrations (after schema v1, 0001) that changed a table's stored form with no approved
    specification named for them. steps: {version: fingerprints}; approved: {"0010": "#103 R.."}."""
    bad, prev = [], None
    for v in sorted(steps):
        if prev is not None and steps[v] != steps[prev] and not approved.get("%04d" % v):
            bad.append(v)
        prev = v
    return bad


def main():
    from oap import settings as settings_mod
    base = settings_mod.load(env_file="/nonexistent").db_params()
    steps = after_each_migration(base)
    head = steps[max(steps)]
    doc = {"_what": "The stored form of records and application definitions: schema v1 as migration 0001 makes it (its schema named oap, as 0007 names it). "
                    "Each table's fingerprint is made by tests/records_storage.py. A migration that changes one needs an "
                    "approved specification named in approved_changes (#103 R112, Charter 11.3 and 3.7).",
           "tables": head, "approved_changes": {}}
    with open(BASELINE, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print("wrote", BASELINE, len(head), "tables")


if __name__ == "__main__":
    if "--write" in sys.argv:
        main()
