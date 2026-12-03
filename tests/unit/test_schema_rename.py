# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Migration 0007 renames the platform's schema occ to oap (the terminology pass). The runner finds its
own bookkeeping before the rename (in occ), records 0007 itself after it (in oap), and finds it
again afterwards; no table's rows change; the audit chain still verifies and still grows; no
function body names the old schema; a database holding the bookkeeping in both schemas is refused.
Every database here is a scratch database, dropped by the test that made it."""
import os
import shutil

import pytest

from oap import db
from oap.audit import verify as audit_verify
from oap.db import migrate, scratch

RENAME = 7


def _migrations_before_rename(tmp_path):
    d = tmp_path / "before_0007"
    shutil.copytree(migrate.MIGRATIONS_DIR, d)
    for n in os.listdir(d):
        if n[:4].isdigit() and int(n[:4]) >= RENAME:
            os.remove(os.path.join(d, n))
    return str(d)


def _migrations_through_rename(tmp_path):
    """Up to and including 0007, so this file keeps proving 0007 alone whatever is numbered after it."""
    d = tmp_path / "through_0007"
    shutil.copytree(migrate.MIGRATIONS_DIR, d)
    for n in os.listdir(d):
        if n[:4].isdigit() and int(n[:4]) > RENAME:
            os.remove(os.path.join(d, n))
    return str(d)


def _fingerprints(con, schema):
    """Row count and an md5 of every row's text, for every table in the schema, plus each
    sequence's position. A row's text does not carry its schema's name."""
    tables = [r[0] for r in con.run("SELECT tablename FROM pg_tables WHERE schemaname = :s ORDER BY 1", s=schema)]
    out = {}
    for t in tables:
        q = 'SELECT count(*), md5(coalesce(string_agg(x::text, E\'\\n\' ORDER BY x::text), \'\')) FROM "%s"."%s" x'
        out[t] = tuple(con.run(q % (schema, t))[0])
    for name, last in con.run("SELECT sequencename, last_value FROM pg_sequences WHERE schemaname = :s", s=schema):
        out["seq:" + name] = last
    return out


def test_rename_keeps_rows_and_the_bookkeeping_is_found_on_both_sides(base_params, tmp_path):
    with scratch.scratch(base_params, suffix="r1_%d" % os.getpid(), migrated=False) as name:
        p = scratch.params_for(base_params, name)
        assert migrate.migrate(p, _migrations_before_rename(tmp_path), log=lambda *_: None) == [1, 2, 3, 4, 5, 6]
        con = db.connect(p)
        try:
            assert migrate.ledger_schema(con) == "occ"
            # some rows to carry across: a team, a person, three chained audit rows
            con.run("INSERT INTO occ.teams (name) VALUES ('Rename Lab')")
            con.run("INSERT INTO occ.users (email, firstname, lastname) VALUES ('rename@example.invalid', 'R', 'N')")
            for i in range(3):
                con.run("SELECT occ.audit_append(CAST(:p AS jsonb))",
                        p=db.jsonb({"actor_kind": "system", "category": "test", "new_value": "before %d" % i}))
            before = _fingerprints(con, "occ")
        finally:
            con.close()

        # Before: the runner reads its history from occ and sees exactly 0007 pending.
        through = _migrations_through_rename(tmp_path)
        st = migrate.status(p, through)
        assert st["current"] == 6 and st["pending"] == [RENAME] and st["problem"] is None

        assert migrate.migrate(p, through, log=lambda *_: None) == [RENAME]

        con = db.connect(p)
        try:
            schemas = {r[0] for r in con.run("SELECT nspname FROM pg_namespace WHERE nspname IN ('occ', 'oap')")}
            assert schemas == {"oap"}
            assert migrate.ledger_schema(con) == "oap"
            rows = con.run("SELECT version, name, sha256 FROM oap.schema_migrations ORDER BY version")
            assert [(r[0], r[1], r[2]) for r in rows] == [(f["version"], f["name"], f["sha256"]) for f in migrate.files(through)]
            after = _fingerprints(con, "oap")
            # nothing changed in any table, except the bookkeeping, which gained 0007's own row
            ledger_b, ledger_a = before.pop("schema_migrations"), after.pop("schema_migrations")
            assert ledger_a[0] == ledger_b[0] + 1
            assert after == before
            # no function body still names the old schema
            stale = con.run("SELECT proname FROM pg_proc WHERE pronamespace = 'oap'::regnamespace "
                            "AND prosrc ~ '\\mocc\\.'")
            assert stale == []
            # the chain verifies, and grows under the renamed functions and trigger
            assert audit_verify.verify(db.Tx(con))["ok"]
            con.run("SELECT oap.audit_append(CAST(:p AS jsonb))",
                    p=db.jsonb({"actor_kind": "system", "category": "test", "new_value": "after"}))
            res = audit_verify.verify(db.Tx(con))
            assert res["ok"] and res["checked"] == 4
            with pytest.raises(db.DatabaseError, match="oap.audit_events is append-only"):
                con.run("DELETE FROM oap.audit_events")
        finally:
            con.close()

        # After: the runner finds its history in oap; nothing is pending and nothing is applied twice.
        st = migrate.status(p, through)
        assert st["at_head"] and st["current"] == RENAME and st["pending"] == []
        assert migrate.migrate(p, through, log=lambda *_: None) == []

        # What is numbered after it still applies on top, from the bookkeeping that moved.
        later = [f["version"] for f in migrate.files() if f["version"] > RENAME]
        con = db.connect(p)          # an installation in use has a site administrator, or the update stops (#103 R92 (2))
        try:
            con.run("UPDATE oap.users SET is_sysadmin = true, validated = true WHERE email = 'rename@example.invalid'")
            con.run("INSERT INTO oap.memberships (user_id, team_id) SELECT u.id, t.id FROM oap.users u, oap.teams t "
                    "WHERE u.email = 'rename@example.invalid' AND t.name = 'Rename Lab'")
        finally:
            con.close()
        assert migrate.migrate(p, log=lambda *_: None) == later
        assert migrate.status(p)["at_head"]


def test_id_map_rename_keeps_every_row(base_params, tmp_path):
    """0009: the columns move and no row changes."""
    before = tmp_path / "before_0009"
    shutil.copytree(migrate.MIGRATIONS_DIR, before)
    for n in os.listdir(before):
        if n[:4].isdigit() and int(n[:4]) >= 9:
            os.remove(os.path.join(before, n))

    def rows(con):
        return con.run("SELECT md5(coalesce(string_agg(x::text, E'\\n' ORDER BY x::text), '')), count(*) FROM oap.id_map x")[0]

    with scratch.scratch(base_params, suffix="r3_%d" % os.getpid(), migrated=False) as name:
        p = scratch.params_for(base_params, name)
        migrate.migrate(p, str(before), log=lambda *_: None)
        con = db.connect(p)
        try:
            for i in (1, 2, 3):
                con.run("INSERT INTO oap.id_map (system, source_table, source_id, occ_table, occ_id, source_hash, occ_hash) "
                        "VALUES ('2x', 'users', :s, 'users', :s, :h, :h)", s=str(i), h=b"\x01" * 32)
            was = rows(con)
        finally:
            con.close()
        assert migrate.migrate(p, log=lambda *_: None)[0] == 9
        con = db.connect(p)
        try:
            assert rows(con) == was
            cols = {r[0] for r in con.run("SELECT column_name FROM information_schema.columns WHERE table_schema = 'oap' "
                                          "AND table_name = 'id_map'")}
            assert {"oap_table", "oap_id", "oap_hash"} <= cols and not any("occ" in c for c in cols)
            names = {r[0] for r in con.run("SELECT conname FROM pg_constraint WHERE conrelid = 'oap.id_map'::regclass")}
            assert "id_map_oap_uq" in names and not any("occ" in n for n in names)
            with pytest.raises(Exception):                                 # the unique rule came through the rename
                con.run("INSERT INTO oap.id_map (system, source_table, source_id, oap_table, oap_id, source_hash) "
                        "VALUES ('2x', 'other', '9', 'users', '1', :h)", h=b"\x01" * 32)
        finally:
            con.close()
        pool = db.Pool(p, size=1)
        try:
            with pool.tx(readonly=True) as tx:
                got = tx.all("SELECT source_id, oap_id, oap_hash FROM oap.id_map WHERE system = '2x' AND source_table = 'users' "
                             "ORDER BY source_id")
            assert [(r["source_id"], r["oap_id"], bytes(r["oap_hash"])) for r in got] == \
                [(str(i), str(i), b"\x01" * 32) for i in (1, 2, 3)]
        finally:
            pool.close()


def test_bookkeeping_in_both_schemas_is_refused(base_params):
    with scratch.scratch(base_params, suffix="r2_%d" % os.getpid()) as name:
        p = scratch.params_for(base_params, name)
        con = db.connect(p)
        try:
            con.run("CREATE SCHEMA occ")                                  # scratch only
            con.run("CREATE TABLE occ.schema_migrations (LIKE oap.schema_migrations)")
        finally:
            con.close()
        with pytest.raises(migrate.MigrationError, match="both"):
            migrate.migrate(p, log=lambda *_: None)
        st = migrate.status(p)
        assert not st["at_head"] and "both" in st["problem"]
