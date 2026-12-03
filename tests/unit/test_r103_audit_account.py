# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R103: the platform's normal database account can't turn off, bypass or replace the audit log's protections.
The role setup (`oap secure-audit`) is run as the owner; the account is then tried on each act; a release installation
whose account can still do any of them does not start."""
import dataclasses
import os

import pytest

from oap import db
from oap.audit import writer as audit
from oap.db import audit_account as AA
from oap.people import handover

RUNTIME = "r103_runtime_%d" % os.getpid()
OWNER = "r103_owner_%d" % os.getpid()
SYSTEM = audit.Actor(kind="system")


def as_role(cfg, role, size=1):
    p = cfg.db_params()
    p["user"] = role
    return db.Pool(p, size=size)


def release_cfg(cfg):
    return dataclasses.replace(cfg, extra=dict(cfg.extra or {}, OAP_SETUP_RECORD_FILE="/x/setup.json"))


@pytest.fixture(scope="module")
def roles(pool, cfg):
    """Two plain login roles. The runtime role starts as the install leaves it by default: owner of the objects."""
    with pool.tx() as tx:
        for r in (RUNTIME, OWNER):
            tx.run("DROP ROLE IF EXISTS " + db.ident(r, {RUNTIME, OWNER}))
            tx.run("CREATE ROLE " + db.ident(r, {RUNTIME, OWNER}) + " LOGIN")
        tx.run("ALTER SCHEMA oap OWNER TO " + RUNTIME)
        for t in AA.TABLES:
            tx.run("ALTER TABLE oap." + db.ident(t, AA.TABLES) + " OWNER TO " + RUNTIME)
        for f in AA.FUNCTIONS:
            tx.run("ALTER FUNCTION oap." + db.ident(f, AA.FUNCTIONS) + " OWNER TO " + RUNTIME)
    yield
    with pool.tx() as tx:
        tx.run("REASSIGN OWNED BY " + OWNER + " TO CURRENT_USER")
        tx.run("REASSIGN OWNED BY " + RUNTIME + " TO CURRENT_USER")
        tx.run("DROP OWNED BY " + OWNER)
        tx.run("DROP OWNED BY " + RUNTIME)
        tx.run("DROP ROLE " + OWNER)
        tx.run("DROP ROLE " + RUNTIME)


def test_the_constants_are_the_whole_audit_log(pool):
    with pool.tx(readonly=True) as tx:
        tables = {r["relname"] for r in tx.all("SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                                               "WHERE n.nspname = 'oap' AND c.relname LIKE 'audit%' AND c.relkind = 'r'")}
        seqs = {r["relname"] for r in tx.all("SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                                             "WHERE n.nspname = 'oap' AND c.relname LIKE 'audit%' AND c.relkind = 'S'")}
        fns = {r["f"] for r in tx.all("SELECT p.proname || '(' || oidvectortypes(p.proargtypes) || ')' AS f "
                                      "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                                      "WHERE n.nspname = 'oap' AND p.proname LIKE 'audit%'")}
        trg = {(r["t"], r["g"]) for r in tx.all("SELECT c.relname AS t, g.tgname AS g FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid "
                                                "WHERE NOT g.tgisinternal AND c.relnamespace = 'oap'::regnamespace AND c.relname LIKE 'audit%'")}
    assert tables == set(AA.TABLES)
    assert seqs == set(AA.SEQUENCES)
    assert fns == set(AA.FUNCTIONS)
    assert trg == set(AA.TRIGGERS)


def test_an_account_that_owns_the_objects_can_turn_every_protection_off(roles, cfg):
    p = as_role(cfg, RUNTIME)
    try:
        allowed = set(AA.try_each(p))
        found = {c for c, _w in AA.problems(p)}
    finally:
        p.close()
    assert {"disable_triggers", "disable_trigger", "drop_trigger", "replace_function", "replace_chain", "drop_table",
            "update_row", "delete_row"} <= allowed
    assert {"owns_table", "owns_function", "owns_schema", "table_right"} <= found


def test_a_superuser_is_found_even_by_the_catalog_alone(pool):
    with pool.tx(readonly=True) as tx:
        assert "superuser" in {c for c, _w in AA.gaps(tx)}


def test_a_release_installation_whose_account_can_do_it_does_not_start(roles, cfg):
    p = as_role(cfg, RUNTIME)
    try:
        with pytest.raises(handover.HandoverRefused, match="R103"):
            AA.start_check(p, release_cfg(cfg))
        assert AA.start_check(p, cfg) == []          # not a release installation: nothing is asked
    finally:
        p.close()


def test_the_role_setup_leaves_the_account_able_to_do_none_of_it_and_the_platform_still_works(roles, cfg, pool):
    done = AA.secure(pool, RUNTIME, OWNER)
    assert done
    p = as_role(cfg, RUNTIME)
    try:
        assert AA.try_each(p) == []
        assert AA.problems(p) == []
        assert AA.start_check(p, release_cfg(cfg)) == []
        with p.tx() as tx:                                   # the platform's own use of the log: add and read
            audit.write(tx, SYSTEM, "config.update", target="r103", new="1", at_once=True)
        with p.tx(readonly=True) as tx:
            assert tx.val("SELECT count(*) FROM oap.audit_events WHERE target = 'r103'") == 1
            assert tx.val("SELECT count(*) FROM oap.audit_checkpoints") >= 0
        for sql in ("UPDATE oap.audit_events SET new_value = 'x'", "DELETE FROM oap.audit_events",
                    "TRUNCATE oap.audit_events"):
            with pytest.raises(Exception):
                with p.tx() as tx:
                    tx.run(sql)
    finally:
        p.close()


def test_the_owner_is_not_the_platforms_account_and_the_audit_objects_belong_to_it(roles, pool):
    with pool.tx(readonly=True) as tx:
        owners = {r["o"] for r in tx.all(
            "SELECT pg_get_userbyid(relowner) AS o FROM pg_class WHERE oid IN ('oap.audit_events'::regclass, "
            "'oap.audit_checkpoints'::regclass, 'oap.audit_events_id_seq'::regclass)")}
        fn_owner = {r["o"] for r in tx.all("SELECT pg_get_userbyid(proowner) AS o FROM pg_proc WHERE proname LIKE 'audit%' "
                                           "AND pronamespace = 'oap'::regnamespace")}
    assert owners == {OWNER} and fn_owner == {OWNER}


def test_the_setup_refuses_a_superuser_a_missing_role_and_the_owner_as_the_platforms_account(roles, pool):
    with pool.tx(readonly=True) as tx:
        me = tx.val("SELECT current_user")
    with pytest.raises(AA.Gaps, match="superuser"):
        AA.secure(pool, me, OWNER)
    with pytest.raises(AA.Gaps, match="does not exist"):
        AA.secure(pool, "r103_nobody", OWNER)
    with pytest.raises(AA.Gaps, match="can't be"):
        AA.secure(pool, RUNTIME, RUNTIME)
    with pytest.raises(ValueError):
        AA.secure(pool, "Bad Name; drop", OWNER)


def test_the_commands_report_and_exit_by_the_result(roles, cfg, capsys, monkeypatch, tmp_path):
    from oap import cli
    args = type("A", (), {"cmd": "audit-protection-check"})()
    c = dataclasses.replace(cfg, database_url=cfg.database_url)
    p = cfg.db_params()
    p["user"] = RUNTIME
    monkeypatch.setattr(type(c), "db_params", lambda self: dict(p))
    assert cli.audit_account_command(c, args) == 0
    assert '"protected": true' in capsys.readouterr().out
