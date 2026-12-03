# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R93 (7): 1.0.0 is installed new only. An update from 0.2.0 or 0.3.x is refused in plain words with nothing changed.
A restore and each later update check (5) against the settings, the record, every provider and account and whether each
account has signed in: refused if the record is missing, or a built-in value is still set or active, including a first
administrator account that was never used."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import cli, db  # noqa: E402
from oap.db import migrate  # noqa: E402
from oap.people import handover as H  # noqa: E402
from test_r93_handover import ENTITY, cfg_with, complete  # noqa: E402

FIRST = "first.admin@customer.example"


def checks(problems):
    return {c for c, _w in problems}


@pytest.fixture()
def installed(cfg, pool):
    """A customer installation in use: a provider, the first administrator who has signed in, the new-line marker."""
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.user_identities")
        tx.run("DELETE FROM oap.idps")
        tx.run("DELETE FROM oap.site_config WHERE name = 'installed_new_with'")
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('installed_new_with', '1.0.0')")
        tx.run("DELETE FROM oap.users WHERE lower(email) IN (:a, 'admin@example.com', 'demo@lablynx.com')", a=FIRST)
        iid = tx.val("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('Customer', :e, true) RETURNING id", e=ENTITY)
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                     "VALUES (:e, 'First', 'Admin', true, true) RETURNING id", e=FIRST)
        tx.run("INSERT INTO oap.user_identities (user_id, idp_id, name_id, email_at_idp) VALUES (:u, :i, 'n1', :e)",
               u=uid, i=iid, e=FIRST)
    return iid, uid


def run(pool, cfg, tmp_path, rec="good", **kw):
    c = cfg_with(cfg, tmp_path, complete() if rec == "good" else rec)
    return H.restore_or_update_problems(pool, c, **kw)


def test_a_new_database_is_marked_new_and_an_update_does_not_mark_it(cfg, pool, tmp_path):
    import shutil
    from oap.db import scratch
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT value FROM oap.site_config WHERE name = 'installed_new_with'") == "1.0.0"
    early = tmp_path / "early"
    early.mkdir()
    for f in sorted(os.listdir(migrate.MIGRATIONS_DIR))[:8]:
        shutil.copy(os.path.join(migrate.MIGRATIONS_DIR, f), early / f)
    with scratch.scratch(cfg.db_params(), suffix="r93b_%d" % os.getpid(), migrated=False) as name:
        params = scratch.params_for(cfg.db_params(), name)
        migrate.migrate(params, directory=str(early), log=lambda *_: None)      # made from nothing: marked new
        con = migrate.connect(params)
        try:
            assert con.run("SELECT value FROM oap.site_config WHERE name = 'installed_new_with'") == [["1.0.0"]]
            con.run("DELETE FROM oap.site_config WHERE name = 'installed_new_with'")
        finally:
            con.close()
        migrate.migrate(params, log=lambda *_: None)                            # an update: no marker is made
        con = migrate.connect(params)
        try:
            assert con.run("SELECT value FROM oap.site_config WHERE name = 'installed_new_with'") == []
        finally:
            con.close()


def test_an_update_from_0_2_0_or_0_3_x_is_refused_with_plain_words_and_nothing_changed(cfg, pool, installed, tmp_path):
    ok = run(pool, cfg, tmp_path, update=True, from_version="1.0.0")
    assert ok == []
    for v in ("0.2.0", "0.3.0", "0.3.17"):
        bad = run(pool, cfg, tmp_path, update=True, from_version=v)
        assert checks(bad) == {"update_from"} and "installed new only" in bad[0][1]
    with pool.tx() as tx:                                      # an installation in use that was never made new by this line
        tx.run("DELETE FROM oap.site_config WHERE name = 'installed_new_with'")
    assert checks(run(pool, cfg, tmp_path, update=True)) == {"update_from"}
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('installed_new_with', '0.3.2')")
    assert checks(run(pool, cfg, tmp_path, update=True)) == {"update_from"}
    assert checks(run(pool, cfg, tmp_path, update=False)) == set()      # a restore isn't an update


def test_the_migrate_command_refuses_an_old_line_installation_before_changing_anything(cfg, pool, installed, tmp_path,
                                                                                         capsys, monkeypatch):
    c = cfg_with(cfg, tmp_path, complete())
    monkeypatch.setattr(cli, "_cfg", lambda args: c)
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = 'installed_new_with'")
        tx.run("DELETE FROM oap.schema_migrations WHERE version = (SELECT max(version) FROM oap.schema_migrations)")
    before = migrate.status(cfg.db_params())["pending"]
    assert cli.main(["migrate"]) == 1
    assert "installed new only" in capsys.readouterr().out
    assert migrate.status(cfg.db_params())["pending"] == before             # nothing applied


def test_no_record_refuses_a_restore_and_an_update(cfg, pool, installed, tmp_path):
    c = cfg_with(cfg, tmp_path, None)
    for update in (False, True):
        assert checks(H.restore_or_update_problems(pool, c, update=update)) == {"record"}


def test_a_built_in_provider_or_account_still_set_refuses_even_when_not_on(cfg, pool, installed, tmp_path):
    iid, uid = installed
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('Demo', 'urn:lablynx:demo', false)")
    assert checks(run(pool, cfg, tmp_path)) == {"builtin"}
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.idps WHERE entityid = 'urn:lablynx:demo'")
        tx.run("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
               "VALUES ('admin@example.com', 'B', 'I', true, true)")
    assert checks(run(pool, cfg, tmp_path, update=True)) == {"builtin"}
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.users WHERE email = 'admin@example.com'")
    assert run(pool, cfg, tmp_path, update=True) == []


def test_a_built_in_setting_or_a_bad_record_refuses_and_a_later_provider_does_not(cfg, pool, installed, tmp_path):
    rec = complete()
    del rec["emergency_process"]
    assert "emergency_process" in checks(run(pool, cfg, tmp_path, rec=rec))
    c = cfg_with(cfg, tmp_path, complete())
    import dataclasses
    c2 = dataclasses.replace(c, first_admin_email="admin@localhost")
    assert checks(H.restore_or_update_problems(pool, c2)) == {"builtin"}
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('Later', 'https://later.customer.example/md', true)")
    assert run(pool, cfg, tmp_path) == []          # a provider changed the normal way needn't match the record


def test_a_first_administrator_account_that_was_never_used_is_refused(cfg, pool, installed, tmp_path):
    iid, uid = installed
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.user_identities WHERE user_id = :u", u=uid)
    bad = run(pool, cfg, tmp_path, update=True)
    assert checks(bad) == {"first_admin"} and "never been used" in bad[0][1] and FIRST not in json.dumps(bad)
    assert checks(run(pool, cfg, tmp_path)) == {"first_admin"}


def test_the_two_commands_print_what_failed_and_change_nothing(cfg, pool, installed, tmp_path, capsys):
    c = cfg_with(cfg, tmp_path, complete())
    assert cli.restore_update_check_command(c, False) == 0
    assert json.loads(capsys.readouterr().out) == {"ok": True, "failed": []}
    assert cli.restore_update_check_command(c, True, "0.3.1") == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False and [f["check"] for f in out["failed"]] == ["update_from"]
    src = open(cli.__file__, encoding="utf-8").read()
    assert 'sub.add_parser("restore-check")' in src and 'sub.add_parser("update-check")' in src
