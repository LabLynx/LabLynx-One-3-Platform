# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R93 (6): after setup a built-in value is refused at EVERY later start of the API and the worker, not only by
`oap handover-check`: in a setting, in the record or in the database. A provider that can't be reached never stops a
restart, and a later administrator or provider changed the normal way need not match the record."""
import copy
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import settings as settings_mod  # noqa: E402
from oap.people import handover as H  # noqa: E402
from test_r93_handover import ENTITY, cfg_with, complete  # noqa: E402


def refused(fn, *a):
    with pytest.raises(H.HandoverRefused) as ex:
        fn(*a)
    return str(ex.value)


def test_a_built_in_setting_is_refused_at_start_and_shows_no_value(cfg, tmp_path):
    c = cfg_with(cfg, tmp_path, complete())
    for field, value in (("first_admin_email", "admin@example.com"), ("idp_metadata_url", "https://idp.example.com/md")):
        bad = settings_mod.Settings(**{**c.__dict__, field: value})
        words = refused(H.start_check, bad)
        assert "builtin" in words and "example.com" not in words
    assert H.start_check(c)["installation"] == "customer-one"


def test_a_built_in_value_in_the_database_is_refused_at_every_later_start(cfg, pool, tmp_path):
    c = cfg_with(cfg, tmp_path, complete())
    assert H.later_start_check(pool, c) is True                         # nothing built in: starts
    with pool.tx() as tx:
        i = tx.val("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('Demo', 'urn:lablynx:demo', false) RETURNING id")
    assert "builtin" in refused(H.later_start_check, pool, c)           # still set, though not on
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.idps WHERE id = :i", i=i)
        u = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                   "VALUES ('demo@lablynx.com', 'D', 'A', true, true) RETURNING id")
    assert "builtin" in refused(H.later_start_check, pool, c)
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET is_sysadmin = false WHERE id = :u", u=u)
    assert H.later_start_check(pool, c) is True


def test_a_later_start_needs_the_record_but_not_a_matching_administrator_or_provider(cfg, pool, tmp_path):
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('Changed later', 'https://new.customer.example/md', true)")
    c = cfg_with(cfg, tmp_path, complete())
    assert H.later_start_check(pool, c) is True        # a provider changed the normal way, never fetched here
    (tmp_path / "setup.json").unlink()
    with pytest.raises(H.HandoverRefused, match="can't be read"):
        H.start_check(c)                               # the record itself is still required


def test_an_installation_without_a_release_mark_keeps_its_rules(cfg, pool):
    assert H.later_start_check(pool, cfg) is None


def test_the_api_and_the_worker_refuse_a_built_in_value_at_a_later_start(cfg, pool, tmp_path, capsys, monkeypatch):
    from fastapi.testclient import TestClient
    from oap import cli
    from oap.main import create_app
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
               "VALUES ('admin@localhost', 'B', 'I', true, true)")
    c = cfg_with(cfg, tmp_path, complete())
    monkeypatch.setattr("oap.db.audit_account.start_check", lambda *a, **k: [])
    with pytest.raises(H.HandoverRefused, match="built-in"):
        with TestClient(create_app(c)):
            pass
    monkeypatch.setattr(cli, "_cfg", lambda args: c)
    monkeypatch.setattr("oap.db.audit_account.start_check", lambda *a, **k: [])
    assert cli.main(["worker", "--once"]) == 1
    assert "built-in" in capsys.readouterr().out
