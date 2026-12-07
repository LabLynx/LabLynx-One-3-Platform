# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R97 (1), R92 (1), (5), step 5.12: `oap mint-key` makes no standing key on a release installation. With a setup
record a key, site-wide or not, is made only under an approved access grant (test_r92_only_granted_keys.py has the
grant's side); the refused try is recorded. With no setup record the command works as before and its audit entry names
the operator and the scope. A made key and a refused try are recorded in one shape (cli._key_detail)."""
import json

import pytest

from oap import cli

SHAPE = {"command", "by", "operator", "userid", "team_id", "site_scope", "can_write"}


@pytest.fixture
def release(cfg):
    cfg.extra["OAP_SETUP_RECORD_FILE"] = "/nonexistent/setup.json"
    yield cfg
    cfg.extra.pop("OAP_SETUP_RECORD_FILE", None)


@pytest.fixture
def plain(cfg):
    saved = cfg.extra.pop("OAP_SETUP_RECORD_FILE", None)
    yield cfg
    if saved is not None:
        cfg.extra["OAP_SETUP_RECORD_FILE"] = saved


def _d(v):
    return v if isinstance(v, dict) else json.loads(v)


def _row(pool, kid):
    with pool.tx(readonly=True) as tx:
        return tx.one("SELECT site_scope, expires_at, revoked_at FROM oap.api_keys WHERE id = :k", k=kid)


def _audit(pool, kid):
    with pool.tx(readonly=True) as tx:
        return _d(tx.val("SELECT detail FROM oap.audit_events WHERE category = 'apikey.create' "
                         "AND (detail->>'api_key_id')::int = :k", k=kid))


def _last_refusal(pool):
    with pool.tx(readonly=True) as tx:
        return _d(tx.val("SELECT detail FROM oap.audit_events WHERE category = 'apikey.refused' ORDER BY id DESC LIMIT 1"))


@pytest.mark.parametrize("site_scope", [True, False])
def test_no_key_without_a_grant_on_a_release_installation(release, pool, world, tmp_path, site_scope):
    kf = tmp_path / "standing.key"
    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT count(*) FROM oap.api_keys")
    with pytest.raises(SystemExit, match="only under an approved access grant"):
        cli.mint_key(release, world.users["sys"], world.teams["C"], "standing", str(kf), site_scope=site_scope,
                     operator="Pat Operator")
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.api_keys") == before
    assert not kf.exists()
    d = _last_refusal(pool)
    assert d["operator"] == "Pat Operator" and d["site_scope"] is site_scope and d["refused"] is True


def test_without_a_setup_record_the_command_works_as_before_and_names_the_operator_and_scope(plain, pool, world, tmp_path):
    out = cli.mint_key(plain, world.users["sys"], world.teams["C"], "tooling", str(tmp_path / "k"), site_scope=True)
    row = _row(pool, out["api_key_id"])
    assert row["site_scope"] and row["expires_at"] is None
    d = _audit(pool, out["api_key_id"])
    assert d["site_scope"] is True and d["operator"] and d["by"] == "command"


def test_a_made_key_and_a_refused_try_are_recorded_in_one_shape(cfg, pool, world, tmp_path):
    saved = cfg.extra.pop("OAP_SETUP_RECORD_FILE", None)
    try:
        out = cli.mint_key(cfg, world.users["alice"], world.teams["A"], "svc", str(tmp_path / "k1"), operator="Pat")
        made = _audit(pool, out["api_key_id"])
        cfg.extra["OAP_SETUP_RECORD_FILE"] = "/nonexistent/setup.json"
        with pytest.raises(SystemExit):
            cli.mint_key(cfg, world.users["alice"], world.teams["A"], "svc", str(tmp_path / "k2"), operator="Pat")
        refused = _last_refusal(pool)
    finally:
        cfg.extra.pop("OAP_SETUP_RECORD_FILE", None)
        if saved is not None:
            cfg.extra["OAP_SETUP_RECORD_FILE"] = saved
    assert SHAPE <= set(made) and SHAPE <= set(refused)
    for k in SHAPE - {"command"}:
        assert made[k] == refused[k], k
    assert made["command"] == "oap mint-key" and refused["command"] == "oap mint-key without --grant"


def test_the_command_line_takes_the_operator_name_and_refuses_without_a_grant(release, world, pool, tmp_path,
                                                                             monkeypatch):
    monkeypatch.setattr(cli, "_cfg", lambda args: release)
    base = ["mint-key", "--user", str(world.users["sys"]), "--team", str(world.teams["C"]), "--name", "x"]
    for extra, kf in ((["--site-scope"], tmp_path / "k1"), ([], tmp_path / "k2")):
        with pytest.raises(SystemExit, match="approved access grant"):
            cli.main(base + ["--key-file", str(kf), "--operator", "Pat"] + extra)
        assert not kf.exists()
        assert _last_refusal(pool)["operator"] == "Pat"
