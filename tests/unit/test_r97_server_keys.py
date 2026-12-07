# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R97 (1), R92 (1), (5), step 5.12: `oap mint-key` makes no standing key on a release installation. With a setup
record a site-wide key is made only under an approved access grant; a key the command does make ends and its audit row
names the operator and the scope. With no setup record the command works as before and its audit row names them too."""
import json

import pytest

from oap import cli


@pytest.fixture
def release(cfg):
    cfg.extra["OAP_SETUP_RECORD_FILE"] = "/nonexistent/setup.json"
    yield cfg
    cfg.extra.pop("OAP_SETUP_RECORD_FILE", None)


def _row(pool, kid):
    with pool.tx(readonly=True) as tx:
        return tx.one("SELECT site_scope, expires_at, revoked_at FROM oap.api_keys WHERE id = :k", k=kid)


def _audit(pool, kid):
    with pool.tx(readonly=True) as tx:
        v = tx.val("SELECT detail FROM oap.audit_events WHERE category = 'apikey.create' "
                   "AND (detail->>'api_key_id')::int = :k", k=kid)
    return v if isinstance(v, dict) else json.loads(v)


def test_a_site_wide_key_without_a_grant_is_refused_on_a_release_installation(release, pool, world, tmp_path):
    kf = tmp_path / "site.key"
    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT count(*) FROM oap.api_keys")
    with pytest.raises(SystemExit, match="only under an approved access grant"):
        cli.mint_key(release, world.users["sys"], world.teams["C"], "standing", str(kf), site_scope=True)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.api_keys") == before
    assert not kf.exists()


def test_a_key_made_on_a_release_installation_ends_and_names_the_operator(release, pool, world, tmp_path):
    out = cli.mint_key(release, world.users["alice"], world.teams["A"], "svc", str(tmp_path / "k"), operator="Pat Operator")
    row = _row(pool, out["api_key_id"])
    assert row["expires_at"] is not None
    with pool.tx(readonly=True) as tx:
        days = (row["expires_at"] - tx.val("SELECT now()")).days
    assert 364 <= days <= 365                     # the site's most days (365 when nothing is set)
    d = _audit(pool, out["api_key_id"])
    assert d["operator"] == "Pat Operator" and d["site_scope"] is False and d["valid_until"]


def test_the_end_follows_the_sites_own_limit_and_never_means_no_end(release, pool, world, tmp_path):
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('api_key_max_days', '30') "
               "ON CONFLICT (name) DO UPDATE SET value = '30'")
    try:
        out = cli.mint_key(release, world.users["alice"], world.teams["A"], "short", str(tmp_path / "k30"))
        with pool.tx(readonly=True) as tx:
            assert 29 <= (_row(pool, out["api_key_id"])["expires_at"] - tx.val("SELECT now()")).days <= 30
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'api_key_max_days'")     # the site allows no end
        out = cli.mint_key(release, world.users["alice"], world.teams["A"], "noend", str(tmp_path / "k0"))
        assert _row(pool, out["api_key_id"])["expires_at"] is not None       # a server-made key on a release always ends
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = 'api_key_max_days'")


def test_without_a_setup_record_the_command_works_as_before_and_names_the_operator_and_scope(cfg, pool, world, tmp_path):
    out = cli.mint_key(cfg, world.users["sys"], world.teams["C"], "tooling", str(tmp_path / "k"), site_scope=True)
    row = _row(pool, out["api_key_id"])
    assert row["site_scope"] and row["expires_at"] is None
    d = _audit(pool, out["api_key_id"])
    assert d["site_scope"] is True and d["operator"] and d["by"] == "command"


def test_the_command_line_takes_the_operator_name_and_refuses_a_site_key_without_a_grant(release, world, pool, tmp_path,
                                                                                         monkeypatch):
    monkeypatch.setattr(cli, "_cfg", lambda args: release)
    base = ["mint-key", "--user", str(world.users["sys"]), "--team", str(world.teams["C"]), "--name", "x"]
    with pytest.raises(SystemExit, match="approved access grant"):
        cli.main(base + ["--key-file", str(tmp_path / "k1"), "--site-scope", "--operator", "Pat"])
    assert not (tmp_path / "k1").exists()
    cli.main(base + ["--key-file", str(tmp_path / "k2"), "--operator", "Pat"])
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT detail->>'operator' FROM oap.audit_events WHERE category = 'apikey.create' "
                      "ORDER BY id DESC LIMIT 1") == "Pat"
