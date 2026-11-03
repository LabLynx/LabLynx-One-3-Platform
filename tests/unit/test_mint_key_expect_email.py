# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A key made for a service from the command line names its account by id and by address, so a wrong id is refused
instead of signing a person's name to everything the service does."""
import pytest

from oap import cli


def test_a_matching_address_makes_the_key(cfg, pool, world, tmp_path):
    kf = str(tmp_path / "check.key")
    out = cli.mint_key(cfg, world.users["sys"], world.teams["C"], "checks", kf, expect_email="SYS@example.com")
    assert out["key_file"] == kf and open(kf).read().strip()
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT user_id FROM oap.api_keys WHERE id = :k", k=out["api_key_id"]) == world.users["sys"]


def test_another_address_is_refused_and_no_key_is_made(cfg, pool, world, tmp_path):
    kf = tmp_path / "check.key"
    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT count(*) FROM oap.api_keys")
    with pytest.raises(SystemExit, match="is not service@example.com"):
        cli.mint_key(cfg, world.users["sys"], world.teams["C"], "checks", str(kf), expect_email="service@example.com")
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.api_keys") == before
    assert not kf.exists()


def test_without_the_address_the_command_works_as_before(cfg, world, tmp_path):
    out = cli.mint_key(cfg, world.users["alice"], world.teams["A"], "plain", str(tmp_path / "k"))
    assert out["api_key_id"]
