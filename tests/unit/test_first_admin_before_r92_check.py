# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R92 (2) with R93: a database that is in use, has no active site administrator and never had a first one made (the
state after the demo data copy, #137 R71 (4)) starts when OAP_FIRST_ADMIN_EMAIL names the account to make; every other
database without an administrator is still refused. Scratch database only; touches no live system."""
import dataclasses
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import start  # noqa: E402
from oap.people import lastadmin  # noqa: E402

PEPPER = lambda: b"p" * 32  # noqa: E731


@pytest.fixture(autouse=True)
def copied(pool, world):
    """People, no administrator, no first-admin flag: as a copy of demo data leaves it."""
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET is_sysadmin = false")
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=start.FIRST_ADMIN_DONE)
    yield


def conf(cfg, email):
    return dataclasses.replace(cfg, first_admin_email=email)


def admins(pool):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT id, email FROM oap.users WHERE is_sysadmin")


def test_a_named_new_account_becomes_the_first_administrator(cfg, pool):
    done = start.run(conf(cfg, " New.Boss@Example.com "), pool, PEPPER)
    assert done["first_admin"]
    with pool.tx(readonly=True) as tx:
        uid = done["first_admin"]
        assert tx.val("SELECT email FROM oap.users WHERE id = :u AND is_sysadmin AND validated", u=uid) == "new.boss@example.com"
        assert tx.val("SELECT count(*) FROM oap.memberships WHERE user_id = :u AND team_id = (SELECT min(id) FROM oap.teams)",
                      u=uid) == 1
        assert tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=start.FIRST_ADMIN_DONE) == str(uid)
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE target = 'is_sysadmin' AND detail->>'userid' = :u",
                      u=str(uid)) >= 1
        assert lastadmin.counts(tx)[0] >= 1
    start.administrator_check(pool)          # and the installation now has one


def test_a_copied_account_with_that_email_becomes_it_without_a_second_account(cfg, pool, world):
    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT count(*) FROM oap.users")
    start.run(conf(cfg, "ALICE@example.com"), pool, PEPPER)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.users") == before
        assert tx.val("SELECT is_sysadmin FROM oap.users WHERE id = :u", u=world.users["alice"]) is True
    assert [r["id"] for r in admins(pool)] == [world.users["alice"]]


def test_still_refused_when_the_first_administrator_was_made_before(cfg, pool):
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, '1')", n=start.FIRST_ADMIN_DONE)
    with pytest.raises(start.NoAdministrator):
        start.run(conf(cfg, "alice@example.com"), pool, PEPPER)
    assert admins(pool) == []


@pytest.mark.parametrize("email", ["", "   ", "not-an-address"])
def test_still_refused_without_a_valid_address(cfg, pool, email):
    with pytest.raises(start.NoAdministrator):
        start.run(conf(cfg, email), pool, PEPPER)
    assert admins(pool) == []


def test_the_migration_check_follows_the_same_rule(cfg, pool):
    from oap.db import migrate
    con = migrate.connect(cfg.db_params())
    try:
        assert migrate.no_active_administrator(con)
        assert migrate.first_admin_will_be_made(con, "alice@example.com")
        assert not migrate.first_admin_will_be_made(con, "")
        assert not migrate.first_admin_will_be_made(con, "nope")
    finally:
        con.close()
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, '1')", n=start.FIRST_ADMIN_DONE)
    con = migrate.connect(cfg.db_params())
    try:
        assert not migrate.first_admin_will_be_made(con, "alice@example.com")
    finally:
        con.close()
