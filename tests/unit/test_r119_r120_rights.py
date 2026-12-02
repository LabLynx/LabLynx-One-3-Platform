# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R119 (rights to edit storage locations and compounds) and R120 (who can create records in a team): the
catalog's existing fields are used (can_manage_inventory_locations, can_manage_compounds; users_canwrite_experiments,
users_canwrite_resources), and their rules hold."""
import contextlib

import pytest

USERS = "/api/v2/users/%d"
TEAMS = "/api/v2/teams/%d"
CONFIG = "/api/v2/config"


@contextlib.contextmanager
def read_only(pool, world, exempt=("sys", "admin")):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
        for who in exempt:
            tx.run("UPDATE oap.users SET write_exempt = true WHERE id = :u", u=world.users[who])
    try:
        yield
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")
            for who in exempt:
                tx.run("UPDATE oap.users SET write_exempt = false WHERE id = :u", u=world.users[who])


def _audit(pool, category_like, target=None):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT category, target, old_value, new_value, actor_user_id FROM oap.audit_events "
                      "WHERE category LIKE :c ORDER BY id DESC LIMIT 5", c=category_like)


@pytest.mark.parametrize("field", ["can_manage_compounds", "can_manage_inventory_locations"])
def test_r119_only_a_site_administrator_changes_a_right_and_a_new_account_has_neither(client, world, pool, field):
    uid = world.users["bob"]
    assert client.get(USERS % uid, headers=world.h("sys")).json()[field] == 0          # a new account has neither
    assert client.patch(USERS % uid, json={field: 1}, headers=world.h("admin")).status_code == 403   # a team admin can't
    assert client.patch(USERS % uid, json={field: 1}, headers=world.h("bob")).status_code == 403     # nor the person
    r = client.patch(USERS % uid, json={field: 1}, headers=world.h("sys"))
    assert r.status_code == 200 and r.json()[field] == 1
    client.patch(USERS % uid, json={field: 0}, headers=world.h("sys"))


@pytest.mark.parametrize("field", ["can_manage_compounds", "can_manage_inventory_locations"])
def test_r119_read_only_refuses_a_rights_change_for_everyone_write_exempt_included(client, world, pool, field):
    uid = world.users["bob"]
    with read_only(pool, world):
        r = client.patch(USERS % uid, json={field: 1, "firstname": "Bob"}, headers=world.h("sys"))
        assert r.status_code == 403
        assert client.get(USERS % uid, headers=world.h("sys")).json()[field] == 0       # nothing changed
        # a change of another field alone still follows the usual read-only rule (write_exempt may)
        assert client.patch(USERS % uid, json={"firstname": "Bob"}, headers=world.h("sys")).status_code == 200


@pytest.mark.parametrize("setting", ["inventory_require_edit_rights", "compounds_require_edit_rights"])
def test_r119_read_only_refuses_the_require_setting_for_everyone(client, world, pool, setting):
    with read_only(pool, world):
        assert client.patch(CONFIG, json={setting: "1"}, headers=world.h("sys")).status_code == 403
    r = client.patch(CONFIG, json={setting: "0"}, headers=world.h("sys"))
    assert r.status_code == 200


@pytest.mark.parametrize("field", ["users_canwrite_experiments", "users_canwrite_resources"])
def test_r120_a_team_admin_changes_the_switch_others_cant_and_read_only_refuses_everyone(client, world, pool, field):
    tid = world.teams["A"]
    assert client.patch(TEAMS % tid, json={field: 0}, headers=world.h("alice")).status_code == 403   # a member can't
    assert client.patch(TEAMS % tid, json={field: 0}, headers=world.h("bea")).status_code == 403     # another team's
    with read_only(pool, world):
        assert client.patch(TEAMS % tid, json={field: 0}, headers=world.h("admin")).status_code == 403
        assert client.patch(TEAMS % tid, json={field: 0, "announcement": "x"},
                            headers=world.h("sys")).status_code == 403
    assert client.get(TEAMS % tid, headers=world.h("admin")).json()[field] == 1
    r = client.patch(TEAMS % tid, json={field: 0}, headers=world.h("admin"))
    assert r.status_code == 200 and r.json()[field] == 0
    assert client.patch(TEAMS % tid, json={field: 1}, headers=world.h("sys")).status_code == 200


def test_r120_both_switches_are_on_for_a_new_team(pool):
    with pool.tx() as tx:
        tid = tx.val("INSERT INTO oap.teams (name) VALUES ('R120 new team') RETURNING id")
        row = tx.one("SELECT users_canwrite_experiments, users_canwrite_resources FROM oap.teams WHERE id = :t", t=tid)
    assert row["users_canwrite_experiments"] and row["users_canwrite_resources"]
