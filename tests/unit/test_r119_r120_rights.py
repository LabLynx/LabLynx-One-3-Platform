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


# ------------------------------------------------------------------------- R120: every create checks the switch
import os  # noqa: E402
import re  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@contextlib.contextmanager
def switched_off(pool, world, field, team="A"):
    with pool.tx() as tx:
        tx.run("UPDATE oap.teams SET %s = false WHERE id = :t" % field, t=world.teams[team])   # this test's own constants
    try:
        yield
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.teams SET %s = true WHERE id = :t" % field, t=world.teams[team])


def _count(pool, kind_id):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.records WHERE kind_id = :k", k=kind_id)


@pytest.mark.parametrize("kind,field,kind_id", [("experiments", "users_canwrite_experiments", 1),
                                                 ("items", "users_canwrite_resources", 2)])
def test_r120_with_the_switch_off_a_member_creates_nothing_by_any_route_and_a_team_admin_still_can(
        client, world, pool, kind, field, kind_id):
    made = client.post("/api/v2/%s" % kind, json={"title": "before the switch"}, headers=world.h("alice"))
    assert made.status_code == 201, made.text
    src = int(made.headers["location"].rsplit("/", 1)[1])
    ok = client.post("/api/v2/import", files={"file": ("in.csv", b"Title\nimported while on\n")},
                     data={"entity_type": kind}, headers=world.h("alice"))
    assert ok.status_code == 201, ok.text                                       # the import works with the switch on
    with switched_off(pool, world, field):
        before = _count(pool, kind_id)
        assert client.post("/api/v2/%s" % kind, json={"title": "direct"}, headers=world.h("alice")).status_code == 403
        assert client.post("/api/v2/%s/%d" % (kind, src), json={"action": "duplicate"},
                           headers=world.h("alice")).status_code == 403
        r = client.post("/api/v2/import", files={"file": ("in.csv", b"Title\nimported\n")}, data={"entity_type": kind},
                        headers=world.h("alice"))
        assert r.status_code in (400, 403)
        assert _count(pool, kind_id) == before                                  # nothing made
        assert client.post("/api/v2/%s" % kind, json={"title": "by the admin"},
                           headers=world.h("admin")).status_code == 201


def test_r120_records_are_made_only_where_the_switch_is_checked():
    """Every INSERT into oap.records is in create() or duplicate(), and each checks CREATE_SETTING first; imports and
    every other path go through create()."""
    text = open(os.path.join(REPO, "oap", "records", "service.py"), encoding="utf-8").read()
    funcs = re.split(r"\n(?=def )", text)
    inserting = [f.split("(")[0][4:] for f in funcs if "INSERT INTO oap.records " in f or "INSERT INTO oap.records\n" in f]
    assert sorted(inserting) == ["create", "duplicate"], inserting
    for f in funcs:
        if f.startswith(("def create(", "def duplicate(")):
            assert f.index("CREATE_SETTING") < f.index("INSERT INTO oap.records")
    for root, _dirs, files in os.walk(os.path.join(REPO, "oap")):
        for name in files:
            if name.endswith(".py") and not (root.endswith(os.path.join("oap", "records")) and name == "service.py"):
                with open(os.path.join(root, name), encoding="utf-8") as fh:
                    assert "INSERT INTO oap.records " not in fh.read(), name


def test_r120_a_site_administrator_who_is_a_regular_member_follows_the_members_rule(client, world, pool, cfg):
    from oap.auth import apikeys
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, false) ON CONFLICT DO NOTHING",
               u=world.users["sys"], t=world.teams["A"])
        _kid, key = apikeys.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["sys"], world.teams["A"],
                                   "sys in A", can_write=True)
    h = {"Authorization": key}
    try:
        assert client.post("/api/v2/experiments", json={"title": "sysadmin in A, on"}, headers=h).status_code == 201
        with switched_off(pool, world, "users_canwrite_experiments"):
            r = client.post("/api/v2/experiments", json={"title": "sysadmin in A, off"}, headers=h)
            assert r.status_code == 403 and "Only team admins" in r.text, r.text
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=world.users["sys"],
                   t=world.teams["A"])


# ---------------------------------------------------------------- R119: who sees the rights on USR-01 and USR-02
RIGHTS = ("can_manage_compounds", "can_manage_inventory_locations")


def _row(rows, uid):
    return next(r for r in rows if r["userid"] == uid)


def test_r119_the_rights_show_only_to_who_reads_the_accounts_administration_fields(client, world):
    bob = world.users["bob"]
    # a co-member who doesn't administer bob: his row in USR-01 is a name only, and USR-02 refuses
    row = _row(client.get("/api/v2/users", headers=world.h("alice")).json(), bob)
    assert not set(RIGHTS) & set(row) and "email" not in row
    assert client.get(USERS % bob, headers=world.h("alice")).status_code == 403
    # his team's administrator, a site administrator and bob himself read them on both
    for who in ("admin", "sys", "bob"):
        listed = _row(client.get("/api/v2/users", headers=world.h(who)).json(), bob)
        one = client.get(USERS % bob if who != "bob" else "/api/v2/users/me", headers=world.h(who)).json()
        assert set(RIGHTS) <= set(listed) and set(RIGHTS) <= set(one), who


@pytest.mark.parametrize("field", RIGHTS)
def test_r119_each_change_is_audited_with_who_whose_which_and_old_and_new(client, world, pool, field):
    bob = world.users["bob"]
    assert client.patch(USERS % bob, json={field: 1}, headers=world.h("sys")).status_code == 200
    with pool.tx(readonly=True) as tx:
        row = tx.one("SELECT actor_user_id, target, old_value, new_value, detail, at FROM oap.audit_events "
                     "WHERE target LIKE :t ORDER BY id DESC LIMIT 1", t="%" + field + "%")
    assert row is not None and row["actor_user_id"] == world.users["sys"] and row["at"] is not None
    assert (row["old_value"], row["new_value"]) in (("0", "1"), ("false", "true")), row
    assert row["target"] == field and (row["detail"] or {}).get("userid") == bob         # which right, whose
    client.patch(USERS % bob, json={field: 0}, headers=world.h("sys"))


@pytest.mark.parametrize("setting,right,path,body", [
    ("inventory_require_edit_rights", "can_manage_inventory_locations", "/api/v2/storage_units", {"name": "R119 shelf"}),
    ("compounds_require_edit_rights", "can_manage_compounds", "/api/v2/compounds", {"name": "R119 compound"})])
def test_r119_with_the_setting_on_the_routes_check_the_saved_right(client, world, pool, setting, right, path, body):
    bob = world.users["bob"]
    assert client.patch(CONFIG, json={setting: "1"}, headers=world.h("sys")).status_code == 200
    try:
        assert client.post(path, json=body, headers=world.h("bob")).status_code == 403
        assert client.patch(USERS % bob, json={right: 1}, headers=world.h("sys")).status_code == 200
        assert client.post(path, json=body, headers=world.h("bob")).status_code == 201
    finally:
        client.patch(CONFIG, json={setting: "0"}, headers=world.h("sys"))
        client.patch(USERS % bob, json={right: 0}, headers=world.h("sys"))
