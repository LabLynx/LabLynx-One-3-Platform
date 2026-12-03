# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""A person changes their own first name, last name and email address only when the site setting
allow_users_change_identity allows it. A sysadmin still can. The refusal changes nothing, not even the
other fields sent with it. The email address was already a sysadmin's change alone, so a person's
own change to it answers 403 at either setting. (Sign-in never changes a name or address from the assertion:
test_signin_binding.py, a bound person whose provider address changes.)"""
import pytest

FIELDS = (("firstname", "Renamed"), ("lastname", "Renamed"), ("email", "renamed@example.com"))


@pytest.fixture
def allowed(client, world):
    def set_(v):
        r = client.patch("/api/v2/config", json={"allow_users_change_identity": v}, headers=world.h("sys"))
        assert r.status_code == 200, r.text
    yield set_
    set_("0")


def me(client, world, who):
    return client.get("/api/v2/users/me", headers=world.h(who)).json()


def test_the_setting_is_off_unless_set(client, world):
    assert client.get("/api/v2/config", headers=world.h("sys")).json()["allow_users_change_identity"] == "0"


@pytest.mark.parametrize("path", ["me", "own number"])
@pytest.mark.parametrize("field,value", FIELDS)
def test_at_0_a_person_cannot_change_their_own_identity(client, world, pool, allowed, path, field, value):
    allowed("0")
    target = "me" if path == "me" else str(world.users["bob"])
    before = me(client, world, "bob")
    with pool.tx(readonly=True) as tx:
        events = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'user.update'")
    r = client.patch("/api/v2/users/" + target, json={field: value, "limit_nb": 33}, headers=world.h("bob"))
    assert r.status_code == 403, r.text
    after = me(client, world, "bob")
    assert after[field] == before[field] and after.get("limit_nb") == before.get("limit_nb")
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'user.update'") == events


def test_at_0_sending_the_same_name_back_is_not_a_change(client, world, allowed):
    allowed("0")
    cur = me(client, world, "bob")
    r = client.patch("/api/v2/users/me", json={"firstname": cur["firstname"], "lastname": cur["lastname"],
                                                "limit_nb": 20}, headers=world.h("bob"))
    assert r.status_code == 200, r.text


def test_at_1_a_person_can_change_their_own_name(client, world, allowed):
    allowed("1")
    for target in ("me", str(world.users["bob"])):
        r = client.patch("/api/v2/users/" + target, json={"firstname": "Robert-" + target[:2], "lastname": "Tested"},
                         headers=world.h("bob"))
        assert r.status_code == 200, r.text
        assert r.json()["firstname"] == "Robert-" + target[:2]
    client.patch("/api/v2/users/me", json={"firstname": "Bob", "lastname": "Test"}, headers=world.h("bob"))


def test_at_1_the_email_address_is_still_a_sysadmin_change(client, world, allowed):
    """Who may change an account is unchanged: the address was always a sysadmin's to change."""
    allowed("1")
    r = client.patch("/api/v2/users/me", json={"email": "bobby@example.com"}, headers=world.h("bob"))
    assert r.status_code == 403


def test_at_0_a_sysadmin_still_can(client, world, allowed):
    allowed("0")
    sys_ = world.users["sys"]
    r = client.patch("/api/v2/users/me", json={"firstname": "Sysop"}, headers=world.h("sys"))
    assert r.status_code == 200 and r.json()["firstname"] == "Sysop"
    r = client.patch("/api/v2/users/%d" % world.users["bob"], json={"lastname": "ByAdmin"}, headers=world.h("sys"))
    assert r.status_code == 200 and r.json()["lastname"] == "ByAdmin"
    r = client.patch("/api/v2/users/%d" % sys_, json={"email": "sysop@example.com"}, headers=world.h("sys"))
    assert r.status_code == 200
    client.patch("/api/v2/users/%d" % sys_, json={"email": "sys@example.com", "firstname": "Sys"}, headers=world.h("sys"))
    client.patch("/api/v2/users/%d" % world.users["bob"], json={"lastname": "Test"}, headers=world.h("sys"))
