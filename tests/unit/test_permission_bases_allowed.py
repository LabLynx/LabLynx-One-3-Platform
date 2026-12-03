# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""The allow_permission_* site settings limit which bases a record's read and write permissions may be
set to. With one off, setting that base is refused and changes nothing, for a create and for a change;
the other bases still succeed; turned on again, it succeeds. Each setting is on unless set to 0."""
import pytest

SETTINGS = {50: "allow_permission_full", 40: "allow_permission_organization", 30: "allow_permission_team",
            20: "allow_permission_user", 10: "allow_permission_useronly"}


@pytest.fixture
def setting(client, world):
    changed = []

    def set_(name, v):
        r = client.patch("/api/v2/config", json={name: v}, headers=world.h("sys"))
        assert r.status_code == 200, r.text
        changed.append(name)
    yield set_
    for name in changed:
        client.patch("/api/v2/config", json={name: "1"}, headers=world.h("sys"))


def new_entry(client, world, **body):
    return client.post("/api/v2/experiments", json=dict({"title": "bases"}, **body), headers=world.h("alice"))


def entry(client, world, eid):
    return client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice")).json()


def test_every_setting_is_on_unless_set(client, world):
    cfg = client.get("/api/v2/config", headers=world.h("sys")).json()
    assert all(cfg[name] == "1" for name in SETTINGS.values())


@pytest.mark.parametrize("base", sorted(SETTINGS))
@pytest.mark.parametrize("field", ["canread", "canwrite"])
def test_an_off_setting_refuses_its_base_on_a_change_and_the_others_still_succeed(client, world, setting, base, field):
    r = new_entry(client, world)
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    other = 30 if base != 30 else 20
    assert client.patch("/api/v2/experiments/%d" % eid, json={field: {"base": other}},
                        headers=world.h("alice")).status_code == 200
    setting(SETTINGS[base], "0")
    before = entry(client, world, eid)
    r = client.patch("/api/v2/experiments/%d" % eid, json={field: {"base": base}, "title": "changed"},
                     headers=world.h("alice"))
    assert r.status_code == 400 and SETTINGS[base] in r.text, r.text
    after = entry(client, world, eid)
    assert after[field + "_base"] == other and after["title"] == before["title"]
    for ok in sorted(set(SETTINGS) - {base}):
        r = client.patch("/api/v2/experiments/%d" % eid, json={field: {"base": ok}}, headers=world.h("alice"))
        assert r.status_code == 200, (ok, r.text)
    setting(SETTINGS[base], "1")
    r = client.patch("/api/v2/experiments/%d" % eid, json={field: {"base": base}}, headers=world.h("alice"))
    assert r.status_code == 200 and entry(client, world, eid)[field + "_base"] == base


def test_an_off_setting_refuses_its_base_on_a_create(client, world, pool, setting):
    setting("allow_permission_full", "0")
    with pool.tx(readonly=True) as tx:
        n = tx.val("SELECT count(*) FROM oap.records")
    r = new_entry(client, world, canread={"base": 50})
    assert r.status_code == 400, r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.records") == n
    r = new_entry(client, world, canread={"base": 40})
    assert r.status_code == 201, r.text
    setting("allow_permission_full", "1")
    assert new_entry(client, world, canread={"base": 50}).status_code == 201


def test_a_record_that_already_has_the_base_keeps_it_and_its_lists_can_change(client, world, setting):
    r = new_entry(client, world, canread={"base": 40})
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    setting("allow_permission_organization", "0")
    r = client.patch("/api/v2/experiments/%d" % eid, json={"canread": {"base": 40, "users": [world.users["bob"]]}},
                     headers=world.h("alice"))
    assert r.status_code == 200, r.text
    assert entry(client, world, eid)["canread_base"] == 40
