# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - the findings' tests make, share, duplicate and request records through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names
"""Findings of a security code review on records and the audit log, one test or a few per finding, each failing on the test
copy's code. Scratch databases only."""


EXP = "/api/v2/experiments"


def _new_id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _owner_only(client, h, title):
    eid = _new_id(client.post(EXP, json={"title": title}, headers=h))
    assert client.patch("%s/%d" % (EXP, eid), json={"canread": {"base": 10}, "canwrite": {"base": 10}},
                        headers=h).status_code == 200
    return eid


def _dup(client, eid, h):
    return client.post("%s/%d" % (EXP, eid), json={"action": "duplicate"}, headers=h)


# --- F-010: duplicating a record keeps to the team's creation rules -------------------------------------------------

def test_f010_a_member_cannot_duplicate_when_the_team_lets_only_admins_create(client, world, pool):
    h = world.h("alice")
    eid = _new_id(client.post(EXP, json={"title": "F-010 source"}, headers=h))
    with pool.tx() as tx:
        tx.run("UPDATE oap.teams SET users_canwrite_experiments = false WHERE id = :t", t=world.teams["A"])
    try:
        assert client.post(EXP, json={"title": "F-010 refused"}, headers=h).status_code == 403   # create refuses
        r = _dup(client, eid, h)
        assert r.status_code == 403, r.text                                                     # and so does a copy
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.teams SET users_canwrite_experiments = true WHERE id = :t", t=world.teams["A"])
    assert _dup(client, eid, h).status_code == 201                                             # allowed again


def test_f010_a_copy_of_a_record_not_made_from_a_template_is_refused_when_the_team_forces_one(client, world, pool):
    h = world.h("alice")
    eid = _new_id(client.post(EXP, json={"title": "F-010 no template"}, headers=h))
    with pool.tx() as tx:
        tx.run("UPDATE oap.teams SET force_exp_tpl = true WHERE id = :t", t=world.teams["A"])
    try:
        r = _dup(client, eid, h)
        assert r.status_code == 400 and "template" in r.text, r.text
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.teams SET force_exp_tpl = false WHERE id = :t", t=world.teams["A"])


def test_f010_a_copy_cannot_carry_a_permission_base_the_site_does_not_allow(client, world, pool):
    h = world.h("alice")
    eid = _owner_only(client, h, "F-010 owner only base")
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('allow_permission_useronly', '0') "
               "ON CONFLICT (name) DO UPDATE SET value = '0'")
    try:
        r = _dup(client, eid, h)
        assert r.status_code == 400 and "allow_permission_useronly" in r.text, r.text
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = 'allow_permission_useronly'")
    assert _dup(client, eid, h).status_code == 201


# --- F-011: a team admin sees that a member's own list changed, never what it says ------------------------------------

def test_f011_a_team_admin_reads_no_members_todo_text_or_preference_values(client, world):
    h, ha = world.h("alice"), world.h("admin")
    secret = "F011-PRIVATE-TODO"
    assert client.post("/api/v2/todolist", json={"content": secret}, headers=h).status_code == 201
    assert client.patch("/api/v2/users/me", json={"theme_variant": "F011-PRIVATE-PREF"}, headers=h).status_code == 200
    q = {"actor": world.users["alice"], "limit": 1000}
    seen = client.get("/api/v2/oap/audit", params=q, headers=ha).json()["events"]
    mine = [e for e in seen if e["category"].startswith("todo.") or (e["target"] or "").startswith("prefs.")]
    assert mine, "the admin still sees that the events happened"
    assert "F011-PRIVATE" not in repr(seen)
    assert all(e["old_value"] is None and e["new_value"] is None and e["detail"] is None for e in mine)
    own = client.get("/api/v2/oap/audit", params=q, headers=h).json()["events"]               # the person sees it all
    assert "F011-PRIVATE-TODO" in repr(own) and "F011-PRIVATE-PREF" in repr(own)
    sysadmin = client.get("/api/v2/oap/audit", params=q, headers=world.h("sys")).json()["events"]
    assert "F011-PRIVATE-TODO" in repr(sysadmin)


def test_f011_a_team_admin_still_reads_a_members_other_events_with_no_record(client, world):
    # what must not go too far: another event of a member with no record (a key made, which a team admin answers for)
    # keeps its values for the admin
    assert client.post("/api/v2/apikeys", json={"name": "F011-KEY-NAME"}, headers=world.h("alice")).status_code == 201
    seen = client.get("/api/v2/oap/audit", params={"category": "apikey", "actor": world.users["alice"], "limit": 1000},
                      headers=world.h("admin")).json()["events"]
    assert "F011-KEY-NAME" in repr(seen)


# --- F-012: a request names its record only to who may read it ----------------------------------------------------------

def test_f012_procurement_requests_name_an_owner_only_record_only_to_its_readers(client, world, pool):
    h = world.h("alice")
    iid = _new_id(client.post("/api/v2/items", json={"title": "F-012 SECRET ITEM"}, headers=h))
    assert client.patch("/api/v2/items/%d" % iid, json={"canread": {"base": 10}, "canwrite": {"base": 10}},
                        headers=h).status_code == 200
    with pool.tx() as tx:
        rid = tx.val("SELECT rid FROM oap.records WHERE kind_id = 2 AND id = :i", i=iid)
        pr = tx.val("INSERT INTO oap.procurement_requests (team_id, requester_id, rid) VALUES (:t, :u, :r) RETURNING id",
                    t=world.teams["A"], u=world.users["alice"], r=rid)
    try:
        bob = [x for x in client.get("/api/v2/teams/current/procurement_requests", headers=world.h("bob")).json()
               if x["id"] == pr]
        assert bob and "SECRET" not in repr(bob) and bob[0]["entity_id"] is None
        alice = [x for x in client.get("/api/v2/teams/current/procurement_requests", headers=h).json() if x["id"] == pr]
        assert alice[0]["entity_title"] == "F-012 SECRET ITEM" and alice[0]["entity_id"] == iid
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.procurement_requests WHERE id = :i", i=pr)


def test_f012_request_listing_names_a_narrowed_record_only_to_its_readers(client, world):
    h = world.h("alice")
    eid = _new_id(client.post(EXP, json={"title": "F-012 SECRET ENTRY"}, headers=h))
    assert client.post("%s/%d/request_actions" % (EXP, eid), json={"target_userid": world.users["bob"],
                                                                     "target_action": 10}, headers=h).status_code == 201
    assert client.patch("%s/%d" % (EXP, eid), json={"canread": {"base": 10}, "canwrite": {"base": 10}},
                        headers=h).status_code == 200
    q = {"target_userid": world.users["bob"], "state": "all"}
    adm = [x for x in client.get("/api/v2/oap/request_actions", params=q, headers=world.h("admin")).json()
           if x["requester_userid"] == world.users["alice"]]
    assert adm and "SECRET" not in repr(adm) and all(x["entity_id"] is None for x in adm)
    own = client.get("/api/v2/oap/request_actions", params={"requester_userid": world.users["alice"], "state": "all"},
                     headers=h).json()
    assert any(x["entity_title"] == "F-012 SECRET ENTRY" and x["entity_id"] == eid for x in own)
