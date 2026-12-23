# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names
"""D.5714: teams are kept apart. A person sees and uses nothing of a team they are not a member of, on any route: not its
statuses or categories, not a record it shared with every connected user, not its storage locations, not its name in the team
list, not its counts. A team keeps seeing another team's status or category that its own records already carry (read-only,
without that team's name), because client records are never re-pointed. A site-scope key keeps its reach. A site
administrator may set team_isolation to 0 to restore sharing between teams (one organization's teams on one installation);
each test that proves the sharing mode sets it and puts it back."""
import contextlib
import json
import os
import re

import pytest

LOOKUPS = ("experiments_status", "items_status", "experiments_categories", "resources_categories")
CATALOG = os.path.join(os.path.dirname(__file__), "..", "..", "docs", "design", "endpoints.json")
MARK = "ZQ-d5714-everyone-marker"


def _made(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rstrip("/").rsplit("/", 1)[-1])


def _set(pool, name, value):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=name)
        if value is not None:
            tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=name, v=value)


@pytest.fixture(scope="module", autouse=True)
def kept_apart(world, pool):
    """The installation's default: no team_isolation setting at all, so teams are kept apart (conftest's world sets 0)."""
    _set(pool, "team_isolation", None)
    yield
    _set(pool, "team_isolation", "0")


@contextlib.contextmanager
def sharing(pool):
    """The teams share (team_isolation 0) inside the block; back to the default (no setting: kept apart) after it."""
    _set(pool, "team_isolation", "0")
    try:
        yield
    finally:
        _set(pool, "team_isolation", None)


# ------------------------------------------------------------------------------------------- statuses and categories
@pytest.mark.parametrize("lookup", LOOKUPS)
def test_another_teams_shared_entry_is_not_offered(client, world, pool, lookup):
    path = "/api/v2/teams/current/" + lookup
    shared = _made(client.post(path, json={"name": "D5714 shared", "color": "29AEB9", "is_private": 0},
                               headers=world.h("admin")))
    theirs = client.get(path, headers=world.h("bea")).json()
    assert shared not in {x["id"] for x in theirs}, "team B is offered team A's shared entry"
    assert all(x["is_current_team"] == 1 for x in theirs)
    assert "Team A" not in json.dumps(theirs)
    r = client.get(path + "/%d" % shared, headers=world.h("bea"))
    assert r.status_code == 404, r.text
    with sharing(pool):
        assert shared in {x["id"] for x in client.get(path, headers=world.h("bea")).json()}, "the sharing mode is lost"


def _b_record_carrying(client, world, pool, kind, field, lookup_id):
    """A record of team B that carries team A's entry, as old data on a live site does (set in the database, the way it
    came to be: before the teams were kept apart)."""
    rid = _made(client.post("/api/v2/" + kind, json={"title": "D5714 carrier"}, headers=world.h("bea")))
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET %s = :l WHERE id = :i AND team_id = :t" % field, l=lookup_id, i=rid,
               t=world.teams["B"])
    return rid


@pytest.mark.parametrize("lookup,kind,field", [("experiments_status", "experiments", "status_id"),
                                               ("experiments_categories", "experiments", "category_id")])
def test_an_entry_the_teams_own_records_carry_stays_read_only_and_nameless(client, world, pool, lookup, kind, field):
    path = "/api/v2/teams/current/" + lookup
    a_entry = _made(client.post(path, json={"name": "D5714 carried", "color": "112233", "is_private": 0},
                                headers=world.h("admin")))
    rid = _b_record_carrying(client, world, pool, kind, field, a_entry)
    theirs = {x["id"]: x for x in client.get(path, headers=world.h("bea")).json()}
    assert a_entry in theirs, "team B's own record carries the entry, so the list must still show it"
    e = theirs[a_entry]
    assert e["read_only"] == 1 and e["team_name"] == "" and e["team"] == world.teams["B"]
    assert client.get(path + "/%d" % a_entry, headers=world.h("bea")).status_code == 200
    # an edit of the record may keep it
    r = client.patch("/api/v2/%s/%d" % (kind, rid), json={"title": "D5714 kept"}, headers=world.h("bea"))
    assert r.status_code == 200, r.text
    # and team B cannot change or remove team A's entry
    assert client.patch(path + "/%d" % a_entry, json={"name": "hijack"}, headers=world.h("bea")).status_code in (403, 404)
    assert client.delete(path + "/%d" % a_entry, headers=world.h("bea")).status_code in (403, 404)


def test_a_record_cannot_be_given_another_teams_entry_it_does_not_carry(client, world):
    a = _made(client.post("/api/v2/teams/current/experiments_status",
                          json={"name": "D5714 not carried", "color": "445566", "is_private": 0}, headers=world.h("admin")))
    rid = _made(client.post("/api/v2/experiments", json={"title": "D5714 b"}, headers=world.h("bea")))
    r = client.patch("/api/v2/experiments/%d" % rid, json={"status": a}, headers=world.h("bea"))
    assert r.status_code == 400, r.text


# ------------------------------------------------------------------------------------- records shared with everyone
@pytest.fixture(scope="module")
def everyone(client, world, pool):
    _set(pool, "allow_permission_organization", "1")
    h = world.h("alice")
    eid = _made(client.post("/api/v2/experiments", json={"title": MARK + " title", "body": "<p>%s body</p>" % MARK},
                            headers=h))
    r = client.patch("/api/v2/experiments/%d" % eid, json={"canread": {"base": 40}}, headers=h)
    assert r.status_code == 200, r.text
    client.post("/api/v2/experiments/%d/comments" % eid, json={"comment": MARK + " comment"}, headers=h)
    return eid


def test_a_record_shared_with_everyone_is_read_only_inside_its_team(client, world, pool, everyone):
    assert client.get("/api/v2/experiments/%d" % everyone, headers=world.h("bob")).status_code == 200
    assert client.get("/api/v2/experiments/%d" % everyone, headers=world.h("bea")).status_code in (403, 404)
    listed = client.get("/api/v2/experiments", params={"scope": "3", "limit": "500"}, headers=world.h("bea")).text
    assert MARK not in listed
    with sharing(pool):
        assert client.get("/api/v2/experiments/%d" % everyone, headers=world.h("bea")).status_code == 200


def _url(path, eid):
    subs = {"kind": "experiments", "id": str(eid), "item_id": str(eid), "rec_id": str(eid)}
    return re.sub(r"\{(\w+)(?::\w+)?\}", lambda m: subs.get(m.group(1), "1"), path)


def test_no_reading_route_shows_a_record_shared_with_everyone_to_another_team(client, world, everyone):
    with open(CATALOG, encoding="utf-8") as fh:
        entries = json.load(fh)
    leaks, called = [], 0
    for e in entries:
        if e["method"] != "GET" or e["path"].endswith("/logout") or "{token}" in e["path"]:
            continue
        url = _url(e["path"], everyone)
        for q in ({}, {"q": MARK, "scope": "3", "limit": "200", "full": "1"}):
            r = client.get(url, params=q, headers=world.h("bea"))
            called += 1
            if r.status_code < 500 and MARK in r.text:
                leaks.append((e["id"], e["path"], r.status_code))
    assert called >= 200
    assert leaks == [], leaks


def test_a_site_scope_key_keeps_its_reach(client, world, everyone):
    assert client.get("/api/v2/experiments/%d" % everyone, headers=world.h("sys_site")).status_code == 200


# ------------------------------------------------------------------------------------------------- storage locations
def test_one_teams_storage_locations_are_not_another_teams(client, world, pool):
    _set(pool, "inventory_require_edit_rights", "0")
    top = _made(client.post("/api/v2/storage_units", json={"name": "D5714 A building"}, headers=world.h("admin")))
    room = _made(client.post("/api/v2/storage_units", json={"name": "D5714 A room", "parent_id": top},
                             headers=world.h("admin")))
    a_ids = {u["id"] for u in client.get("/api/v2/storage_units", headers=world.h("alice")).json()}
    assert {top, room} <= a_ids, "team A loses its own locations"
    b = client.get("/api/v2/storage_units", headers=world.h("bea")).json()
    assert not ({top, room} & {u["id"] for u in b}), "team B is shown team A's locations"
    assert client.patch("/api/v2/storage_units/%d" % room, json={"name": "hijack"},
                        headers=world.h("bea")).status_code == 404
    assert client.delete("/api/v2/storage_units/%d" % room, headers=world.h("bea")).status_code == 404
    r = client.post("/api/v2/storage_units", json={"name": "D5714 B under A", "parent_id": top}, headers=world.h("bea"))
    assert r.status_code == 404, r.text
    mine = _made(client.post("/api/v2/storage_units", json={"name": "D5714 B shelf"}, headers=world.h("bea")))
    assert mine in {u["id"] for u in client.get("/api/v2/storage_units", headers=world.h("bea")).json()}
    assert mine not in {u["id"] for u in client.get("/api/v2/storage_units", headers=world.h("alice")).json()}
    with sharing(pool):
        assert {top, room, mine} <= {u["id"] for u in client.get("/api/v2/storage_units", headers=world.h("bea")).json()}


def test_storage_unit_teams_is_not_a_setting(client, world):
    cfg = client.get("/api/v2/config", headers=world.h("sys")).json()
    assert "storage_unit_teams" not in cfg
    assert cfg.get("team_isolation") in ("1", 1, True)


# ---------------------------------------------------------------------------------------------- team names, counts
def test_the_team_list_names_only_the_persons_own_teams(client, world, pool):
    names = {t["name"] for t in client.get("/api/v2/teams", headers=world.h("bea")).json()}
    assert names == {"Team B"}, names
    with sharing(pool):
        assert "Team A" in {t["name"] for t in client.get("/api/v2/teams", headers=world.h("bea")).json()}


def test_the_site_counts_are_the_persons_own_teams(client, world, pool):
    info = client.get("/api/v2/info", headers=world.h("bea")).json()
    assert info["teams_count"] == 1
    with sharing(pool):
        assert client.get("/api/v2/info", headers=world.h("bea")).json()["teams_count"] >= 3


# ------------------------------------------------------------------------------------------ the Platform's own API
def test_the_platforms_query_and_the_compatibility_list_agree(client, world, everyone):
    listed = {r["id"] for r in client.get("/api/v2/experiments", params={"scope": "3", "limit": "1000"},
                                          headers=world.h("bea")).json()}
    r = client.post("/api/v2/oap/query", json={"from": "entries", "select": ["id", "team"], "limit": 1000},
                    headers=world.h("bea"))
    assert r.status_code == 200, r.text
    q = r.json()
    cols = [c if isinstance(c, str) else c.get("name") for c in q["columns"]]
    rows = [dict(zip(cols, x)) for x in q["rows"]]
    assert everyone not in {x["id"] for x in rows}
    assert {x["team"] for x in rows} <= {world.teams["B"]}
    assert {x["id"] for x in rows} == listed


def test_the_platforms_teams_source_is_the_team_list(client, world):
    r = client.post("/api/v2/oap/query", json={"from": "teams", "select": ["id", "name"]}, headers=world.h("bea"))
    assert r.status_code == 200, r.text
    assert [x[1] for x in r.json()["rows"]] == ["Team B"]


def test_a_site_administrator_working_in_a_team_is_told_of_their_own_teams(client, world):
    assert {t["name"] for t in client.get("/api/v2/teams", headers=world.h("sys")).json()} == {"Team C"}
    every = client.get("/api/v2/oap/teams", headers=world.h("sys"))
    assert every.status_code == 200 and {"Team A", "Team B", "Team C"} <= {t["name"] for t in every.json()}
    assert len(client.get("/api/v2/teams", headers=world.h("sys_site")).json()) >= 3     # a site-scope key: every team


# ---------------------------------------------------------------------------------------------------------- compounds
def test_compounds_are_the_team_the_person_works_in(client, world, pool, cfg):
    from oap.auth import apikeys
    _set(pool, "compounds_require_edit_rights", "0")
    a = _made(client.post("/api/v2/compounds", json={"name": "D5714 A compound"}, headers=world.h("alice")))
    b = _made(client.post("/api/v2/compounds", json={"name": "D5714 B compound"}, headers=world.h("bea")))
    # bob joins team B too, with a key in each team: the team he works in decides
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, false) ON CONFLICT DO NOTHING",
               u=world.users["bob"], t=world.teams["B"])
        _k, in_b = apikeys.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["bob"], world.teams["B"],
                                  "bob in B", can_write=True)
    in_a = world.h("bob")
    in_b = {"Authorization": in_b}
    seen_a = {c["id"] for c in client.get("/api/v2/compounds", headers=in_a).json()}
    seen_b = {c["id"] for c in client.get("/api/v2/compounds", headers=in_b).json()}
    assert a in seen_a and b not in seen_a, "working in team A, bob sees team B's compound"
    assert b in seen_b and a not in seen_b, "working in team B, bob sees team A's compound"
    assert client.get("/api/v2/compounds/%d" % b, headers=in_a).status_code == 403
    assert client.get("/api/v2/compounds/%d" % b, headers=in_b).status_code == 200
    assert client.patch("/api/v2/compounds/%d" % b, json={"name": "x"}, headers=in_a).status_code == 403
    assert client.get("/api/v2/compounds/%d" % a, headers=world.h("bea")).status_code == 403
    assert a in {c["id"] for c in client.get("/api/v2/compounds", headers=world.h("sys_site")).json()}
    with sharing(pool):
        assert {a, b} <= {c["id"] for c in client.get("/api/v2/compounds", headers=in_a).json()}


def test_old_storage_follows_the_team_that_uses_it_and_the_team_being_worked_in(client, world, pool, cfg):
    """D.5714 follow-up (coordinator 12-23 12:34 PM): units made before teams were kept apart, used by one team's record, are
    that team's, path and all; a third team using none sees none of them, nor does a person of both teams working in the
    other; an old unit nobody uses, with nothing used under it, stays the site's."""
    from oap.auth import apikeys
    with pool.tx() as tx:
        cab = tx.val("INSERT INTO oap.storage_units (name) VALUES ('D5714 old cabinet') RETURNING id")
        shelf = tx.val("INSERT INTO oap.storage_units (name, parent_id) VALUES ('D5714 old shelf', :p) RETURNING id", p=cab)
        box = tx.val("INSERT INTO oap.storage_units (name, parent_id) VALUES ('D5714 old box', :p) RETURNING id", p=shelf)
        spare = tx.val("INSERT INTO oap.storage_units (name) VALUES ('D5714 old spare') RETURNING id")
        empty = tx.val("INSERT INTO oap.storage_units (name, parent_id) VALUES ('D5714 old empty shelf', :p) RETURNING id",
                       p=cab)
    item = _made(client.post("/api/v2/items", json={"title": "D5714 stored"}, headers=world.h("alice")))
    with pool.tx() as tx:
        rid = tx.val("SELECT rid FROM oap.records WHERE id = :i AND team_id = :t", i=item, t=world.teams["A"])
        tx.run("INSERT INTO oap.record_containers (rid, storage_unit_id) VALUES (:r, :u)", r=rid, u=box)
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, false) ON CONFLICT DO NOTHING",
               u=world.users["bob"], t=world.teams["B"])
        _k, bob_b = apikeys.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["bob"], world.teams["B"],
                                   "bob in B (units)", can_write=True)

    def seen(h):
        return {u["id"] for u in client.get("/api/v2/storage_units", headers=h).json()}

    path = {cab, shelf, box, empty}       # the empty shelf is in the cabinet team A uses: team A's
    assert path <= seen(world.h("alice")), "team A's own storage is missing"
    assert not (path & seen(world.h("bea"))), "a team that uses none of it sees team A's storage"
    assert path <= seen(world.h("bob")), "bob working in team A misses its storage"
    assert not (path & seen({"Authorization": bob_b})), "bob working in team B sees team A's storage"
    assert spare not in seen(world.h("bea")) and spare not in seen(world.h("alice")), "a unit nobody owns or uses is shown to a team"
    assert spare in seen(world.h("sys")), "a site administrator does not see a unit nobody owns or uses"
    assert client.patch("/api/v2/storage_units/%d" % cab, json={"name": "x"}, headers=world.h("bea")).status_code == 404
