# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server (no network, no other product)
# oap-vocabulary: compatibility-api - drives the platform's added entries next to the Compatibility API's lookup paths
"""A8 for 3 alone (#103 R111, R12): the platform's own added entries are in its contract and each probe passes on it.

The contract holds entries and probes for reordering statuses and categories (X-01, probe oap.lookup-reorder), reading
the audit log (X-02, oap.audit-read), switching team (X-05, oap.team-switch) and sign-out (X-06 and WEB-04,
oap.signout). Each entry is in the contract and in the published endpoint catalog with the same method and path, the
running platform serves that route, and each probe the contract names for it is run here on a scratch platform and
passes. A probe the contract names that this file does not run fails the file, so a new probe cannot be added
untested. Nothing here is read from, or compared with, any other system.
"""
import json
import os
import re

import pytest

from oap.auth import apikeys, sessions

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ENTRIES = {"X-01": "oap.lookup-reorder", "X-02": "oap.audit-read", "X-05": "oap.team-switch", "X-06": "oap.signout",
           "WEB-04": "oap.signout"}


def _load(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return {e["id"]: e for e in json.load(fh)}


CONTRACT = _load("docs", "api-contract.json")
CATALOG = _load("docs", "design", "endpoints.json")


def test_each_added_entry_is_in_the_contract_and_the_catalog_with_its_probe():
    for entry, probe in ENTRIES.items():
        c, k = CONTRACT.get(entry), CATALOG.get(entry)
        assert c and k, entry
        assert (c["method"], c["path"]) == (k["method"], k["path"]), entry
        assert probe in c["probes"] and probe in k["probes"], entry


def test_every_probe_the_contract_names_for_these_entries_is_run_here():
    named = {p for e in ENTRIES for p in CONTRACT[e]["probes"]}
    assert named == set(ENTRIES.values()), named ^ set(ENTRIES.values())


def test_the_running_platform_serves_each_added_route(client):
    shape = lambda path: re.sub(r"\{[^}]*\}", "{}", path)
    served = {shape(k): {m.lower() for m in v} for k, v in client.get("/api/v2/openapi.json").json()["paths"].items()}
    for entry in ENTRIES:
        if entry == "WEB-04":
            continue                                 # the single-logout address is a browser route, not an API document one
        got = served.get(shape(CONTRACT[entry]["path"]), set())
        assert CONTRACT[entry]["method"].lower() in got, entry


def _audit(pool, category):
    with pool.tx() as tx:
        return tx.all("SELECT * FROM oap.audit_events WHERE category = :c ORDER BY id", c=category)


def test_probe_lookup_reorder(client, world, pool):
    h, team = world.h("admin"), world.teams["A"]
    for lookup, own in (("experiments_status", "entries_status"), ("items_status", "items_status"),
                        ("experiments_categories", "entries_categories"), ("items_categories", "items_categories")):
        made = []
        for n in ("probe one", "probe two", "probe three"):
            r = client.post("/api/v2/teams/current/%s" % lookup, json={"name": n, "color": "29AEB9"}, headers=h)
            made.append(int(r.headers["location"].rsplit("/", 1)[-1]))
        live = [x["id"] for x in client.get("/api/v2/teams/current/%s" % lookup, headers=h).json()]
        want = [x for x in live if x not in made] + [made[2], made[0], made[1]]
        r = client.put("/api/v2/oap/teams/%d/%s/order" % (team, own), json={"ids": want}, headers=h)
        assert r.status_code == 200 and [x["id"] for x in r.json()] == want, lookup
        assert [x["id"] for x in client.get("/api/v2/teams/current/%s" % lookup, headers=h).json()] == want   # the read-back
        # a list that leaves one entry out, names one twice or names a stranger changes nothing and answers 400
        for bad in (want[:-1], want + [want[0]], want + [10 ** 9]):
            assert client.put("/api/v2/oap/teams/%d/%s/order" % (team, own), json={"ids": bad}, headers=h).status_code == 400
        assert [x["id"] for x in client.get("/api/v2/teams/current/%s" % lookup, headers=h).json()] == want
    assert client.put("/api/v2/oap/teams/%d/entries_status/order" % team, json={"ids": []},
                      headers=world.h("out")).status_code == 403            # a person who is not in that team
    assert client.put("/api/v2/oap/teams/%d/entries_status/order" % team, json={"ids": []}).status_code == 401
    assert _audit(pool, "team.experiments_status.reorder")


def test_probe_audit_read(client, world):
    r = client.get("/api/v2/oap/audit", params={"limit": 5}, headers=world.h("sys"))
    assert r.status_code == 200 and set(r.json()) >= {"events", "next"}
    row = r.json()["events"][0]
    for field in ("id", "at", "actor_kind", "category", "kind", "team_id"):
        assert field in row, field
    mine = client.get("/api/v2/oap/audit", params={"category": "team.experiments_status.reorder"}, headers=world.h("sys"))
    assert mine.status_code == 200 and mine.json()["events"] and all(
        e["category"] == "team.experiments_status.reorder" for e in mine.json()["events"])
    assert client.get("/api/v2/oap/audit", params={"limit": 1001}, headers=world.h("sys")).status_code == 400
    cat = {"category": "team.experiments_status.reorder"}
    # the contract's reach: sysadmin all, team admin the own team's, others only what concerns records they can read
    assert client.get("/api/v2/oap/audit", params=cat, headers=world.h("admin")).json()["events"]
    for who in ("alice", "bea"):
        assert client.get("/api/v2/oap/audit", params=cat, headers=world.h(who)).json()["events"] == [], who
    assert client.get("/api/v2/oap/audit").status_code == 401


@pytest.fixture
def jar(cfg, world, pool):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t) ON CONFLICT DO NOTHING",
               u=world.users["bea"], t=world.teams["C"])
        cookie = sessions.create(tx, pepper, world.users["bea"], world.teams["B"])
    s = {sessions.COOKIE: cookie}
    return s, sessions.csrf_token_for(pepper, cookie)


def test_probe_team_switch(client, world, pool, jar):
    cookies, token = jar
    h = {"X-CSRF-Token": token}
    assert client.patch("/api/v2/oap/session", json={"team": world.teams["A"]}, cookies=cookies, headers=h).status_code == 403
    r = client.patch("/api/v2/oap/session", json={"team": world.teams["C"]}, cookies=cookies, headers=h)
    assert r.status_code == 200 and r.json()["team"] == world.teams["C"]
    assert client.get("/api/v2/oap/session", cookies=cookies).json()["team"] == world.teams["C"]     # the read-back
    assert client.patch("/api/v2/oap/session", json={"team": "x"}, cookies=cookies, headers=h).status_code == 400
    assert client.patch("/api/v2/oap/session", json={"team": world.teams["B"]}).status_code == 401
    assert _audit(pool, "auth.switch_team")


def test_probe_signout(client, world, pool, jar):
    cookies, token = jar
    assert client.get("/api/v2/oap/session", cookies=cookies).status_code == 200
    r = client.delete("/api/v2/oap/session", cookies=cookies, headers={"X-CSRF-Token": token})
    assert r.status_code == 200 and "logout_url" in r.json()
    assert client.get("/api/v2/oap/session", cookies=cookies).status_code == 401           # the read-back: it ended
    assert _audit(pool, "auth.signout")
    assert client.delete("/api/v2/oap/session").status_code == 401
    assert client.get("/auth/saml/sls", follow_redirects=False).status_code in (302, 400)


# ---------------------------------------------------------------------------------------- planted faults
def test_planted_a_contract_entry_without_its_probe_is_found():
    entry = dict(CONTRACT["X-05"], probes=[])
    assert "oap.team-switch" not in entry["probes"]
    named = {p for e in ENTRIES for p in (entry if e == "X-05" else CONTRACT[e])["probes"]}
    assert named != set(ENTRIES.values())
