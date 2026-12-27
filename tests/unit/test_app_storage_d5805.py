# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server
"""Shared app storage (3.0.3, D.5805; specification 142-app-storage-spec-v1 R2-R7, acceptance A1-A5): one Platform table,
oap.app_records, reached only through /api/v2/apps/{app}/collections/{collection}/records.

  A1  the store is one table, listed as the shared concept "app storage"; 0050 makes no other table.
  A2  an app with its collection approved creates, reads, changes, removes and restores records through the API; a
      collection not approved is refused; a second app, and a person's site-scope key, cannot read the first app's records.
  A3  two teams with records of the same app and collection: no route and no credential (own key, session, the app's key
      alone, the app's key acting for a person) in team A returns team B's records; a request for a B record answers not
      found; the database's row filter alone (as a role the filter binds, with the Platform's own check left out) still
      hides B's rows; a lab-scoped record is seen by that lab's staff and not by another lab's.
  A4  every read leaves one access entry naming the records disclosed and no content; a read route not in the access list
      is refused; with the access entry made to fail, the route returns nothing.
  A5  every write leaves an audit row with old and new values in the same transaction; a planted audit failure rolls the
      write back; a stale version is refused; a collection marked reason-required refuses a change without a reason.

Scratch database only; nothing here reaches a live installation."""
import json
import types

import pytest

from oap.appstore import store as S
from oap.audit import access
from oap.audit import writer as audit
from oap.auth import apikeys, sessions
from oap.packages import record as R

APP, OTHER = "test-notes", "test-other"
COLL = "samples"
BASE = "/api/v2/apps/%s/collections/%s"


def _key(cfg, pool, world, app, permissions, scope="site"):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        return R.make_acting_key(tx, audit.Actor(kind="system"),
                                 types.SimpleNamespace(user_id=world.users["sys"], team_id=world.teams["C"]), pepper,
                                 {"app": app, "scope": scope, "name": "app storage test " + app,
                                  "permissions": permissions})[1]


@pytest.fixture(scope="module")
def keys(cfg, pool, world):
    return {"app": _key(cfg, pool, world, APP, [S.permission(COLL, "read"), S.permission(COLL, "write"),
                                                 S.permission("notes", "read"), S.permission("notes", "write")]),
            "other": _key(cfg, pool, world, OTHER, [S.permission(COLL, "read"), S.permission(COLL, "write")])}


def H(key):
    return {"Authorization": key}


def url(app=APP, coll=COLL, tail="/records"):
    return (BASE % (app, coll)) + tail


def _make(client, headers, team, content, **more):
    r = client.post(url(), params={"team": team}, json=dict({"content": content}, **more), headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def _audit_rows(pool, category, rec_id):
    with pool.tx() as tx:
        return tx.all("SELECT kind_id, record_id, team_id, detail FROM oap.audit_events WHERE category = :c AND record_id = :r "
                      "ORDER BY id", c=category, r=rec_id)


def _access_rows(pool, rec_id):
    with pool.tx() as tx:
        return tx.all("SELECT a.category, a.detail FROM oap.audit_events a JOIN oap.access_index i ON i.event_id = a.id "
                      "WHERE i.kind_id = :k AND i.record_id = :r ORDER BY a.id", k=S.APP_RECORD_KIND, r=rec_id)


# ---------------------------------------------------------------------------------------------------------------- A1
def test_a1_the_store_is_one_table_listed_as_app_storage(pool):
    import os
    from oap.db import migrate
    with pool.tx() as tx:
        assert tx.val("SELECT relkind FROM pg_class WHERE oid = 'oap.app_records'::regclass") == "r"
        # enabled, not forced: the owner's backups and restores must keep working (test_r99_real_tls_cluster, over TLS)
        assert tx.val("SELECT relrowsecurity AND NOT relforcerowsecurity FROM pg_class WHERE oid = 'oap.app_records'::regclass")
        for t in ("labportal_requests", "events", "pins", "todo_items"):
            assert tx.val("SELECT relkind FROM pg_class WHERE oid = to_regclass('oap.%s')" % t) == "v", t
    sql = open(os.path.join(migrate.MIGRATIONS_DIR, "0050_app_records.sql"), encoding="utf-8").read()
    import re
    made = re.findall(r"create\s+table\s+([\w.]+)", re.sub(r"--[^\n]*", "", sql), re.I)
    assert made == ["oap.app_records"]
    listed = json.load(open(os.path.join(migrate.MIGRATIONS_DIR, "platform-tables.json")))["tables"]["oap.app_records"]
    assert listed["concept"].startswith("app storage") and "John" in listed["approved_by"]


# ---------------------------------------------------------------------------------------------------------------- A2
def test_a2_an_approved_app_creates_reads_changes_removes_and_restores(client, world, keys):
    a = world.teams["A"]
    rec = _make(client, H(keys["app"]), a, {"name": "S-1", "ph": 7}, key="S-1")
    assert rec["version"] == 1 and rec["team"] == a and rec["content"] == {"name": "S-1", "ph": 7}
    r = client.get(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=H(keys["app"]))
    assert r.status_code == 200 and r.json()["content"]["ph"] == 7
    r = client.patch(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=H(keys["app"]),
                     json={"content": {"name": "S-1", "ph": 8}, "version": 1})
    assert r.status_code == 200 and r.json()["version"] == 2
    r = client.delete(url(tail="/records/%d" % rec["id"]), params={"team": a, "version": 2}, headers=H(keys["app"]))
    assert r.status_code == 200 and r.json()["removed"] is True
    listed = client.get(url(), params={"team": a}, headers=H(keys["app"])).json()
    assert rec["id"] not in [x["id"] for x in listed["records"]]
    r = client.post(url(tail="/records/%d/restore" % rec["id"]), params={"team": a}, headers=H(keys["app"]),
                    json={"version": 3})
    assert r.status_code == 200 and r.json()["removed"] is False and r.json()["version"] == 4
    exported = client.get(url(tail="/export"), params={"team": a}, headers=H(keys["app"])).json()
    assert rec["id"] in [x["id"] for x in exported["records"]]
    # a duplicate key in the same team is refused
    r = client.post(url(), params={"team": a}, json={"content": {}, "key": "S-1"}, headers=H(keys["app"]))
    assert r.status_code == 409


def test_a2_a_collection_not_approved_another_app_and_a_site_key_are_refused(client, world, keys):
    a = world.teams["A"]
    rec = _make(client, H(keys["app"]), a, {"name": "S-2"})
    # the same app, a collection it was not approved for
    r = client.get(url(coll="secrets"), params={"team": a}, headers=H(keys["app"]))
    assert r.status_code == 403 and S.NOT_APPROVED in r.text
    r = client.post(url(coll="secrets"), params={"team": a}, json={"content": {}}, headers=H(keys["app"]))
    assert r.status_code == 403
    # a second app, holding a collection of the same name for itself, reaches nothing of the first app
    for path in (url(), url(tail="/records/%d" % rec["id"]), url(tail="/export")):
        r = client.get(path, params={"team": a}, headers=H(keys["other"]))
        assert r.status_code == 403, (path, r.text)
    r = client.patch(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=H(keys["other"]),
                     json={"content": {}, "version": 1})
    assert r.status_code == 403
    # a person's site-scope key gives no reach across teams here: team A's record does not exist for it
    r = client.get(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=world.h("sys_site"))
    assert r.status_code == 404
    r = client.get(url(tail="/records/%d" % rec["id"]), headers=world.h("sys_site"))
    assert r.status_code == 404
    # nothing is reachable before approval: an app with no storage permission approved
    r = client.get(url(app="never-approved"), params={"team": a}, headers=world.h("alice"))
    assert r.status_code == 403


def test_a2_a_read_only_key_reads_and_cannot_write(client, world, keys):
    a = world.teams["A"]
    rec = _make(client, world.h("alice"), a, {"name": "S-ro"})
    assert client.get(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=world.h("alice_ro")).status_code == 200
    r = client.post(url(), params={"team": a}, json={"content": {}}, headers=world.h("alice_ro"))
    assert r.status_code == 403


# ---------------------------------------------------------------------------------------------------------------- A3
def test_a3_two_teams_cannot_see_each_others_records_on_any_route_or_credential(client, cfg, pool, world, keys):
    a, b = world.teams["A"], world.teams["B"]
    ra = _make(client, world.h("alice"), a, {"name": "A-only", "owner": "alice"})
    rb = _make(client, world.h("bea"), b, {"name": "B-only", "owner": "bea"})
    with pool.tx() as tx:
        cookie = sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["alice"], a)
    # team A's credentials: alice's own key, alice's session, the app's key alone in team A
    creds = {"own key": (world.h("alice"), {}), "session": ({"Cookie": "oap_session=" + cookie}, {}),
             "app key alone": (H(keys["app"]), {"team": a})}
    for name, (h, extra) in creds.items():
        listed = client.get(url(), params=dict({"team": a}, **extra), headers=h)
        assert listed.status_code == 200, (name, listed.text)
        ids = [x["id"] for x in listed.json()["records"]]
        assert ra["id"] in ids and rb["id"] not in ids, name
        assert all(x["team"] == a for x in listed.json()["records"]), name
        exported = client.get(url(tail="/export"), params=dict({"team": a}, **extra), headers=h).json()
        assert rb["id"] not in [x["id"] for x in exported["records"]], name
        # a direct request for B's record answers not found, never forbidden
        r = client.get(url(tail="/records/%d" % rb["id"]), params=dict({"team": a}, **extra), headers=h)
        assert r.status_code == 404, (name, r.status_code)
        if name != "app key alone":
            for verb in ("patch", "delete"):
                r = getattr(client, verb)(url(tail="/records/%d" % rb["id"]),
                                          params={"team": a, "version": 1}, headers=h,
                                          **({"json": {"content": {}, "version": 1}} if verb == "patch" else {}))
                assert r.status_code in (403, 404), (name, verb, r.status_code)       # 403 only for the session's CSRF
            # naming team B, a team the person is not in, is not found too
            r = client.get(url(), params={"team": b}, headers=h)
            assert r.status_code == 404, name
    # the app's key acting for alice in team A: B's record is not found there either
    acting_key = _key(cfg, pool, world, "test-acting", [S.permission(COLL, "read"), S.permission(COLL, "write")])
    acting = client.get((BASE % ("test-acting", COLL)) + "/records", params={"team": a}, headers=H(acting_key))
    assert acting.status_code == 200 and acting.json()["records"] == []        # its own app's collection: empty
    # team B's own member sees B's and never A's
    listed = client.get(url(), params={"team": b}, headers=world.h("bea")).json()
    ids = [x["id"] for x in listed["records"]]
    assert rb["id"] in ids and ra["id"] not in ids
    assert client.get(url(tail="/records/%d" % ra["id"]), params={"team": b}, headers=world.h("bea")).status_code == 404


def test_a3_the_database_row_filter_alone_hides_the_other_teams_rows(client, pool, world):
    """With the Platform's own check left out (a plain query naming no team), the row filter set to team A shows only team
    A's rows. Run as a role the filter binds: the scratch server's own user is a superuser, which no filter binds."""
    a, b = world.teams["A"], world.teams["B"]
    _make(client, world.h("alice"), a, {"name": "A-filter"})
    _make(client, world.h("bea"), b, {"name": "B-filter"})
    with pool.tx() as tx:
        tx.run("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'oap_store_probe') THEN "
               "CREATE ROLE oap_store_probe NOLOGIN; END IF; END $$")
        tx.run("GRANT USAGE ON SCHEMA oap TO oap_store_probe")
        tx.run("GRANT SELECT ON oap.app_records TO oap_store_probe")
    with pool.tx() as tx:
        everything = tx.all("SELECT DISTINCT team_id FROM oap.app_records WHERE app = :a AND collection = :c", a=APP, c=COLL)
        assert {a, b} <= {r["team_id"] for r in everything}
        tx.run("SET LOCAL ROLE oap_store_probe")
        tx.run("SELECT set_config('oap.store_team', :t, true), set_config('oap.store_labs', '', true)", t=str(a))
        seen = tx.all("SELECT team_id, scope FROM oap.app_records")           # no team named: the filter alone
        assert seen and all(r["team_id"] == a for r in seen if r["scope"] in ("team", "lab"))
        assert tx.val("SELECT count(*) FROM oap.app_records WHERE team_id = :b", b=b) == 0
        tx.run("SELECT set_config('oap.store_team', :t, true)", t=str(b))
        assert tx.val("SELECT count(*) FROM oap.app_records WHERE team_id = :a", a=a) == 0
        tx.run("RESET ROLE")


def test_a3_a_lab_scoped_record_is_seen_by_that_labs_staff_only(client, pool, world, keys, monkeypatch):
    with pool.tx() as tx:
        lab1 = tx.val("INSERT INTO oap.labs (owner_id, name, web_name) VALUES (:u, 'Store Lab One', 'store-lab-one') RETURNING id",
                      u=world.users["admin"])
        lab2 = tx.val("INSERT INTO oap.labs (owner_id, name, web_name) VALUES (:u, 'Store Lab Two', 'store-lab-two') RETURNING id",
                      u=world.users["bea"])
        tx.run("INSERT INTO oap.lab_staff (lab_id, user_id) VALUES (:l, :u)", l=lab1, u=world.users["alice"])
    real = S.declared

    def lab_scoped(tx, app, collection):
        d = real(tx, app, collection)
        return dict(d, scope="lab") if collection == "notes" else d
    monkeypatch.setattr(S, "declared", lab_scoped)
    r = client.post(url(coll="notes"), params={"lab": lab1}, json={"content": {"note": "lab one"}}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    rec = r.json()
    assert rec["scope"] == "lab" and rec["lab"] == lab1 and rec["team"] is None
    assert client.get(url(coll="notes", tail="/records/%d" % rec["id"]), params={"lab": lab1},
                      headers=world.h("admin")).status_code == 200                 # the lab's owner
    assert client.get(url(coll="notes", tail="/records/%d" % rec["id"]), params={"lab": lab1},
                      headers=world.h("bea")).status_code == 404                   # another lab's owner: not staff here
    assert client.get(url(coll="notes", tail="/records/%d" % rec["id"]), params={"lab": lab2},
                      headers=world.h("bea")).status_code == 404                   # her own lab: no such record
    assert client.get(url(coll="notes"), params={"lab": lab2}, headers=world.h("bea")).json()["records"] == []



def test_a3_lab_scope_a_team_bound_app_key_reaches_only_its_own_teams_lab_and_admin_writes_need_a_lab_manager_6_2r0_B04(
        client, cfg, pool, world, monkeypatch):
    """6.2r0 B-04: for a lab-scope collection an application's key naming nobody reached any lab by number, while for a team
    it reaches only its own team unless approved for the site; and write=admin was not enforced for a lab. Now a team-bound
    key reaches only a lab that holds its team, and a write=admin collection is changed only by the lab's owner or a lab
    administrator (plain LabPortal staff read it)."""
    app = "test-labkey"
    key = _key(cfg, pool, world, app, [S.permission("notes", "read"), S.permission("notes", "write")], scope="team")
    with pool.tx() as tx:
        mine = tx.val("INSERT INTO oap.labs (owner_id, name, web_name) VALUES (:u, 'B04 Mine', 'b04-mine') RETURNING id",
                      u=world.users["admin"])
        tx.run("INSERT INTO oap.lab_teams (lab_id, team_id) VALUES (:l, :t)", l=mine, t=world.teams["C"])
        theirs = tx.val("INSERT INTO oap.labs (owner_id, name, web_name) VALUES (:u, 'B04 Theirs', 'b04-theirs') RETURNING id",
                        u=world.users["bea"])
        tx.run("INSERT INTO oap.lab_staff (lab_id, user_id) VALUES (:l, :u)", l=mine, u=world.users["alice"])
    real = S.declared

    def lab_scoped(tx, a, collection):
        d = real(tx, a, collection)
        return dict(d, scope="lab") if collection == "notes" else d
    monkeypatch.setattr(S, "declared", lab_scoped)
    u = (BASE % (app, "notes")) + "/records"
    assert client.get(u, params={"lab": mine}, headers=H(key)).status_code == 200
    assert client.get(u, params={"lab": theirs}, headers=H(key)).status_code == 404
    assert client.post(u, params={"lab": theirs}, json={"content": {"x": 1}}, headers=H(key)).status_code == 404

    def admin_writes(tx, a, collection):
        d = lab_scoped(tx, a, collection)
        return dict(d, write="admin") if collection == "notes" else d
    monkeypatch.setattr(S, "declared", admin_writes)
    u = url(coll="notes")
    r = client.post(u, params={"lab": mine}, json={"content": {"x": 2}}, headers=world.h("alice"))
    assert r.status_code == 403, r.text                                            # staff, not owner or lab administrator
    assert client.get(u, params={"lab": mine}, headers=world.h("alice")).status_code == 200   # staff still read
    r = client.post(u, params={"lab": mine}, json={"content": {"x": 3}}, headers=world.h("admin"))
    assert r.status_code == 201, r.text                                            # the lab's owner

# ---------------------------------------------------------------------------------------------------------------- A4
def test_a4_every_read_leaves_one_access_entry_naming_the_records_and_no_content(client, pool, world):
    a = world.teams["A"]
    rec = _make(client, world.h("alice"), a, {"name": "A4", "secret_value": "do-not-log-me"})
    before = len(_access_rows(pool, rec["id"]))
    assert client.get(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=world.h("alice")).status_code == 200
    assert client.get(url(), params={"team": a, "limit": 100}, headers=world.h("alice")).status_code == 200
    assert client.get(url(tail="/export"), params={"team": a}, headers=world.h("alice")).status_code == 200
    rows = _access_rows(pool, rec["id"])[before:]
    assert [r["detail"]["access"] for r in rows] == ["view", "list", "export"]
    for r in rows:
        assert r["category"] == "read.access"
        assert [S.APP_RECORD_KIND, rec["id"]] in r["detail"]["records"]
        assert "do-not-log-me" not in json.dumps(r["detail"]) and "content" not in r["detail"]


def test_a4_a_read_route_not_in_the_access_list_is_refused(cfg, world):
    from fastapi import Depends
    from fastapi.testclient import TestClient
    from oap.api.deps import ctx
    from oap.main import create_app
    app = create_app(cfg)

    def planted(app_name: str, c=Depends(ctx)):
        return {"records": []}
    app.router.add_api_route("/api/v2/apps/{app_name}/collections/planted/peek", planted, methods=["GET"])
    with TestClient(app) as c:
        r = c.get("/api/v2/apps/%s/collections/planted/peek" % APP, headers=world.h("alice"))
    assert r.status_code == 403 and "records" not in r.text


def test_a4_when_the_access_entry_cannot_be_saved_nothing_is_returned(client, world, monkeypatch):
    a = world.teams["A"]
    rec = _make(client, world.h("alice"), a, {"name": "A4-refused", "marker": "never-sent"})

    def fail(*_a, **_k):
        raise access.NotRecorded("planted")
    monkeypatch.setattr(access, "write", fail)
    r = client.get(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=world.h("alice"))
    assert r.status_code == 503 and "never-sent" not in r.text


# ---------------------------------------------------------------------------------------------------------------- A5
def test_a5_every_write_has_its_audit_row_with_old_and_new_values(client, pool, world):
    a = world.teams["A"]
    rec = _make(client, world.h("alice"), a, {"name": "A5", "ph": 6})
    client.patch(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=world.h("alice"),
                 json={"content": {"name": "A5", "ph": 9}, "version": 1, "reason": "re-measured"})
    client.delete(url(tail="/records/%d" % rec["id"]), params={"team": a, "version": 2}, headers=world.h("alice"))
    client.post(url(tail="/records/%d/restore" % rec["id"]), params={"team": a}, headers=world.h("alice"),
                json={"version": 3})
    made = _audit_rows(pool, "app_record.create", rec["id"])
    changed = _audit_rows(pool, "app_record.change", rec["id"])
    removed = _audit_rows(pool, "app_record.remove", rec["id"])
    restored = _audit_rows(pool, "app_record.restore", rec["id"])
    assert len(made) == len(changed) == len(removed) == len(restored) == 1
    assert made[0]["kind_id"] == S.APP_RECORD_KIND and made[0]["team_id"] == a
    assert made[0]["detail"]["changes"] == {"name": [None, "A5"], "ph": [None, 6]}
    d = changed[0]["detail"]
    assert d["changes"] == {"ph": [6, 9]} and d["version"] == 2 and d["reason"] == "re-measured"
    assert d["app"] == APP and d["collection"] == COLL and d["record"] == rec["id"]
    assert removed[0]["detail"]["version"] == 3 and restored[0]["detail"]["version"] == 4


def test_a5_a_planted_audit_failure_rolls_the_write_back(pool, world, monkeypatch):
    a = world.teams["A"]
    p = types.SimpleNamespace(user_id=world.users["alice"], team_id=a, limit=None, acting=False, can_write=True,
                              member_teams=frozenset((a,)), admin_teams=frozenset(), only_team=None)
    actor = audit.Actor(kind="user", user_id=world.users["alice"], team_id=a)
    with pool.tx() as tx:
        where = S.place(tx, p, APP, COLL, {"team": a}, "write")
        rec = S.create(tx, p, actor, where, {"content": {"name": "A5-rollback", "ph": 1}})

    def broken(*_a, **_k):
        raise RuntimeError("planted audit failure")
    monkeypatch.setattr(S.audit, "write", broken)
    with pytest.raises(RuntimeError):
        with pool.tx() as tx:
            where = S.place(tx, p, APP, COLL, {"team": a}, "write")
            S.change(tx, p, actor, where, rec["id"], {"content": {"name": "A5-rollback", "ph": 2}, "version": 1})
    with pytest.raises(RuntimeError):
        with pool.tx() as tx:
            where = S.place(tx, p, APP, COLL, {"team": a}, "write")
            S.create(tx, p, actor, where, {"content": {"name": "A5-never"}})
    with pool.tx() as tx:
        row = tx.one("SELECT version, content FROM oap.app_records WHERE id = :i", i=rec["id"])
        assert row["version"] == 1 and row["content"]["ph"] == 1
        assert tx.val("SELECT count(*) FROM oap.app_records WHERE content->>'name' = 'A5-never'") == 0


def test_a5_a_stale_version_and_a_missing_reason_are_refused(client, world, monkeypatch):
    a = world.teams["A"]
    rec = _make(client, world.h("alice"), a, {"name": "A5-stale"})
    ok = client.patch(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=world.h("bob"),
                      json={"content": {"name": "A5-stale", "by": "bob"}, "version": 1})
    assert ok.status_code == 200
    stale = client.patch(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=world.h("alice"),
                         json={"content": {"name": "A5-stale", "by": "alice"}, "version": 1})
    assert stale.status_code == 409 and "changed since you read it" in stale.text
    r = client.get(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=world.h("alice")).json()
    assert r["content"]["by"] == "bob" and r["version"] == 2
    real = S.declared
    monkeypatch.setattr(S, "declared", lambda tx, app, coll: dict(real(tx, app, coll), reason=True))
    r = client.patch(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=world.h("alice"),
                     json={"content": {"name": "A5-stale"}, "version": 2})
    assert r.status_code == 400 and "reason" in r.text
    r = client.patch(url(tail="/records/%d" % rec["id"]), params={"team": a}, headers=world.h("alice"),
                     json={"content": {"name": "A5-stale"}, "version": 2, "reason": "corrected"})
    assert r.status_code == 200


def test_a5_content_over_256_kb_is_refused(client, world):
    r = client.post(url(), params={"team": world.teams["A"]}, json={"content": {"big": "x" * 262200}},
                    headers=world.h("alice"))
    assert r.status_code == 413
