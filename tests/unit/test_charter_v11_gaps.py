# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields are eLabFTW's names; a line naming one of the platform's own routes is not covered
"""The audit log's application, its reads by key, a template's fixed permissions, booking history, /batch and a
lock, and the field-by-field record of a metadata change, written before the code (Charter 17.5).

These were written first, each marked as an expected failure until its behavior existed. The build removed
the marks and changed no assertion.

The shapes below are stated the way the endpoint catalog states them. Whoever changes one changes this file
and says why:

  oap.audit_events.application   Text, empty unless the credential was a key limited to an application.
  GET /api/v2/oap/audit          Each event gains api_key_id and application. api_key_id is also a filter.
  record.create, its detail      canread_is_immutable and canwrite_is_immutable, each truthy when the template
                                 had that flag and falsy or absent when it did not ('says which flags').
  event.delete, its detail       A key holding 'booker' in its name carries the booker's id, and one the
                                 booker's full name, however they are nested ('id and name').
  purge.record, its detail       {kind, id, title, owner, comments, steps, uploads, links}. kind is the
                                 platform's own name, owner the owner's id, the last four are counts.
  purge.event, its detail        {id, record_id, record_title, start, end, title, user_id}, with start and end
                                 as GET /api/v2/event/{id} writes them.
  a metadata change              One record.update row per changed field, its target holding the field's
                                 name, its old and new values that field's values and not the document.

What was assumed:
  * The rule says a body field naming an application is ignored. /experiments refuses an unknown field with 400 and
    that stays allowed, because nothing was written. A route that takes the field writes the credential's name.
  * 'A second replication writes nothing' is read with replication's own 'with nothing changed': it is run before
    the cancellation, and after it only the audit log is held to it. See the test's own note.
  * A cancellation has to find a replicated booking's booker by itself, so that test reaches the service
    directly: the stand-in 2.x has people but no API keys.

Scratch databases only: one per file from conftest and one each for the chain and the bookers, dropped when they finish.
Nothing here reaches a live installation.
"""
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil

import pytest
from fastapi.testclient import TestClient

from oap import db, settings as settings_mod
from oap.audit import verify as V
from oap.audit import writer as audit_writer
from oap.auth import apikeys, principal as principal_mod, sessions
from oap.db import migrate, scratch
from oap.files import store as store_mod
from oap.main import create_app
from oap.packages import record as package_record
from oap.records import events as event_service
from oap.sync import engine as sync_engine
from oap.sync.files import Files

from conftest import World
from test_migrate_2x import FILE_BYTES, FakeSource

AUDIT = "/api/v2/oap/audit"
VERIFY = "/api/v2/oap/audit/verify"
ENTRIES = "/api/v2/experiments"
ITEMS = "/api/v2/items"
LOCKED = "This entry is locked."
ZONES = ("UTC", "America/Chicago", "Pacific/Kiritimati", "Asia/Kolkata", "America/St_Johns")
NEWEST_WITHOUT_THE_COLUMN = 9     # 0009_id_map_names: 'before the migration' is a database built this far


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _rows(pool, where, **params):
    with pool.tx() as tx:
        return tx.all("SELECT * FROM oap.audit_events WHERE " + where + " ORDER BY id", **params)


def _top(pool):
    with pool.tx() as tx:
        return tx.val("SELECT coalesce(max(id), 0) FROM oap.audit_events")


def _row_of(pool, eid):
    return _rows(pool, "kind_id = 1 AND record_id = :r", r=eid)


def _application_key(pool, cfg, team, app, permissions=("api:entries.read", "api:entries.write", "api:jobs.write")):
    """A key limited to one application, whose permissions are in force, the way the record leaves it. Naming nobody, it
    writes only as a job, so its writes here are a job's comments."""
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        admin = tx.val("SELECT id FROM oap.users WHERE is_sysadmin ORDER BY id LIMIT 1")
        digest = hashlib.sha256(app.encode("utf-8")).digest()
        tx.run("INSERT INTO oap.file_blobs (sha256, size, location) VALUES (:s, 1, 'test') ON CONFLICT DO NOTHING",
               s=digest)
        pkg = tx.val("INSERT INTO oap.packages (name, version, kind, publisher, sha256, size, manifest, uploaded_by) "
                     "VALUES (:n, '1.0.0', 'application', 'test', :s, 1, CAST(:m AS jsonb), :u) RETURNING id",
                     n=app, s=digest, m=db.jsonb({"permissions": list(permissions)}), u=admin)
        tx.run("INSERT INTO oap.wanted (app, package_id, requested_by) VALUES (:a, :p, :u)", a=app, p=pkg, u=admin)
        for name in permissions:
            tx.run("INSERT INTO oap.app_permissions (app, permission, approved_by) VALUES (:a, :p, :u)",
                   a=app, p=name, u=admin)
        uid = package_record._service_account(tx, audit_writer.Actor(kind="system"), "app-%s@oap-service.invalid" % app, "Application", app, team)
        kid, key = apikeys.create(tx, pepper, uid, team, "application " + app, can_write=True)
        tx.run("INSERT INTO oap.key_limits (api_key_id, role, app) VALUES (:k, 'application', :a)", k=kid, a=app)
    return {"id": kid, "h": {"Authorization": key}, "app": app, "user": uid}


def _job_comment(client, pool, owner_h, app_h, title, **send):
    """A record a person made, open to a job at write base 30, and the job's comment on it: the one write here a key that
    names nobody still has. Answers the record's id and the comment's response."""
    eid = _id(client.post(ENTRIES, json={"title": title}, headers=owner_h))
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET canread_base = 30, canwrite_base = 30 WHERE id = :i AND kind_id = 1", i=eid)
    return eid, client.post("%s/%d/comments" % (ENTRIES, eid), json={"comment": "From a job"}, headers=app_h, **send)


@pytest.fixture(scope="module")
def apps(pool, cfg, world):
    return {name: _application_key(pool, cfg, world.teams["A"], name) for name in ("module-one", "module-two")}


# ------------------------------------------------------------------------------ the application
def test_a54_each_row_of_a_limited_keys_write_names_that_keys_application(client, world, pool, apps):
    for app in apps.values():
        start = _top(pool)
        eid, r = _job_comment(client, pool, world.h("alice"), app["h"], "From " + app["app"])
        assert r.status_code == 201, r.text
        rows = _rows(pool, "id > :t AND kind_id = 1 AND record_id = :r AND api_key_id = :k", t=start, r=eid, k=app["id"])
        assert {x["category"] for x in rows} == {"comment.add"}
        assert {x["application"] for x in rows} == {app["app"]}


def _sent_three_ways(client, url, body, headers, way, fake):
    h, params, send = dict(headers), None, dict(body)
    if way == "header":
        h.update({"X-Oap-Application": fake, "X-Application": fake, "X-LabLynx-Application": fake, "Application": fake})
    elif way == "parameter":
        params = {"application": fake, "app": fake}
    else:
        send.update({"application": fake, "app": fake})
    return client.post(url, json=send, params=params, headers=h)


@pytest.mark.parametrize("way", ("header", "parameter", "body"))
def test_a54_nothing_in_a_request_changes_a_limited_keys_application(client, world, pool, apps, way):
    mine, other = apps["module-one"], apps["module-two"]
    eid, _r = _job_comment(client, pool, world.h("alice"), mine["h"], "Ways " + way)
    start = _top(pool)
    r = _sent_three_ways(client, "%s/%d/comments" % (ENTRIES, eid), {"comment": "says it is another"}, mine["h"], way,
                         other["app"])
    assert r.status_code == 201, r.text
    rows = _rows(pool, "id > :t", t=start)
    assert rows and {x["application"] for x in rows} == {mine["app"]}


@pytest.mark.parametrize("way", ("header", "parameter", "body"))
def test_a54_nothing_in_a_request_gives_a_persons_key_an_application(client, world, pool, apps, way):
    fake = apps["module-two"]["app"]
    start = _top(pool)
    r = _sent_three_ways(client, ENTRIES, {"title": "Claims a module"}, world.h("alice"), way, fake)
    assert r.status_code in (201, 400), r.text            # 400: /experiments refuses a field it does not know
    assert all(x["application"] is None for x in _rows(pool, "id > :t", t=start))
    assert "application" in _rows(pool, "id = (SELECT max(id) FROM oap.audit_events)")[0]


def test_a54_a_session_write_and_a_persons_own_key_leave_the_application_empty(client, cfg, world, pool):
    eid = _id(client.post(ENTRIES, json={"title": "Own key"}, headers=world.h("bob")))
    with pool.tx() as tx:
        cookie = sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["bob"], world.teams["A"])
    jar = {sessions.COOKIE: cookie}
    token = client.get("/api/v2/oap/session", cookies=jar).json()["csrf_token"]
    r = client.patch("%s/%d" % (ENTRIES, eid), json={"title": "By session"}, cookies=jar, headers={"X-CSRF-Token": token})
    assert r.status_code == 200, r.text
    client.cookies.clear()
    rows = _row_of(pool, eid)
    assert {x["actor_kind"] for x in rows} == {"user", "apikey"}
    assert all(x["application"] is None for x in rows)


def test_a54_revoking_a_limited_key_leaves_its_rows_as_they_were(client, cfg, world, pool):
    app = _application_key(pool, cfg, world.teams["A"], "module-three")
    eid, r = _job_comment(client, pool, world.h("alice"), app["h"], "Then revoked")
    assert r.status_code == 201, r.text
    before = _row_of(pool, eid)
    assert {x["application"] for x in before} == {None, "module-three"}
    assert client.delete("/api/v2/apikeys/%d" % app["id"], headers=world.h("sys")).status_code in (200, 204)
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.key_limits WHERE api_key_id = :k", k=app["id"])
    assert client.post(ENTRIES, json={"title": "no"}, headers=app["h"]).status_code == 401
    assert _row_of(pool, eid) == before
    assert client.get(VERIFY, headers=world.h("sys")).json()["ok"]


def test_a54_a_host_key_names_no_application():
    limited = principal_mod.Principal(user_id=1, team_id=1, limit={"role": "host", "app": "module-one"})
    assert audit_writer.actor_for(limited).application is None


# ------------------------------------------------------------------------------ the chain
def _append(con, i, zone):
    con.run("SET TIME ZONE '%s'" % zone)                  # zone names are this test's constants
    p = {"actor_kind": "system", "category": "test.before", "new_value": 'quote " and é %d' % i, "target": "t",
         "detail": {"i": i, "é": [1, 2.5]}}
    return con.run("SELECT oap.audit_append(CAST(:p AS jsonb))", p=db.jsonb(p))[0][0]


def _tamper(con, sql, **params):
    """Scratch copy only: switch the append-only trigger off, change the row, switch it back on."""
    con.run("ALTER TABLE oap.audit_events DISABLE TRIGGER audit_events_no_update")
    try:
        con.run(sql, **params)
    finally:
        con.run("ALTER TABLE oap.audit_events ENABLE TRIGGER audit_events_no_update")


def test_a55_the_chain_holds_across_the_migration_and_names_an_altered_application(base_params, tmp_path):
    """Rows written on a database that had no such column, then the migration, then rows with and without an
    application through the real API. The whole chain verifies in every session time zone, every row before
    the migration keeps its hash and its form, and altering one stored application is reported at that row,
    whichever way it is altered: changed, forged onto an empty row, or cleared."""
    earlier = tmp_path / "earlier"
    earlier.mkdir()
    for f in migrate.files():
        if f["version"] <= NEWEST_WITHOUT_THE_COLUMN:
            shutil.copy(f["path"], str(earlier))
    with scratch.scratch(base_params, suffix="v11c_%d" % os.getpid(), migrated=False) as name:
        params = scratch.params_for(base_params, name)
        migrate.migrate(params, directory=str(earlier), log=lambda *_: None)
        con = db.connect(params)
        pool = None
        try:
            before = {_append(con, i, ZONES[i % len(ZONES)]): None for i in range(6)}
            for r in con.run("SELECT id, hash FROM oap.audit_events ORDER BY id"):
                before[r[0]] = bytes(r[1])
            con.run("SET TIME ZONE 'UTC'")
            migrate.migrate(params, log=lambda *_: None)
            assert con.run("SELECT count(*) FROM information_schema.columns WHERE table_schema = 'oap' "
                           "AND table_name = 'audit_events' AND column_name = 'application'")[0][0] == 1

            pepper_file = str(tmp_path / "pepper")
            apikeys.make_pepper_file(pepper_file)
            cfg = settings_mod.Settings(database_url="postgresql:///%s" % name, api_key_pepper_file=pepper_file,
                                        files_root=str(tmp_path / "files"), base_url="http://testserver",
                                        timezone="America/Chicago", pool_size=2, rate_burst=0)
            pool = db.Pool(cfg.db_params(), size=2)
            world = World(cfg, pool)
            app = _application_key(pool, cfg, world.teams["A"], "module-chain")
            with TestClient(create_app(cfg)) as client:
                named, r = _job_comment(client, pool, world.h("alice"), app["h"], "With")
                assert r.status_code == 201, r.text
                empty = _id(client.post(ENTRIES, json={"title": "Without"}, headers=world.h("alice")))
                named_row = [x for x in _row_of(pool, named) if x["application"]][0]["id"]
                empty_row = _row_of(pool, empty)[0]["id"]

                results = []
                for zone in ZONES:
                    con.run("SET TIME ZONE '%s'" % zone)
                    results.append(V.verify(db.Tx(con)))
                    stored = [r[0] for r in con.run("SELECT oap.audit_canonical(e) FROM oap.audit_events e ORDER BY id")]
                    assert stored == [V.canonical(r) for r in db.Tx(con).all(
                        "SELECT " + V._COLS + " FROM oap.audit_events ORDER BY id")]
                con.run("SET TIME ZONE 'UTC'")
                assert results[0]["ok"] and all(r == results[0] for r in results)

                assert {r[0]: bytes(r[1]) for r in con.run(
                    "SELECT id, hash FROM oap.audit_events WHERE id = ANY(CAST(:i AS bigint[]))", i=list(before))} == before
                canon = dict(con.run("SELECT id, oap.audit_canonical(e) FROM oap.audit_events e"))
                assert all('"v": 1' in canon[i] and "application" not in canon[i] for i in before)
                assert '"v": 1' in canon[empty_row] and "application" not in canon[empty_row]
                assert '"v": 2' in canon[named_row] and '"application": "module-chain"' in canon[named_row]

                h = world.h("sys")
                for rid, bad, good in ((named_row, "another-module", "module-chain"), (empty_row, "forged", None),
                                       (named_row, None, "module-chain")):
                    _tamper(con, "UPDATE oap.audit_events SET application = :a WHERE id = :i", a=bad, i=rid)
                    res = client.get(VERIFY, headers=h).json()
                    assert res["ok"] is False and res["first_bad_id"] == rid, (rid, bad, res)
                    _tamper(con, "UPDATE oap.audit_events SET application = :a WHERE id = :i", a=good, i=rid)
                    assert client.get(VERIFY, headers=h).json()["ok"] is True
        finally:
            if pool is not None:
                pool.close()
            con.close()


# ------------------------------------------------------------------------------ reading by key
def _pages(client, headers, **params):
    """Every event the caller can read under these filters, past the 1000 on one page."""
    out, cursor = [], None
    while True:
        q = dict(params, limit=1000)
        if cursor:
            q["cursor"] = cursor
        r = client.get(AUDIT, params=q, headers=headers)
        assert r.status_code == 200, r.text
        out += r.json()["events"]
        cursor = r.json()["next"]
        if not cursor:
            return out


def _ids(events):
    return {e["id"] for e in events}


@pytest.fixture(scope="module")
def keyed(client, world):
    """Two keys of alice's and one of bob's, bob's on a record only he can read."""
    out = {}
    for who, name in (("alice", "first"), ("alice", "second"), ("bob", "private")):
        r = client.post("/api/v2/apikeys", json={"name": name, "canwrite": 1}, headers=world.h(who))
        assert r.status_code == 201, r.text
        out[name] = {"id": r.json()["id"], "h": {"Authorization": r.json()["key"]}}
    for name in ("first", "second"):
        out[name]["entry"] = _id(client.post(ENTRIES, json={"title": "Keyed " + name}, headers=out[name]["h"]))
    hidden = _id(client.post(ENTRIES, json={"title": "Keyed hidden"}, headers=out["private"]["h"]))
    r = client.patch("%s/%d" % (ENTRIES, hidden), json={"canread": {"base": 10}, "canwrite": {"base": 10}},
                     headers=out["private"]["h"])
    assert r.status_code == 200, r.text
    out["private"]["entry"] = hidden
    return out


def test_a56_x02_returns_api_key_id_and_application_on_every_event(client, world, pool, keyed, apps):
    assert _job_comment(client, pool, world.h("alice"), apps["module-one"]["h"], "Reads back")[1].status_code == 201
    events = _pages(client, world.h("sys"))
    assert events
    stored = {r["id"]: r for r in _rows(pool, "true")}
    for e in events:
        assert e["api_key_id"] == stored[e["id"]]["api_key_id"]
        assert e["application"] == stored[e["id"]]["application"]
    assert {e["application"] for e in events} >= {None, "module-one"}


@pytest.mark.parametrize("who", ("sys", "admin", "alice"))
def test_a56_x02_by_key_returns_exactly_that_keys_rows_the_caller_may_read(client, world, pool, keyed, who):
    h = world.h(who)
    everything = _pages(client, h)
    for name in ("first", "second", "private"):
        kid = keyed[name]["id"]
        readable = _ids(everything) & {r["id"] for r in _rows(pool, "api_key_id = :k", k=kid)}
        assert _ids(_pages(client, h, api_key_id=kid)) == readable, name
    if who == "sys":
        assert _ids(_pages(client, h, api_key_id=keyed["private"]["id"]))


def test_a56_x02_by_key_combines_with_category_and_record_id(client, world, pool, keyed):
    h = world.h("sys")
    k = keyed["first"]
    assert client.patch("%s/%d" % (ENTRIES, k["entry"]), json={"title": "Keyed again"}, headers=k["h"]).status_code == 200
    # the same record and category by another key: a filter that dropped api_key_id would return this row
    assert client.patch("%s/%d" % (ENTRIES, k["entry"]), json={"title": "Keyed thrice"},
                        headers=world.h("admin")).status_code == 200
    want = {r["id"] for r in _rows(pool, "api_key_id = :k AND category = 'record.update' AND record_id = :r AND kind_id = 1",
                                   k=k["id"], r=k["entry"])}
    assert want
    assert _ids(_pages(client, h, api_key_id=k["id"], category="record.update", record_id=k["entry"])) == want
    assert not _pages(client, h, api_key_id=keyed["second"]["id"], record_id=k["entry"])


def test_a56_x02_by_key_shows_a_member_no_row_the_rule_hides(client, world, pool, keyed):
    hidden = keyed["private"]
    assert _rows(pool, "kind_id = 1 AND record_id = :r", r=hidden["entry"])
    assert _pages(client, world.h("alice"), api_key_id=hidden["id"]) == []
    assert _pages(client, world.h("bob"), api_key_id=hidden["id"])


@pytest.mark.parametrize("value", ("abc", "1.5", "1;2", "1 OR 1=1"))
def test_a56_x02_refuses_a_key_id_that_is_not_a_number(client, world, value):
    assert client.get(AUDIT, params={"api_key_id": value}, headers=world.h("sys")).status_code == 400


# ------------------------------------------------------------------------------ fixed permissions
TEMPLATE_OF = {"experiments": "experiments_templates", "items": "items_types"}
FLAGS = ((True, False), (False, True), (True, True), (False, False))


def _template(client, world, pool, kind, read, write):
    tid = _id(client.post("/api/v2/%s" % TEMPLATE_OF[kind], json={"title": "Flagged"}, headers=world.h("admin")))
    with pool.tx() as tx:                                 # no API sets them yet (open question 3): replication brings them
        tx.run("UPDATE oap.records SET canread_is_immutable = :r, canwrite_is_immutable = :w "
               "WHERE kind_id = :k AND id = :id", r=read, w=write, k=4 if kind == "items" else 3, id=tid)
    return tid


def _create_row(pool, kind, rid):
    rows = _rows(pool, "category = 'record.create' AND kind_id = :k AND record_id = :r", k=2 if kind == "items" else 1, r=rid)
    assert len(rows) == 1
    return rows[0]


@pytest.mark.parametrize("kind", tuple(TEMPLATE_OF))
@pytest.mark.parametrize("read, write", FLAGS)
def test_a57_a_record_from_a_template_shows_the_templates_flags_and_its_row_says_so(client, world, pool, kind, read, write):
    tid = _template(client, world, pool, kind, read, write)
    rid = _id(client.post("/api/v2/%s" % kind, json={"template": tid, "title": "From it"}, headers=world.h("alice")))
    got = client.get("/api/v2/%s/%d" % (kind, rid), headers=world.h("alice")).json()
    assert (got["canread_is_immutable"], got["canwrite_is_immutable"]) == (int(read), int(write))
    detail = _create_row(pool, kind, rid)["detail"] or {}
    assert (bool(detail.get("canread_is_immutable")), bool(detail.get("canwrite_is_immutable"))) == (read, write)


@pytest.mark.parametrize("kind", tuple(TEMPLATE_OF))
def test_a57_a_member_is_refused_a_flagged_permission_and_an_admins_change_is_recorded(client, world, pool, kind):
    tid = _template(client, world, pool, kind, True, True)
    rid = _id(client.post("/api/v2/%s" % kind, json={"template": tid, "title": "Fixed"}, headers=world.h("alice")))
    url = "/api/v2/%s/%d" % (kind, rid)
    before = client.get(url, headers=world.h("admin")).json()["canread"]
    assert client.patch(url, json={"canread": {"base": 40}}, headers=world.h("alice")).status_code == 403
    assert client.get(url, headers=world.h("admin")).json()["canread"] == before
    start = _top(pool)
    assert client.patch(url, json={"canread": {"base": 40}}, headers=world.h("admin")).status_code == 200
    row = [r for r in _rows(pool, "id > :t", t=start) if r["target"] == "canread"]
    assert len(row) == 1 and row[0]["actor_user_id"] == world.users["admin"]
    assert json.loads(row[0]["new_value"])["base"] == 40 and json.loads(row[0]["old_value"])["base"] != 40


@pytest.mark.parametrize("kind", tuple(TEMPLATE_OF))
def test_a57_a_record_created_with_no_template_has_neither_flag(client, world, pool, kind):
    rid = _id(client.post("/api/v2/%s" % kind, json={"title": "No template"}, headers=world.h("alice")))
    got = client.get("/api/v2/%s/%d" % (kind, rid), headers=world.h("alice")).json()
    assert (got["canread_is_immutable"], got["canwrite_is_immutable"]) == (0, 0)
    detail = _create_row(pool, kind, rid)["detail"] or {}
    assert not detail.get("canread_is_immutable") and not detail.get("canwrite_is_immutable")


def test_a57_a_member_cannot_set_a_flagged_permission_while_creating_from_the_template(client, world, pool):
    """The other way in to the same permission: the create body, where the record's flags are one line old."""
    tid = _template(client, world, pool, "experiments", True, False)
    r = client.post(ENTRIES, json={"template": tid, "title": "Sets it", "canread": {"base": 40}}, headers=world.h("alice"))
    assert r.status_code == 403, r.text
    rid = _id(client.post(ENTRIES, json={"template": tid, "title": "Admin", "canread": {"base": 40}}, headers=world.h("admin")))
    assert json.loads(client.get("%s/%d" % (ENTRIES, rid), headers=world.h("admin")).json()["canread"])["base"] == 40


# ------------------------------------------------------------------------------ the booker
def _t(days=1, hour=10):
    d = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)
    return d.replace(hour=hour, minute=0, second=0, microsecond=0).isoformat()


def _resource(client, world, title="Bookable", headers=None):
    h = headers or world.h("admin")
    iid = _id(client.post(ITEMS, json={"title": title}, headers=h))
    r = client.patch("%s/%d" % (ITEMS, iid), json={"is_bookable": 1}, headers=h)
    assert r.status_code == 200, r.text
    return iid


def _book(client, headers, iid, day=2, title="Run"):
    return _id(client.post("/api/v2/events/%d" % iid, json={"start": _t(day, 10), "end": _t(day, 11), "title": title},
                           headers=headers))


def _leaves(value, path=""):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _leaves(v, path + "/" + str(k))
    else:
        yield path, value


def _names_the_booker(row, uid, fullname):
    named = [(p, v) for p, v in _leaves(row["detail"] or {}) if "booker" in p]
    assert any(v == uid for _p, v in named), row["detail"]
    assert any(v == fullname for _p, v in named), row["detail"]


def _cancel_row(pool, eid):
    rows = [r for r in _rows(pool, "category = 'event.delete'") if (r["detail"] or {}).get("event_id") == eid]
    assert len(rows) == 1
    return rows[0]


@pytest.mark.parametrize("canceller", ("alice", "admin"))
def test_a58_a_cancellation_names_the_booker_whoever_cancels(client, world, pool, canceller):
    iid = _resource(client, world)
    eid = _book(client, world.h("alice"), iid)
    assert client.delete("/api/v2/event/%d" % eid, headers=world.h(canceller)).status_code == 204
    row = _cancel_row(pool, eid)
    assert row["actor_user_id"] == world.users[canceller]
    _names_the_booker(row, world.users["alice"], "Alice Test")


@pytest.fixture(scope="module")
def replicated(base_params, tmp_path_factory):
    """The stand-in 2.x carried into a scratch platform of its own, so a cancellation here upsets nobody."""
    with scratch.scratch(base_params, suffix="v11r_%d" % os.getpid()) as name:
        t = tmp_path_factory.mktemp("rep")
        updir = t / "uploads"
        (updir / "ab").mkdir(parents=True)
        (updir / "ab" / "abcd-1.txt").write_bytes(FILE_BYTES)
        cfg = settings_mod.Settings(database_url="postgresql:///%s" % name, files_root=str(t / "files"),
                                    secret_key_file=str(t / "no-secret.key"), pool_size=2)
        src = FakeSource().open()
        eng = sync_engine.Engine(cfg, src, Files(store_mod.for_settings(cfg), source_dir=str(updir)), floor=10_000_000,
                                 quiet=True)
        eng.migrate_full(trigger="cli")
        yield eng
        eng.close()


BEN, CY, LAB_FIVE = 2, 3, 5                # the stand-in's people and team
BOOKED_BY_BEN, BOOKED_BY_CY = 41, 42       # its two bookings


def _event_row(pool, eid):
    with pool.tx() as tx:
        return tx.one("SELECT * FROM oap.events WHERE id = :i", i=eid)


def test_a58_a_replicated_booking_has_no_create_row_and_a_second_replication_writes_nothing_for_it(replicated):
    pool = replicated.pool
    assert not _rows(pool, "category LIKE 'event.%'")
    before, event = _top(pool), _event_row(pool, BOOKED_BY_BEN)
    assert event is not None and event["user_id"] == BEN
    replicated.migrate_full(trigger="cli")
    assert not _rows(pool, "id > :t AND (category LIKE 'event.%' OR target = 'event')", t=before)
    assert _event_row(pool, BOOKED_BY_BEN) == event


def _cancel_as(pool, uid, eid):
    with pool.tx() as tx:
        p = principal_mod.load(tx, uid, LAB_FIVE, via="session")
        event_service.delete(tx, p, audit_writer.actor_for(p), eid)


def test_a58_a_replicated_booking_cancelled_names_its_booker(replicated):
    pool = replicated.pool
    _cancel_as(pool, CY, BOOKED_BY_BEN)        # Cy administers the team: the booker is somebody else
    _names_the_booker(_cancel_row(pool, BOOKED_BY_BEN), BEN, "Ben Two")
    _cancel_as(pool, CY, BOOKED_BY_CY)         # and his own
    _names_the_booker(_cancel_row(pool, BOOKED_BY_CY), CY, "Cy Three")
    # A later replication finds a booking 2.x still holds and 3.x cancelled. What becomes of the booking itself is
    # reconciliation's and not stated here. The audit log is: replication writes no audit row for a booking.
    top = _top(pool)
    replicated.migrate_full(trigger="cli")
    assert not _rows(pool, "id > :t AND category LIKE 'event.%'", t=top)
    assert len(_rows(pool, "category = 'event.delete'")) == 2


# ------------------------------------------------------------------------------ a purge's record
@pytest.fixture
def allow_purge(client, world):
    h = world.h("sys")
    assert client.patch("/api/v2/config", json={"allow_purge": "1"}, headers=h).status_code in (200, 204)
    yield
    client.patch("/api/v2/config", json={"allow_purge": "0"}, headers=h)


def _purge_team(client, cfg, pool, world):
    """A team of its own, with a site administrator acting in it, holding two entries, one with one of everything."""
    tag = secrets.token_hex(3)
    name = "Purge %s" % tag
    tid = _id(client.post("/api/v2/teams", json={"name": name}, headers=world.h("sys")))
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, true)",
               u=world.users["sys"], t=tid)
        _k, key = apikeys.create(tx, pepper, world.users["sys"], tid, "purge " + tag, can_write=True)
    h = {"Authorization": key}
    full = _id(client.post(ENTRIES, json={"title": "Full é"}, headers=h))
    bare = _id(client.post(ENTRIES, json={"title": "Bare"}, headers=h))
    res = _resource(client, world, "Purged resource", headers=h)
    other = _resource(client, world, "Linked resource", headers=h)
    url = "%s/%d" % (ENTRIES, full)
    assert client.post(url + "/comments", json={"comment": "c"}, headers=h).status_code == 201
    assert client.post(url + "/comments", json={"comment": "c2"}, headers=h).status_code == 201
    assert client.post(url + "/steps", json={"body": "s"}, headers=h).status_code == 201
    assert client.post(url + "/uploads", files={"file": ("p.txt", b"purge me", "text/plain")}, headers=h).status_code == 201
    assert client.post(url + "/items_links/%d" % other, headers=h).status_code == 201
    assert client.post(url + "/experiments_links/%d" % bare, headers=h).status_code == 201
    event = _book(client, h, res, day=3, title="Goes with its resource")
    kept = _book(client, h, res, day=4, title="Linked to an entry")
    assert client.patch("/api/v2/event/%d" % kept, json={"target": "experiment", "id": full}, headers=h).status_code == 200
    return {"id": tid, "name": name, "h": h, "full": full, "bare": bare, "res": res, "other": other, "events": [event, kept]}


def _purged(pool, team, category):
    return _rows(pool, "category = :c AND team_id = :t", c=category, t=team)


def _record_facts(client, h, url, kind):
    r = client.get(url, headers=h).json()
    return {"kind": kind, "id": r["id"], "title": r["title"], "owner": r["userid"], "comments": len(r["comments"]),
            "steps": len(r["steps"]), "uploads": len(r["uploads"]),
            "links": len(r["experiments_links"]) + len(r["items_links"])}


def _event_facts(client, h, eid):
    e = client.get("/api/v2/event/%d" % eid, headers=h).json()
    return {"id": e["id"], "record_id": e["item"], "record_title": e["item_title"], "start": e["start"], "end": e["end"],
            "title": e["title_only"], "user_id": e["userid"]}


def test_a59_a_purge_records_each_record_and_scheduled_event_field_by_field(client, cfg, world, pool, allow_purge):
    t = _purge_team(client, cfg, pool, world)
    h = t["h"]
    records = [_record_facts(client, h, "%s/%d" % (ENTRIES, t[k]), "entries") for k in ("full", "bare")] + \
              [_record_facts(client, h, "%s/%d" % (ITEMS, t[k]), "items") for k in ("res", "other")]
    assert records[0]["comments"] == 2 and records[0]["steps"] == 1 and records[0]["uploads"] == 1
    assert records[0]["links"] == 2 and records[2]["id"] == t["res"]
    events = [_event_facts(client, h, e) for e in t["events"]]
    r = client.post("/api/v2/oap/teams/%d/purge" % t["id"], json={"kinds": ["entries", "items"], "confirm": t["name"]},
                    headers=world.h("sys"))
    assert r.status_code == 200, r.text
    assert sorted(_keyed(_purged(pool, t["id"], "purge.record"))) == sorted(_keyed_facts(records))
    assert sorted(_keyed(_purged(pool, t["id"], "purge.event"))) == sorted(_keyed_facts(events))
    assert len(_purged(pool, t["id"], "purge")) == 1


def _keyed(rows):
    return [json.dumps({k: v for k, v in (r["detail"] or {}).items()}, sort_keys=True) for r in rows]


def _keyed_facts(facts):
    return [json.dumps(f, sort_keys=True) for f in facts]


def test_a59_a_purge_records_only_what_it_removed(client, cfg, world, pool, allow_purge):
    """Purging entries alone removes no scheduled event, and the event once linked to an entry stays, unlinked."""
    t = _purge_team(client, cfg, pool, world)
    r = client.post("/api/v2/oap/teams/%d/purge" % t["id"], json={"kinds": ["entries"], "confirm": t["name"]},
                    headers=world.h("sys"))
    assert r.status_code == 200, r.text
    assert sorted(x["detail"]["id"] for x in _purged(pool, t["id"], "purge.record")) == sorted((t["full"], t["bare"]))
    assert _purged(pool, t["id"], "purge.event") == []
    for eid in t["events"]:
        assert client.get("/api/v2/event/%d" % eid, headers=t["h"]).status_code == 200


REFUSED = {"wrong confirm": (lambda t: {"kinds": ["entries"], "confirm": "no"}, "sys", 400),
           "unknown kind": (lambda t: {"kinds": ["nope"], "confirm": t["name"]}, "sys", 400),
           "not a sysadmin": (lambda t: {"kinds": ["entries"], "confirm": t["name"]}, "admin", 403),
           "signed record": (lambda t: {"kinds": ["entries"], "confirm": t["name"]}, "sys", 400)}


@pytest.mark.parametrize("why", tuple(REFUSED))
def test_a59_a_refused_purge_writes_no_row_and_removes_nothing(client, cfg, world, pool, allow_purge, why):
    t = _purge_team(client, cfg, pool, world)
    if why == "signed record":
        with pool.tx() as tx:
            tx.run("UPDATE oap.records SET signature_count = 1 WHERE team_id = :team AND kind_id = 1 AND id = :i",
                   team=t["id"], i=t["bare"])
    body, who, status = REFUSED[why]
    top = _top(pool)
    r = client.post("/api/v2/oap/teams/%d/purge" % t["id"], json=body(t), headers=world.h(who))
    assert r.status_code == status, r.text
    assert not _rows(pool, "id > :t AND category LIKE 'purge%'", t=top)
    assert client.get("%s/%d" % (ENTRIES, t["full"]), headers=t["h"]).status_code == 200


def test_a59_a_purge_switched_off_writes_no_row(client, cfg, world, pool):
    t = _purge_team(client, cfg, pool, world)
    assert client.patch("/api/v2/config", json={"allow_purge": "0"}, headers=world.h("sys")).status_code in (200, 204)
    top = _top(pool)
    r = client.post("/api/v2/oap/teams/%d/purge" % t["id"], json={"kinds": ["entries"], "confirm": t["name"]},
                    headers=world.h("sys"))
    assert r.status_code == 403
    assert not _rows(pool, "id > :t AND category LIKE 'purge%'", t=top)


def test_a59_category_purge_returns_these_rows_and_the_summary_and_the_chain_verifies(client, cfg, world, pool, allow_purge):
    t = _purge_team(client, cfg, pool, world)
    assert client.post("/api/v2/oap/teams/%d/purge" % t["id"], json={"kinds": ["entries", "items"], "confirm": t["name"]},
                       headers=world.h("sys")).status_code == 200
    h = world.h("sys")
    got = _pages(client, h, category="purge", team=t["id"])
    assert sorted({e["category"] for e in got}) == ["purge", "purge.event", "purge.record"]
    assert _ids(got) == {r["id"] for r in _rows(pool, "team_id = :t AND category LIKE 'purge%'", t=t["id"])}
    assert client.get(VERIFY, headers=h).json()["ok"] is True


def test_a59_category_purge_finds_the_summary_row_by_itself(client, cfg, world, pool, allow_purge):
    """The filter reads a name with no dot as a family, 'purge.%', which leaves the summary row out. It is a row
    in the log today and no category filter reaches it."""
    t = _purge_team(client, cfg, pool, world)
    assert client.post("/api/v2/oap/teams/%d/purge" % t["id"], json={"kinds": ["entries"], "confirm": t["name"]},
                       headers=world.h("sys")).status_code == 200
    assert "purge" in {e["category"] for e in _pages(client, world.h("sys"), category="purge", team=t["id"])}


# ------------------------------------------------------------------------------ a booking stays
def _booking_is_there(client, h, eid, frozen):
    assert client.get("/api/v2/event/%d" % eid, headers=h).json() == frozen
    listed = client.get("/api/v2/events", params={"start": _t(1, 0), "end": _t(9, 0)}, headers=h).json()
    assert [e for e in listed if e["id"] == eid] == [frozen]


def test_a60_a_booking_survives_its_resource_being_withdrawn(client, world):
    h = world.h("admin")
    iid = _resource(client, world, "Withdrawn")
    eid = _book(client, world.h("alice"), iid, title="Keeps its place")
    frozen = client.get("/api/v2/event/%d" % eid, headers=h).json()
    url = "%s/%d" % (ITEMS, iid)
    assert client.patch(url, json={"is_bookable": 0}, headers=h).status_code == 200
    _booking_is_there(client, h, eid, frozen)
    assert client.patch(url, json={"action": "archive"}, headers=h).status_code == 200
    assert client.get(url, headers=h).json()["state"] == 2
    _booking_is_there(client, h, eid, frozen)
    assert client.delete(url, headers=h).status_code == 204
    assert client.get(url, headers=h).json()["state"] == 3
    _booking_is_there(client, h, eid, frozen)


# ------------------------------------------------------------------------------ /batch and a lock
def _tagged(client, world, kinds=("experiments", "experiments", "experiments")):
    tag = "zz-lock-%s" % secrets.token_hex(3)
    made = []
    for kind in kinds:
        rid = _id(client.post("/api/v2/%s" % kind, json={"title": "Locked batch"}, headers=world.h("alice")))
        assert client.post("/api/v2/%s/%d/tags" % (kind, rid), json={"tag": tag}, headers=world.h("alice")).status_code == 201
        made.append("/api/v2/%s/%d" % (kind, rid))
    tag_id = client.get(made[0] + "/tags", headers=world.h("admin")).json()[0]["tag_id"]
    return made, tag_id


def _lock(client, world, url):
    r = client.patch(url, json={"action": "lock"}, headers=world.h("alice"))
    assert r.status_code == 200 and r.json()["locked"] == 1, r.text


def _snapshot(client, world, urls):
    return {u: client.get(u, headers=world.h("admin")).json() for u in urls}


def _lookup(client, world, table):
    return _id(client.post("/api/v2/teams/current/%s" % table, json={"name": "Lock " + secrets.token_hex(3), "color": "29AEB9"},
                           headers=world.h("admin")))


def _action(client, world, name):
    """(the request's fields, what a record shows once the action applied)."""
    if name == "archive":
        return {}, lambda r: r["state"] == 2
    if name == "unarchive":
        return {}, lambda r: r["state"] == 1
    if name == "delete":
        return {}, lambda r: r["state"] == 3
    if name == "updatecategory":
        c = _lookup(client, world, "experiments_categories")
        return {"target": c}, lambda r: r["category"] == c
    if name == "updatestatus":
        s = _lookup(client, world, "experiments_status")
        return {"target": s}, lambda r: r["status"] == s
    if name == "updatecanread":
        return {"target": json.dumps({"base": 20})}, lambda r: json.loads(r["canread"])["base"] == 20
    if name == "updatecanwrite":
        return {"target": json.dumps({"base": 10})}, lambda r: json.loads(r["canwrite"])["base"] == 10
    return {"target": "zz-added-past-a-lock"}, lambda r: "zz-added-past-a-lock" in (r["tags"] or "")


WRITES = ("archive", "unarchive", "delete", "updatecategory", "updatestatus", "updatecanread", "updatecanwrite", "addtag")


def _batch(client, world, action, tag_id, **fields):
    return client.post("/api/v2/batch", json=dict(fields, action=action, tags=[tag_id]), headers=world.h("admin"))


@pytest.mark.parametrize("action", WRITES)
def test_a61_a_batch_over_a_locked_record_answers_423_and_changes_nothing(client, world, pool, action):
    urls, tag_id = _tagged(client, world)
    fields, applied = _action(client, world, action)
    if action == "unarchive":                             # it chooses records that are archived
        assert _batch(client, world, "archive", tag_id).status_code == 201
    _lock(client, world, urls[1])                          # in the middle: a build that checks as it goes writes the first
    before, top = _snapshot(client, world, urls), _top(pool)
    r = _batch(client, world, action, tag_id, **fields)
    assert r.status_code == 423, r.text
    assert r.json()["message"] == LOCKED
    assert _snapshot(client, world, urls) == before
    assert not _rows(pool, "id > :t", t=top)
    # the same batch, once a team admin has unlocked it
    assert _batch(client, world, "forceunlock", tag_id).status_code == 201
    r = _batch(client, world, action, tag_id, **fields)
    assert r.status_code == 201, r.text
    assert all(applied(rec) for rec in _snapshot(client, world, urls).values())


def test_a61_the_refusal_says_how_many_chosen_records_are_locked(client, world):
    urls, tag_id = _tagged(client, world, kinds=("experiments",) * 5)
    _lock(client, world, urls[0])
    _lock(client, world, urls[3])
    r = _batch(client, world, "archive", tag_id)
    assert r.status_code == 423, r.text
    assert re.search(r"\b2\b", r.json()["description"] + " " + r.json()["message"]), r.text


def test_a61_a_locked_resource_refuses_a_batch_chosen_across_both_kinds(client, world):
    urls, tag_id = _tagged(client, world, kinds=("experiments", "items"))
    _lock(client, world, urls[1])
    before = _snapshot(client, world, urls)
    assert _batch(client, world, "archive", tag_id).status_code == 423
    assert _snapshot(client, world, urls) == before


def test_a61_a_lock_the_batch_did_not_choose_does_not_stop_it(client, world):
    urls, tag_id = _tagged(client, world, kinds=("experiments", "experiments"))
    apart = _id(client.post(ENTRIES, json={"title": "Not chosen"}, headers=world.h("alice")))
    _lock(client, world, "%s/%d" % (ENTRIES, apart))
    assert _batch(client, world, "archive", tag_id).status_code == 201
    assert all(r["state"] == 2 for r in _snapshot(client, world, urls).values())


@pytest.mark.parametrize("action, locked_after, changed", (("forcelock", 1, 2), ("lock", 1, 2), ("forceunlock", 0, 1),
                                                           ("unlock", 0, 1)))
def test_a61_the_four_lock_actions_over_that_selection_behave_as_before(client, world, action, locked_after, changed):
    urls, tag_id = _tagged(client, world)
    _lock(client, world, urls[1])
    r = _batch(client, world, action, tag_id)
    assert r.status_code == 201 and r.headers["location"].endswith("/batch/%d" % changed), r.text
    assert {rec["locked"] for rec in _snapshot(client, world, urls).values()} == {locked_after}


# ------------------------------------------------------------------------------ a metadata change
def _meta(**values):
    return {"extra_fields": {k: {"type": "text", "value": v} for k, v in values.items()}}


def _updates_since(pool, top, eid):
    return _rows(pool, "id > :t AND kind_id = 1 AND record_id = :r AND category = 'record.update'", t=top, r=eid)


def _one_row_per_field(rows, want):
    """want is {field: (old, new)}. One row each, naming that field, holding that field's values."""
    assert len(rows) == len(want), [r["target"] for r in rows]
    for field, (old, new) in want.items():
        match = [r for r in rows if field in (r["target"] or "")]
        assert len(match) == 1, (field, [r["target"] for r in rows])
        assert (match[0]["old_value"], match[0]["new_value"]) == (old, new)


def test_r37_updating_metadata_fields_writes_one_row_per_field_with_its_own_values(client, world, pool):
    eid = _id(client.post(ENTRIES, json={"title": "Meta", "metadata": json.dumps(_meta(pH="7", Temp="20", Lot="L1"))},
                          headers=world.h("alice")))
    top = _top(pool)
    r = client.patch("%s/%d" % (ENTRIES, eid), json={"action": "updatemetadatafield", "pH": "8", "Temp": "25", "Lot": "L1"},
                     headers=world.h("alice"))
    assert r.status_code == 200, r.text
    _one_row_per_field(_updates_since(pool, top, eid), {"pH": ("7", "8"), "Temp": ("20", "25")})
    history = r.json()["changelog"]
    assert any("pH" in (c["target"] or "") and c["content"] == "8" and c["old_value"] == "7" for c in history)


def test_r37_a_whole_metadata_document_writes_one_row_per_field_that_changed(client, world, pool):
    """Two ways in, one rule: the same field-by-field record from a PATCH of the whole document, with a field
    added and a field removed, whose missing side is empty."""
    eid = _id(client.post(ENTRIES, json={"title": "Meta doc", "metadata": json.dumps(_meta(pH="7", Temp="20", Lot="L1"))},
                          headers=world.h("alice")))
    top = _top(pool)
    r = client.patch("%s/%d" % (ENTRIES, eid), json={"metadata": json.dumps(_meta(pH="8", Temp="20", Added="new"))},
                     headers=world.h("alice"))
    assert r.status_code == 200, r.text
    _one_row_per_field(_updates_since(pool, top, eid), {"pH": ("7", "8"), "Added": (None, "new"), "Lot": ("L1", None)})


def test_r37_a_change_to_a_fields_definition_or_outside_the_fields_still_writes_a_row(client, world, pool):
    """Field by field must not mean silent where no field's value moved."""
    first = {"elabftw": {"display_main_text": True}, "extra_fields": {"pH": {"type": "text", "value": "7"}}}
    eid = _id(client.post(ENTRIES, json={"title": "Meta shape", "metadata": json.dumps(first)}, headers=world.h("alice")))
    top = _top(pool)
    second = {"elabftw": {"display_main_text": False}, "extra_fields": {"pH": {"type": "number", "value": "7"}}}
    r = client.patch("%s/%d" % (ENTRIES, eid), json={"metadata": json.dumps(second)}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    rows = {x["target"]: x for x in _updates_since(pool, top, eid)}
    assert set(rows) == {"metadata", "metadata_pH"}
    assert json.loads(rows["metadata_pH"]["new_value"])["type"] == "number"
    assert json.loads(rows["metadata"]["old_value"]) == {"elabftw": {"display_main_text": True}}


def test_r37_a_metadata_change_that_changes_nothing_writes_no_row(client, world, pool):
    eid = _id(client.post(ENTRIES, json={"title": "Meta same", "metadata": json.dumps(_meta(pH="7"))}, headers=world.h("alice")))
    top = _top(pool)
    r = client.patch("%s/%d" % (ENTRIES, eid), json={"action": "updatemetadatafield", "pH": "7"}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    assert _updates_since(pool, top, eid) == []
