# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names
"""#105 R31 (work list D.4526): the Platform's audit log is LabLynx.One 3's record of writes. Its six named answers,
each proved here as a write with a key and the row it leaves (append-only, hash-chained, naming the person, the key,
the record, the target and the values before and after):

  TEAMS-6.9   a read-only extra field is not protected, but its change is recorded
  TEAMS-9.16  a locked record refuses a write with a key and through /batch; a lock action still works
  TEAMS-5.7   a permission fixed on a record refuses a person who is not a team admin; the admin's change is recorded
  TEAMS-10.9  an import-run identifier can be overwritten, and the change is recorded
  TEAMS-11.4  a cancelled booking is recorded whoever cancels it, naming the booker
  TEAMS-11.8  a withdrawn (archived) resource keeps its bookings"""
import datetime as dt
import json


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _top(pool):
    with pool.tx() as tx:
        return tx.val("SELECT coalesce(max(id), 0) FROM oap.audit_events")


def _rows(pool, top, **where):
    sql = "SELECT * FROM oap.audit_events WHERE id > :top" + "".join(" AND %s = :%s" % (k, k) for k in where)
    with pool.tx() as tx:
        return tx.all(sql + " ORDER BY id", top=top, **where)


def _t(days, hour):
    d = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).replace(hour=hour, minute=0, second=0,
                                                                             microsecond=0)
    return d.isoformat()


def _named(row, world, who):
    """The row names the person and the key the write was made with."""
    return (row["actor_kind"] == "apikey" and row["actor_user_id"] == world.users[who]
            and row["api_key_id"] is not None and len(row["hash"]) == 32 and len(row["prev_hash"]) == 32)


def _field_change_is_recorded(client, world, pool, name, extra):
    xid = _id(client.post("/api/v2/experiments", json={"title": "R31 %s" % name}, headers=world.h("alice")))
    meta = {"extra_fields": {name: dict(extra, type="text", value="first")}}
    url = "/api/v2/experiments/%d" % xid
    assert client.patch(url, json={"metadata": json.dumps(meta)}, headers=world.h("alice")).status_code == 200
    meta["extra_fields"][name]["value"] = "second"
    top = _top(pool)
    r = client.patch(url, json={"metadata": json.dumps(meta)}, headers=world.h("alice"))
    assert r.status_code == 200, r.text                    # not protected
    rows = _rows(pool, top, category="record.update", record_id=xid)
    hit = [x for x in rows if x["target"] == "metadata_%s" % name]
    assert len(hit) == 1, [(x["target"], x["old_value"], x["new_value"]) for x in rows]
    assert "first" in hit[0]["old_value"] and "second" in hit[0]["new_value"] and _named(hit[0], world, "alice")


def test_teams_6_9_a_read_only_field_is_written_past_and_the_change_is_recorded(client, world, pool):
    _field_change_is_recorded(client, world, pool, "Batch number", {"readonly": True})


def test_teams_10_9_an_import_run_identifier_is_overwritten_and_the_change_is_recorded(client, world, pool):
    _field_change_is_recorded(client, world, pool, "Import run", {})


def test_teams_9_16_a_locked_record_refuses_a_key_and_a_batch_but_not_a_lock_action(client, world, pool):
    xid = _id(client.post("/api/v2/experiments", json={"title": "R31 locked"}, headers=world.h("alice")))
    url = "/api/v2/experiments/%d" % xid
    tag = "zz-r31-%d" % xid
    assert client.post(url + "/tags", json={"tag": tag}, headers=world.h("alice")).status_code == 201
    tid = [t["tag_id"] for t in client.get(url + "/tags", headers=world.h("alice")).json() if t["tag"] == tag][0]
    r = client.patch(url, json={"action": "lock"}, headers=world.h("alice"))
    assert r.status_code == 200 and r.json()["locked"] == 1, r.text
    top = _top(pool)
    assert client.patch(url, json={"title": "changed"}, headers=world.h("alice")).status_code == 423
    r = client.post("/api/v2/batch", json={"action": "archive", "tags": [tid]}, headers=world.h("admin"))
    assert r.status_code == 423, r.text
    assert client.get(url, headers=world.h("admin")).json()["title"] == "R31 locked"
    assert not [x for x in _rows(pool, top, record_id=xid) if x["category"] == "record.update"]
    r = client.patch(url, json={"action": "forceunlock"}, headers=world.h("admin"))   # one of the four lock actions
    assert r.status_code == 200 and r.json()["locked"] == 0, r.text
    assert [x for x in _rows(pool, top, record_id=xid) if x["category"] == "record.lock"]


def test_teams_5_7_a_fixed_permission_refuses_a_member_and_the_admins_change_is_recorded(client, world, pool):
    xid = _id(client.post("/api/v2/experiments", json={"title": "R31 fixed"}, headers=world.h("alice")))
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET canread_is_immutable = true WHERE kind_id = 1 AND id = :id", id=xid)
    url = "/api/v2/experiments/%d" % xid
    top = _top(pool)
    assert client.patch(url, json={"canread": {"base": 40}}, headers=world.h("alice")).status_code == 403
    assert not _rows(pool, top, category="record.update", record_id=xid)
    assert client.patch(url, json={"canread": {"base": 40}}, headers=world.h("admin")).status_code == 200
    rows = [x for x in _rows(pool, top, category="record.update", record_id=xid) if x["target"].startswith("canread")]
    assert rows and _named(rows[0], world, "admin")


def test_teams_11_4_and_11_8_a_cancelled_booking_is_recorded_and_a_withdrawn_resource_keeps_its_bookings(
        client, world, pool):
    h = world.h("admin")
    iid = _id(client.post("/api/v2/items", json={"title": "R31 resource"}, headers=h))
    assert client.patch("/api/v2/items/%d" % iid, json={"is_bookable": 1}, headers=h).status_code == 200
    book = lambda day, who: _id(client.post("/api/v2/events/%d" % iid, json={"start": _t(day, 10), "end": _t(day, 11)},
                                            headers=world.h(who)))
    for day, canceller in ((8, "bob"), (9, "admin")):     # by the booker, and by the team admin
        eid = book(day, "bob")
        top = _top(pool)
        assert client.delete("/api/v2/event/%d" % eid, headers=world.h(canceller)).status_code == 204
        rows = _rows(pool, top, category="event.delete")
        assert len(rows) == 1 and _named(rows[0], world, canceller), rows
        assert rows[0]["detail"]["booker"]["id"] == world.users["bob"]
    kept = book(10, "alice")
    assert client.patch("/api/v2/items/%d" % iid, json={"action": "archive"}, headers=h).status_code == 200
    ev = client.get("/api/v2/event/%d" % kept, headers=h)
    assert ev.status_code == 200 and ev.json()["item"] == iid
