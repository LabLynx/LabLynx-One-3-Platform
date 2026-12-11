# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths and preference names keep the earlier product's names
"""D.5130: a cancelled booking tells the booker only when their notif_event_deleted setting is on
(EVT-05's design note), and emails them only when notif_event_deleted_email is on; unset reads as on,
as the step-deadline sender reads its own setting. A request notice has no setting of its own in the
preference list (people/service.py _NOTICES), so it is still always emailed, as RQA-02 says."""
import datetime as dt
import json


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _t(days, hour):
    d = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).replace(hour=hour, minute=0, second=0,
                                                                             microsecond=0)
    return d.isoformat()


def _prefs(pool, uid, prefs):
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET prefs = coalesce(prefs, '{}'::jsonb) - 'notif_event_deleted' "
               "- 'notif_event_deleted_email' || CAST(:p AS jsonb) WHERE id = :u", p=json.dumps(prefs), u=uid)


def _notice(pool, uid, eid):
    with pool.tx() as tx:
        rows = tx.all("SELECT send_email, body FROM oap.notifications WHERE user_id = :u AND category = 30", u=uid)
    return [r for r in rows if (r["body"] or {}).get("event_id") == eid]


def _cancel(client, world, iid, day):
    eid = _id(client.post("/api/v2/events/%d" % iid, json={"start": _t(day, 10), "end": _t(day, 11)},
                          headers=world.h("bob")))
    assert client.delete("/api/v2/event/%d" % eid, headers=world.h("admin")).status_code == 204
    return eid


def test_event_deleted_notice_honors_the_bookers_settings(client, world, pool):
    iid = _id(client.post("/api/v2/items", json={"title": "D.5130 scope"}, headers=world.h("admin")))
    assert client.patch("/api/v2/items/%d" % iid, json={"is_bookable": 1},
                        headers=world.h("admin")).status_code == 200
    bob = world.users["bob"]
    try:
        _prefs(pool, bob, {})                                   # unset: told, and emailed
        n = _notice(pool, bob, _cancel(client, world, iid, 2))
        assert len(n) == 1 and n[0]["send_email"] is True
        _prefs(pool, bob, {"notif_event_deleted": 1, "notif_event_deleted_email": 0})
        n = _notice(pool, bob, _cancel(client, world, iid, 3))
        assert len(n) == 1 and n[0]["send_email"] is False      # told on screen, no email
        _prefs(pool, bob, {"notif_event_deleted": "0", "notif_event_deleted_email": 1})
        assert _notice(pool, bob, _cancel(client, world, iid, 4)) == []    # setting off: not told at all
    finally:
        _prefs(pool, bob, {})


def test_request_notice_is_still_always_emailed(client, world, pool):
    xid = _id(client.post("/api/v2/experiments", json={"title": "D.5130 request"}, headers=world.h("alice")))
    r = client.post("/api/v2/experiments/%d/request_actions" % xid,
                    json={"target_userid": world.users["bob"], "target_action": 10}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    with pool.tx() as tx:
        rows = tx.all("SELECT send_email, body FROM oap.notifications WHERE user_id = :u", u=world.users["bob"])
    assert any((x["body"] or {}).get("entity_id") == xid and x["send_email"] is True for x in rows)
