# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Reading the audit log and verifying its hash chain.

Who sees what: a sysadmin or a site-scope key sees every event; a team admin sees
the events of the teams they administer (an event's team is its own, or for a row copied from 2.x, which carries
none, its record's team), but of an event about a record they cannot read (a member's owner-only entry) only that it
happened: its old_value, new_value and detail come back empty, since they can hold the record's whole text (security
code review of the 0.3.0 test copy, F-006), and the same for a person's own to-do items, favorite tags, notifications,
preferences and default permissions, whose contents only that person reads (round 2, F-011); everybody else sees the events of records they can read
(the permission engine's list filter) and their own events. Pages are newest first, at most 1000,
with an opaque cursor (the last id returned). Every filter narrows what that rule lets through, and none
widens it. A category with no dot is a family: the row of that name and every 'name.something' under it.
"""
import datetime
import re

from .. import errors, timefmt
from ..perms import engine
from ..records import kinds as K


def _int(v, name):
    try:
        return int(v)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for %s" % name)


def _key_id(v):
    """api_key_id as a filter. It answers 400 rather than being dropped, so a value that is not a key's id can
    never read as 'every key', and nothing but plain digits reaches the query."""
    if not re.fullmatch(r"[0-9]{1,10}", str(v)) or int(v) > 2147483647:
        raise errors.bad("Incorrect value for api_key_id")
    return int(v)


# A person's own lists and settings, which no one else reads (a to-do item, a favorite tag, a notification, a preference,
# default permissions): each such event is the person's own, so its old_value, new_value and detail come back to that
# person (and a sysadmin) only. A team admin still sees that it happened (security code review of the 0.3.0 test copy,
# round 2, F-011).
_PERSONAL = ("(a.rid IS NULL AND (a.category LIKE 'todo.%' OR a.category LIKE 'favtag.%' "
             "OR a.category LIKE 'notification.%' OR (a.category = 'user.update' AND (a.target LIKE 'prefs.%' "
             "OR a.target IN ('default_read', 'default_write')))))")


# A person's own events, while they belong to the team the event is in (an event's team is its own, or for a row that carries
# none, its record's). Once someone has left a team, the contents of what they did there are no longer theirs to read
# (#103 R38, step 5.12, H-06). Events that belong to no team (their own sign-ins) stay theirs.
_OWN = ("(a.actor_user_id = :me AND (COALESCE(a.team_id, (SELECT rt0.team_id FROM oap.records rt0 WHERE rt0.rid = a.rid)) "
        "IS NULL OR COALESCE(a.team_id, (SELECT rt1.team_id FROM oap.records rt1 WHERE rt1.rid = a.rid)) "
        "= ANY(CAST(:mine AS int[]))))")


def list_events(tx, p, q):
    q = q or {}
    limit = _int(q.get("limit") or 100, "limit")
    if limit < 1 or limit > 1000:
        raise errors.bad("Incorrect value for limit: 1 to 1000")
    where, params = [], {"lim": limit}
    shown = "TRUE"
    if p.is_sysadmin or p.site_scope:
        pass
    else:
        cond, fp = engine.list_filter(p, engine.READ, alias="r")
        shown = ("(" + _OWN + " OR (NOT " + _PERSONAL + " AND (a.rid IS NULL OR EXISTS (SELECT 1 FROM "
                 "oap.records r WHERE r.rid = a.rid AND " + cond + "))))")
        params.update(fp)
        where.append("(a.team_id = ANY(CAST(:adm AS int[])) OR (a.team_id IS NULL AND EXISTS (SELECT 1 FROM oap.records rt "
                     "WHERE rt.rid = a.rid AND rt.team_id = ANY(CAST(:adm AS int[])))) OR " + _OWN + " OR EXISTS "
                     "(SELECT 1 FROM oap.records r WHERE r.rid = a.rid AND " + cond + "))")
        params["adm"] = sorted(p.admin_teams)
        params["me"] = p.user_id
        params["mine"] = sorted(p.member_teams)
    if q.get("cursor"):
        where.append("a.id < :cur")
        params["cur"] = _int(q["cursor"], "cursor")
    if q.get("since"):
        where.append("a.at >= :since")
        params["since"] = _when(q["since"], "since")
    if q.get("until"):
        day = _day(q["until"])
        if day is not None:
            # a date alone means the whole of that day: LabLynx OAP Admin's To box sends one, and To today found nothing
            # made today (a timed run on 2026-11-27)
            where.append("a.at < :until")
            params["until"] = timefmt.parse_datetime((day + datetime.timedelta(days=1)).isoformat() + " 00:00:00")
        else:
            where.append("a.at <= :until")
            params["until"] = _when(q["until"], "until")
    if q.get("category"):
        c = str(q["category"])
        if c.endswith(".*"):
            where.append("a.category LIKE :cat")
            params["cat"] = c.rstrip("*").rstrip(".") + ".%"
        elif "." not in c:
            where.append("(a.category = :cat_name OR a.category LIKE :cat)")
            params["cat_name"] = c
            params["cat"] = c + ".%"
        else:
            where.append("a.category = :cat")
            params["cat"] = c
    if q.get("actor"):
        where.append("a.actor_user_id = :actor")
        params["actor"] = _int(q["actor"], "actor")
    if q.get("team"):
        # an event's team is its own, or for a row that carries none (one copied from 2.x), its record's team
        where.append("(a.team_id = :team OR (a.team_id IS NULL AND EXISTS (SELECT 1 FROM oap.records rt "
                     "WHERE rt.rid = a.rid AND rt.team_id = :team)))")
        params["team"] = _int(q["team"], "team")
    if q.get("target"):
        t = str(q["target"])
        if len(t) > 200:
            raise errors.bad("Incorrect value for target: at most 200 characters")
        where.append("a.target = :target")
        params["target"] = t
    if q.get("kind"):
        where.append("a.kind_id = :kind")
        params["kind"] = K.own(str(q["kind"])).id
    if q.get("record_id"):
        where.append("a.record_id = :rec")
        params["rec"] = _int(q["record_id"], "record_id")
    if q.get("accessed"):
        # #103 R107 (2): who saw this record, from the index built from the access entries (audit/access.py)
        kind_name, _, rec = str(q["accessed"]).partition(":")
        if kind_name not in K.BY_OWN_NAME:
            raise errors.bad("Incorrect value for accessed: <kind>:<record id>, kind one of %s" % ", ".join(K.BY_OWN_NAME))
        where.append("a.id IN (SELECT x.event_id FROM oap.access_index x WHERE x.kind_id = :acc_kind AND x.record_id = :acc_rec)")
        params.update(acc_kind=K.BY_OWN_NAME[kind_name].id, acc_rec=_int(rec, "accessed"))
    if "api_key_id" in q:
        where.append("a.api_key_id = :key")
        params["key"] = _key_id(q["api_key_id"])
    sql = ("SELECT a.id, a.at, a.actor_kind, a.actor_user_id, a.api_key_id, a.application, u.firstname, u.lastname, "
           "a.team_id, a.category, a.kind_id, a.record_id, a.target, a.old_value, a.new_value, a.detail, a.origin, "
           "a.orig_at, " + shown + " AS shown "
           "FROM oap.audit_events a LEFT JOIN oap.users u ON u.id = a.actor_user_id")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY a.id DESC LIMIT :lim"
    rows = tx.all(sql, **params)
    events = [{"id": r["id"], "at": timefmt.out(r["at"]), "actor_kind": r["actor_kind"],
               "actor_user_id": r["actor_user_id"], "api_key_id": r["api_key_id"], "application": r["application"],
               "fullname": ("%s %s" % (r["firstname"] or "", r["lastname"] or "")).strip() or None,
               "team_id": r["team_id"], "category": r["category"],
               "kind": K.own_name(K.BY_ID[r["kind_id"]]) if r["kind_id"] in K.BY_ID else None,
               "record_id": r["record_id"], "target": r["target"],
               "old_value": r["old_value"] if r["shown"] else None,
               "new_value": r["new_value"] if r["shown"] else None,
               "detail": r["detail"] if r["shown"] else None, "origin": r["origin"],
               "orig_at": timefmt.out(r["orig_at"])} for r in rows]
    return {"events": events, "next": str(events[-1]["id"]) if len(events) == limit else None}


def _day(v):
    """The date when `v` is a date alone (no time of day), else None."""
    if not re.fullmatch(r"[0-9]{4}-?[0-9]{2}-?[0-9]{2}", str(v).strip()):
        return None
    try:
        return timefmt.parse_date(v)
    except ValueError:
        return None


def _when(v, name):
    try:
        return timefmt.parse_datetime(v)
    except ValueError:
        try:
            d = timefmt.parse_date(v)
        except ValueError:
            raise errors.bad("Incorrect value for %s" % name)
        return timefmt.parse_datetime(d.isoformat() + " 00:00:00")


def verify_whole(pool, settings, p, q):
    """X-03: the whole-chain comparison with the outside copy (#103 R89), or a partial walk with from/to. Every field the
    answer had stays; result, checks, outside_copy, anchor_note and covered_upto_id are added."""
    if not p.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can verify the audit log.")
    from . import compare, outside
    q = q or {}
    from_id = _int(q["from"], "from") if q.get("from") else None
    to_id = _int(q["to"], "to") if q.get("to") else None
    try:
        place = outside.open_place(settings, read_only=True)   # the api holds the read key only (D.6116)
    except ValueError:
        place = None                    # a place that can't be opened is the same as none: INCOMPLETE, never PASS
    return compare.whole(pool, place, from_id=from_id, to_id=to_id)
