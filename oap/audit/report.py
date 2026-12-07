# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The access report (HIPAA gap H-24, release row 5.10c) and the record of audit searches and exports (H-03).

THE REPORT. It answers two questions from the access index (audit/access.py), which is built from the access entries:
  * for a record (record=<kind>:<id>): who saw it and when;
  * for a person (person=<user id>): which records that person saw and when;
or both together. A date range (since, until) narrows either. Only a site administrator reads it. Pages are newest first,
at most 1000, with an opaque cursor; format=csv answers every matching row (at most CSV_MOST) as a CSV file, written through csvsafe so no cell is read as a formula.
It shows who, when, how (the kind of access and the route) and which record, and never a record's contents.

THE RECORD. A site administrator, a site-scope key or a team administrator who searches the audit log sees events of
people other than themselves, so each such search and each export leaves one entry of its own in the audit chain, in
the same transaction as the answer: category audit.search or audit.export, with who asked, the filters used (names and
ids and dates, never contents) and how many rows came back. The next page of a search, and opening the screen with no
filter, are not searches and leave none. If the entry cannot be saved, nothing is returned."""
import io
import re

from .. import csvsafe, errors, timefmt
from ..records import kinds as K
from . import writer as audit
from .read import _day, _int, _when

CSV_MOST = 50000
SEARCH, EXPORT = "audit.search", "audit.export"
NOT_RECORDED = "This can't be shown: the audit search could not be recorded."
NOT_RECORDED_WHY = "Every search and export of the audit log is recorded first. Nothing was sent."
# the filters of the audit list that make a request a search, as opposed to a page of the log
LIST_FILTERS = ("category", "since", "until", "actor", "team", "target", "kind", "record_id", "accessed", "api_key_id")
HEAD = ("Entry", "When", "Person", "Person id", "Key id", "Application", "Team id", "Access", "Route", "Record kind",
        "Record id")


def _filters(q):
    """The report's filters, checked; a record or a person is required."""
    rec = person = None
    if q.get("record"):
        kind_name, _, num = str(q["record"]).partition(":")
        if kind_name not in K.BY_OWN_NAME:
            raise errors.bad("Incorrect value for record: <kind>:<record id>, kind one of %s" % ", ".join(K.BY_OWN_NAME))
        rec = (K.BY_OWN_NAME[kind_name].id, _int(num, "record"), str(q["record"]))
    if q.get("person"):
        person = _int(q["person"], "person")
    if rec is None and person is None:
        raise errors.bad("Name a record or a person", "Use record=<kind>:<record id>, person=<user id>, or both.")
    return rec, person


def _access_rows(tx, q, limit, cursor):
    rec, person = _filters(q)
    where, params = [], {"lim": limit}
    if rec:
        where += ["x.kind_id = :k", "x.record_id = :r"]
        params.update(k=rec[0], r=rec[1])
    if person is not None:
        where.append("a.actor_user_id = :p")
        params["p"] = person
    if cursor:
        m = re.fullmatch(r"([0-9]{1,18})\.([0-9]{1,5})\.([0-9]{1,10})", str(cursor))
        if not m:
            raise errors.bad("Incorrect value for cursor")
        where.append("(x.event_id, x.kind_id, x.record_id) < (:ce, :ck, :cr)")
        params.update(ce=int(m[1]), ck=int(m[2]), cr=int(m[3]))
    if q.get("since"):
        where.append("a.at >= :since")
        params["since"] = _when(q["since"], "since")
    if q.get("until"):
        import datetime
        day = _day(q["until"])
        if day is not None:
            where.append("a.at < :until")
            params["until"] = timefmt.parse_datetime((day + datetime.timedelta(days=1)).isoformat() + " 00:00:00")
        else:
            where.append("a.at <= :until")
            params["until"] = _when(q["until"], "until")
    sql = ("SELECT x.event_id, x.kind_id, x.record_id, a.at, a.actor_kind, a.actor_user_id, a.api_key_id, a.application, "
           "a.team_id, a.detail->>'access' AS access, a.detail->>'route' AS route, u.firstname, u.lastname "
           "FROM oap.access_index x JOIN oap.audit_events a ON a.id = x.event_id "
           "LEFT JOIN oap.users u ON u.id = a.actor_user_id WHERE " + " AND ".join(where) +
           " ORDER BY x.event_id DESC, x.kind_id DESC, x.record_id DESC LIMIT :lim")
    return [{"event_id": r["event_id"], "at": timefmt.out(r["at"]),
             "person": ("%s %s" % (r["firstname"] or "", r["lastname"] or "")).strip() or r["actor_kind"],
             "person_id": r["actor_user_id"], "api_key_id": r["api_key_id"], "application": r["application"],
             "team_id": r["team_id"], "access": r["access"], "route": r["route"],
             "kind": K.own_name(K.BY_ID[r["kind_id"]]) if r["kind_id"] in K.BY_ID else None,
             "record_id": r["record_id"], "_k": r["kind_id"]} for r in tx.all(sql, **params)]


def _shown(filters):
    return {k: filters[k] for k in ("record", "person", "since", "until") if filters.get(k)}


def _leave(tx, actor, category, filters, count, extra=None):
    detail = dict({"filters": filters, "count": count}, **(extra or {}))
    try:
        audit.write(tx, actor, category, target="audit", detail=detail, at_once=True)
    except Exception as ex:  # noqa: BLE001 - whatever stopped it, the search is not recorded, so nothing is sent
        import logging
        logging.getLogger("oap.access").error("audit search not recorded", exc_info=ex)
        raise errors.OAPError(503, NOT_RECORDED, NOT_RECORDED_WHY)


def access_report(tx, p, actor, q):
    """One page of the report, or (format=csv) every row as CSV text. Returns ("json", dict) or ("csv", text). The entry of
    the search or export is written in this transaction."""
    if not p.is_sysadmin:
        raise errors.forbidden("Only a site administrator can read the access report.")
    q = q or {}
    csv_out = (q.get("format") or "") == "csv"
    if q.get("format") and not csv_out and q["format"] != "json":
        raise errors.bad("Incorrect value for format: json or csv")
    filters = _shown(q)
    if csv_out:
        rows = _access_rows(tx, q, CSV_MOST + 1, None)
        if len(rows) > CSV_MOST:
            raise errors.bad("More than %d rows match" % CSV_MOST, "Narrow the dates, or name a record and a person.")
        _leave(tx, actor, EXPORT, filters, len(rows), {"format": "csv"})
        buf = io.StringIO()
        w = csvsafe.writer(buf, lineterminator="\r\n")       # a cell that starts like a formula gets a leading apostrophe
        w.writerow(HEAD)
        for r in rows:
            w.writerow([("" if v is None else v) for v in (r["event_id"], r["at"], r["person"], r["person_id"],
                                                           r["api_key_id"], r["application"], r["team_id"], r["access"],
                                                           r["route"], r["kind"], r["record_id"])])
        return "csv", buf.getvalue()
    limit = _int(q.get("limit") or 100, "limit")
    if limit < 1 or limit > 1000:
        raise errors.bad("Incorrect value for limit: 1 to 1000")
    rows = _access_rows(tx, q, limit, q.get("cursor"))
    if not q.get("cursor"):
        _leave(tx, actor, SEARCH, filters, len(rows))
    nxt = "%d.%d.%d" % (rows[-1]["event_id"], rows[-1]["_k"], rows[-1]["record_id"]) if len(rows) == limit else None
    for r in rows:
        del r["_k"]
    return "json", {"rows": rows, "next": nxt}


def sees_others(p):
    """Whether this reader's audit searches show other people's events: a site administrator, a site-scope key, a team
    administrator."""
    return bool(p.is_sysadmin or p.site_scope or p.admin_teams)


def is_search(q):
    """A request for the audit list is a search when it names a filter (or the screen's Filter button, search=1) and is not
    the next page of one."""
    q = q or {}
    return not q.get("cursor") and (bool(q.get("search")) or any(q.get(k) for k in LIST_FILTERS) or "api_key_id" in q)


def record_list_search(tx, actor, q, count):
    """The entry for one search of the audit list (GET /oap/audit)."""
    filters = {k: str(q[k]) for k in LIST_FILTERS if q.get(k) or k == "api_key_id" and k in q}
    _leave(tx, actor, SEARCH, filters, count)
