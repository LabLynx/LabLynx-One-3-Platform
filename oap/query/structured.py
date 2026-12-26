# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""POST /api/v2/oap/query: a structured, read-only query for reports and dashboards.

Reports that read 2.x's database directly move here, so nothing needs the database itself. A
query is JSON, never SQL:

    {"from": "entries",                          # a record kind (Charter 7.1, 7.2), or one of the sources below
     "select": ["id", "title", "status.title", "meta:Batch", "tags"],
     "where": [{"field": "rating", "op": ">=", "value": 3},
               {"field": "date", "op": "between", "value": ["2026-01-01", "2026-06-30"]}],
     "group_by": ["status.title"], "aggregates": ["count", "avg:rating"],
     "order_by": [{"field": "count", "dir": "desc"}], "limit": 100, "cursor": null, "team": 4}

Answer: {"columns": [...], "rows": [[...], ...], "next": "<cursor>" or null}.

Besides the record kinds, three sources that are not records. Each answers what the existing routes
answer about the same rows, and never more:
  * memberships: one row per person per team (SOURCE_FIELDS). A person gets the rows of their own
    teams; a sysadmin or a site-scope key gets every team's, as GET /users does. Deleted people are left out.
  * teams: the teams GET /teams lists. For a team the person is not in, only id, name and visible
    have a value; every other field and count is NULL, so no filter, grouping or aggregate reaches them.
    A sysadmin or a site-scope key gets every field of every team. entries.count, items.count and
    events.count are the permission engine's: what the caller may read, live records and events.
  * events: the events on items the caller may read, as GET /events answers them, and for
    a person only their own teams' events. A sysadmin's team key gets the same set as that route, a
    site-scope key every event.

A request made for a person, and a job, are held to less. A request made for a person reads a record kind or events, with
the application's read permission for that and for every kind a links field names; memberships and teams would be
another route's rows by another door, so they answer as a closed route. A job reads a record kind inside its own reach, the
permission engine's job rule, on JOB_FIELDS alone, with the kind's read permission.

Why it cannot write or run away:
  * READ-ONLY BY CONSTRUCTION. Every field, operator and aggregate is looked up in a closed table
    written in this file, so the only SQL text is the table's own; every value the caller sends
    (including the extra-field name of meta:<name>) is a parameter. The statement runs in a READ
    ONLY transaction, so the database itself refuses a write even if one were composed.
  * PERMISSIONS FIRST. The permission engine's list filter is in the WHERE clause, so grouping
    and aggregates only ever see records the caller may read; linked records in links.<kind>.*
    are filtered the same way.
  * A COST LIMIT. The statement is planned first (EXPLAIN); a plan whose total cost is over the
    limit answers 413 without running. While it runs, a statement timeout stops it, and that
    answers 413 too. Both limits come from the process settings (OAP_QUERY_COST_LIMIT, default
    500000; OAP_QUERY_TIMEOUT_MS, default 5000).
"""
import datetime as dt
import decimal
import json
import re

from .. import errors, timefmt
from ..db import sql_fragment
from ..packages import limits as L
from ..perms import engine
from ..records import kinds as K

MAX_LIMIT = 10000
DEFAULT_LIMIT = 100
DEFAULT_COST_LIMIT = 500000
DEFAULT_TIMEOUT_MS = 5000
MAX_SELECT = 50
MAX_WHERE = 50

# Scalar fields: name -> SQL expression over r (records) and its joins.
SCALAR = {
    "id": "r.id", "title": "r.title", "date": "r.date", "body": "r.body_text", "rating": "r.rating",
    "custom_id": "r.custom_id", "elabid": "r.elabid", "state": "r.state", "locked": "r.locked",
    "team": "r.team_id", "userid": "r.owner_id", "category": "r.category_id", "status": "r.status_id",
    "created_at": "r.created_at", "modified_at": "r.modified_at", "signature_count": "r.signature_count",
    "timestamped": "r.timestamped", "timestamped_at": "r.timestamped_at", "last_signed_at": "r.last_signed_at",
    "available": "r.available", "canread_base": "r.canread_base", "canwrite_base": "r.canwrite_base",
    "category.title": "c.title", "category.color": "c.color", "status.title": "s.title", "status.color": "s.color",
    "owner.fullname": "concat_ws(' ', u.firstname, u.lastname)", "owner.email": "u.email",
    "team.name": "tm.name",
}
# The type of each scalar (n number, d date, t time, b yes/no; anything else is text), so a comparison
# casts the caller's value to the column's type and sum/avg take numbers only.
TYPES = {"id": "n", "rating": "n", "custom_id": "n", "state": "n", "team": "n", "userid": "n", "category": "n",
         "status": "n", "signature_count": "n", "canread_base": "n", "canwrite_base": "n", "date": "d",
         "created_at": "t", "modified_at": "t", "timestamped_at": "t", "last_signed_at": "t", "locked": "b",
         "timestamped": "b", "available": "b", "uploads.count": "n", "comments.count": "n", "events.count": "n",
         "events.next_start": "t", "events.last_end": "t"}
CASTS = {"n": "numeric", "d": "date", "t": "timestamptz", "b": "boolean"}

# Values computed per record (one text each, '|'-joined like the 2.x list's tags column).
LISTS = {
    "tags": "(SELECT string_agg(tg.tag, '|' ORDER BY tg.tag) FROM oap.record_tags rt JOIN oap.tags tg "
            "ON tg.id = rt.tag_id WHERE rt.rid = r.rid)",
    "uploads.names": "(SELECT string_agg(up.real_name, '|' ORDER BY up.id) FROM oap.uploads up "
                     "WHERE up.rid = r.rid AND up.state = 1)",
    "uploads.count": "(SELECT count(*) FROM oap.uploads up WHERE up.rid = r.rid AND up.state = 1)",
    "comments.count": "(SELECT count(*) FROM oap.comments cm WHERE cm.rid = r.rid)",
    # oap-vocabulary: begin elab-facing - the 2.x column resource_rid, which mirrors the Compatibility API
    "events.count": "(SELECT count(*) FROM oap.events ev WHERE ev.resource_rid = r.rid)",
    "events.next_start": "(SELECT min(ev.start_at) FROM oap.events ev WHERE ev.resource_rid = r.rid "
                         "AND ev.start_at >= now())",
    "events.last_end": "(SELECT max(ev.end_at) FROM oap.events ev WHERE ev.resource_rid = r.rid)",
    # oap-vocabulary: end
}
# links.<kind>.<field>: the linked records of one kind the caller may read, '|'-joined.
LINK_FIELDS = {"id": "o.id::text", "title": "o.title", "elabid": "o.elabid"}
LINK_KINDS = frozenset(("entries", "items"))      # the platform's own kind names (Charter 7.1, 7.2)
OPS = {"=": "=", "!=": "<>", "<": "<", "<=": "<=", ">": ">", ">=": ">="}
AGGREGATES = {"count": "count", "min": "min", "max": "max", "sum": "sum", "avg": "avg"}
NUMERIC_AGG = frozenset(("sum", "avg"))
_META = re.compile(r"^meta:(.{1,200})$", re.S)
_LINK = re.compile(r"^links\.(entries|items)\.(id|title|elabid)$")
JOINS = ("LEFT JOIN oap.categories c ON c.lookup_group = r.lookup_group AND c.id = r.category_id "
         "LEFT JOIN oap.statuses s ON s.lookup_group = r.lookup_group AND s.id = r.status_id "
         "JOIN oap.users u ON u.id = r.owner_id JOIN oap.teams tm ON tm.id = r.team_id")


# All a job may name. The rest of a record stays closed: body, an owner's name and address, tags and links.
JOB_FIELDS = frozenset(("id", "title", "team", "category", "category.title", "status", "status.title", "state", "locked", "canwrite_base",
                        "modified_at"))
JOB_REFUSED = "A job reads only its own records, on a closed list of fields."
OPEN_TO_ACTING = frozenset((None, "events"))       # None is a record kind: a source added later stays closed


# The sources that are not records. Each field is an SQL expression over the source's own FROM, and its type
# letter as in TYPES. Reading rules are in the module's docstring; a new field goes through the same filters and
# is walked by tests/unit/test_query_sources.py without anyone naming it there.
MEMBERSHIP_FIELDS = {
    "user": ("m.user_id", "n"), "team": ("m.team_id", "n"), "team.name": ("tm.name", "s"),
    "is_owner": ("m.is_owner", "b"), "is_admin": ("m.is_admin", "b"), "is_archived": ("m.is_archived", "b"),
    "user.fullname": ("concat_ws(' ', u.firstname, u.lastname)", "s"), "user.firstname": ("u.firstname", "s"),
    "user.lastname": ("u.lastname", "s"), "user.email": ("u.email", "s"), "user.created_at": ("u.created_at", "t"),
    "user.last_login": ("u.last_login_at", "t"), "user.validated": ("u.validated", "b"),
    "user.is_sysadmin": ("u.is_sysadmin", "b"),
}
TEAM_FIELDS = {
    "id": ("t.id", "n"), "name": ("t.name", "s"), "visible": ("t.visible", "b"), "orgid": ("t.orgid", "s"),
    "created_at": ("t.created_at", "t"), "announcement": ("t.announcement", "s"),
    "members.count": ("(SELECT count(*) FROM oap.memberships mc JOIN oap.users uc ON uc.id = mc.user_id "
                      "WHERE mc.team_id = t.id AND NOT mc.is_archived AND uc.deleted_at IS NULL)", "n"),
}
# Counts over records: the text takes the permission engine's condition on the records aliased o.
TEAM_COUNTS = {
    "entries.count": ("(SELECT count(*) FROM oap.records o WHERE o.team_id = t.id AND o.kind_id = %d AND o.state = 1 "
                      "AND %%s)" % K.BY_OWN_NAME["entries"].id),
    "items.count": ("(SELECT count(*) FROM oap.records o WHERE o.team_id = t.id AND o.kind_id = %d AND o.state = 1 "
                    "AND %%s)" % K.BY_OWN_NAME["items"].id),
    # oap-vocabulary: begin compatibility-api - this column keeps its 2.x name until the terminology pass (Charter 7.6)
    "events.count": ("(SELECT count(*) FROM oap.events ec JOIN oap.records o ON o.rid = ec.resource_rid "
                     "WHERE ec.team_id = t.id AND %s)"),
    # oap-vocabulary: end
}
TEAM_PUBLIC = ("id", "name", "visible")             # what GET /teams shows of a team the person is not in
EVENT_FIELDS = {
    "id": ("e.id", "n"), "team": ("e.team_id", "n"), "team.name": ("tm.name", "s"), "item": ("r.id", "n"),
    "item.title": ("r.title", "s"), "entry": ("x.id", "n"), "userid": ("e.user_id", "n"),
    "user.fullname": ("concat_ws(' ', u.firstname, u.lastname)", "s"), "title": ("e.title", "s"),
    "start": ("e.start_at", "t"), "end": ("e.end_at", "t"),
}
SOURCE_FIELDS = {"memberships": MEMBERSHIP_FIELDS, "teams": dict.fromkeys(list(TEAM_FIELDS) + list(TEAM_COUNTS)),
                 "events": EVENT_FIELDS}       # teams: names only; Compiler.team_field renders them
SOURCE_FROM = {
    "memberships": ("oap.memberships m JOIN oap.users u ON u.id = m.user_id JOIN oap.teams tm ON tm.id = m.team_id"),
    "teams": "oap.teams t",
    # oap-vocabulary: begin compatibility-api - this column keeps its 2.x name until the terminology pass (Charter 7.6)
    "events": ("oap.events e JOIN oap.records r ON r.rid = e.resource_rid JOIN oap.users u ON u.id = e.user_id "
               "JOIN oap.teams tm ON tm.id = e.team_id LEFT JOIN oap.records x ON x.rid = e.experiment_rid"),
    # oap-vocabulary: end
}
SOURCE_TEAM = {"memberships": "m.team_id", "teams": "t.id", "events": "e.team_id"}
SOURCE_ORDER = {"memberships": "m.team_id, m.user_id", "teams": "t.id", "events": "e.start_at, e.id"}
SOURCE_SELECT = {"memberships": ["team", "user", "user.fullname"], "teams": ["id", "name"],
                 "events": ["id", "title", "start", "end"]}
# A person's account fields past their name: what GET /users gives only to the person, to an admin of a team they are in,
# to a sysadmin and to a site key (F-010; decided 2026-11-26). For anyone else the value is empty, so it
# cannot be read, filtered on, grouped by or added up.
ACCOUNT_FIELDS = {None: frozenset(("owner.email",)),
                  "memberships": frozenset(("user.email", "user.created_at", "user.last_login", "user.validated",
                                            "user.is_sysadmin"))}
_READS_ACCOUNT = ("(u.id = :p_uid OR EXISTS (SELECT 1 FROM oap.memberships ma WHERE ma.user_id = u.id "
                  "AND ma.team_id = ANY(CAST(:p_admins AS int[]))))")
# What a person (neither a sysadmin nor a site-scope key) is held to.
_THEIR_TEAMS = "%s = ANY(CAST(:p_members AS int[]))"
SOURCE_NARROW = {"memberships": _THEIR_TEAMS % "m.team_id",
                 "teams": "(t.visible OR %s)" % (_THEIR_TEAMS % "t.id"),
                 "events": _THEIR_TEAMS % "e.team_id"}
# D.5714: on a site that keeps teams apart a person's teams source is their own teams, as the team list route answers
SOURCE_NARROW_APART = {"memberships": _THEIR_TEAMS % "m.team_id",
                       "teams": _THEIR_TEAMS % "t.id",
                       "events": _THEIR_TEAMS % "e.team_id"}


# Placeholder names, one per value a query sends (Compiler.param hands them out in order).
MAX_PARAMS = 4000
PARAM_NAMES = tuple(":q%d" % i for i in range(MAX_PARAMS))
ORDINALS = tuple(str(i) for i in range(MAX_SELECT + 30))       # output column numbers for GROUP BY / ORDER BY


def _bad(msg):
    return errors.bad(msg)


class Compiler:
    """Builds the statement from the closed tables. Every value goes into self.params."""

    def __init__(self, p, source=None):
        self.p = p
        self.source = source                # None: records. Otherwise a key of SOURCE_FIELDS.
        self.params = {}
        self._n = 0
        self.meta_hidden = []               # (extra-field name, param key) for #103 R117's hidden rids

    @sql_fragment
    def param(self, value):
        """The placeholder for one value; the value itself travels as a parameter."""
        self._n += 1
        if self._n >= MAX_PARAMS:
            raise _bad("The query has too many values.")
        self.params["q%d" % self._n] = value
        return PARAM_NAMES[self._n]

    @sql_fragment
    def field(self, name, for_where=False):
        """(SQL expression, is a list value) for a field name, or 400."""
        if not isinstance(name, str):
            raise _bad("A field name is text.")
        if self.source == "teams":
            return self.team_field(name)
        if self.source is not None:
            if name not in SOURCE_FIELDS[self.source]:
                raise _bad("Unknown field: %s" % name[:80])
            return self.account(name), False, SOURCE_FIELDS[self.source][name][1]
        if name in SCALAR:
            return self.account(name), False, TYPES.get(name, "s")
        if name in LISTS:
            return LISTS[name], TYPES.get(name) is None, TYPES.get(name, "s")
        m = _META.match(name)
        if m:
            # #103 R117: a value this reader can't see (copied from a linked record they can't open, or worked out from
            # one) is NULL here, so no filter, grouping, order or aggregate can reach it. The rids are filled in by run().
            hidden = self.param([])
            self.meta_hidden.append((m.group(1), "q%d" % self._n))
            return ("(CASE WHEN r.rid = ANY(CAST(%s AS bigint[])) THEN NULL ELSE "
                    "(r.metadata->'extra_fields'->CAST(%s AS text)->>'value') END)" % (hidden, self.param(m.group(1)))), \
                False, "m"
        m = _LINK.match(name)
        if m:
            cond, perm = engine.list_filter(self.p, engine.READ, "o")
            for k, v in perm.items():
                self.params[k] = v
            return ("(SELECT string_agg(%s, '|' ORDER BY o.id) FROM oap.record_links lk JOIN oap.records o "
                    "ON o.rid = lk.to_rid WHERE lk.from_rid = r.rid AND o.kind_id = %s AND o.state <> 3 AND %s)"
                    % (LINK_FIELDS[m.group(2)], self.param(K.own(m.group(1)).id), cond)), True, "s"
        raise _bad("Unknown field: %s" % name[:80])

    @sql_fragment
    def account(self, name):
        """A scalar of records or of a source. An account field (ACCOUNT_FIELDS) is empty unless the caller may read that
        person's account (F-010)."""
        expr = SCALAR[name] if self.source is None else SOURCE_FIELDS[self.source][name][0]
        if name not in ACCOUNT_FIELDS.get(self.source, ()) or sees_every_team(self.p) \
                or self.p.stands_in_for("api:users.read"):
            return expr
        self.params.update(engine.params(self.p))
        return "CASE WHEN %s THEN %s END" % (_READS_ACCOUNT, expr)

    @sql_fragment
    def team_field(self, name):
        """A field of the teams source. For a person, everything past TEAM_PUBLIC is empty on a team they are not
        in, so the value cannot be read, filtered on, grouped by or added up."""
        if name in TEAM_COUNTS:
            cond, perm = engine.list_filter(self.p, engine.READ, "o")
            self.params.update(perm)
            expr, typ = TEAM_COUNTS[name] % cond, "n"
        elif name in TEAM_FIELDS:
            expr, typ = TEAM_FIELDS[name]
        else:
            raise _bad("Unknown field: %s" % name[:80])
        if name in TEAM_PUBLIC or sees_every_team(self.p):
            return expr, False, typ
        return "CASE WHEN %s THEN %s END" % (_THEIR_TEAMS % "t.id", expr), False, typ

    @sql_fragment
    def condition(self, w):
        if not isinstance(w, dict):
            raise _bad("Each where entry is an object {field, op, value}.")
        op = str(w.get("op") or "=").lower()
        expr, is_list, typ = self.field(w.get("field"), for_where=True)
        v = w.get("value")
        if op in OPS:
            if isinstance(v, (list, dict)):
                raise _bad("%s takes one value" % op)
            if is_list and op in ("=", "!="):
                # a '|'-joined list (tags, uploads.names, links): = means "one of them is"
                cond = "%s = ANY(string_to_array(coalesce(%s, ''), '|'))" % (self.param(str(v)), expr)
                return cond if op == "=" else "NOT (%s)" % cond
            return "%s %s %s" % (self._lhs(expr, typ), OPS[op], self._typed(typ, v))
        if op == "in":
            if not isinstance(v, list) or not v or len(v) > 1000:
                raise _bad("in takes a list of 1 to 1000 values")
            return "(%s)::text = ANY(CAST(%s AS text[]))" % (expr, self.param([_text(x) for x in v]))
        if op == "like":
            if not isinstance(v, str):
                raise _bad("like takes a text pattern")
            return "(%s)::text ILIKE %s" % (expr, self.param(v))
        if op == "between":
            if not isinstance(v, list) or len(v) != 2:
                raise _bad("between takes [low, high]")
            return "%s BETWEEN %s AND %s" % (self._lhs(expr, typ), self._typed(typ, v[0]), self._typed(typ, v[1]))
        if op == "is_null":
            return ("%s IS NULL" if v in (None, True, 1, "1", "true") else "%s IS NOT NULL") % expr
        raise _bad("Unknown op: %s" % op[:20])

    @sql_fragment
    def _lhs(self, expr_sql, typ):
        """The field as compared: typed columns as they are, text and extra fields as text."""
        return expr_sql if typ in CASTS else "(%s)::text" % expr_sql

    @sql_fragment
    def _typed(self, typ, v):
        """A parameter cast to the field's type, so comparisons are numeric or by date, not by text."""
        if isinstance(v, (list, dict)):
            raise _bad("A comparison takes one value")
        if typ == "n":
            try:
                v = str(decimal.Decimal(str(v)))
            except (decimal.InvalidOperation, ValueError):
                raise _bad("Incorrect value for a number: %s" % str(v)[:40])
        if typ in CASTS:
            return "CAST(%s AS %s)" % (self.param(_text(v)), CASTS[typ])
        return "(%s)::text" % self.param(_text(v))


def sees_every_team(p):
    """A sysadmin or a site-scope key: the wider view GET /teams and GET /users give."""
    return bool(p.site_scope or (p.is_sysadmin and not engine.kept_apart(p)))


def _text(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    return "" if v is None else str(v)


def _named(body):
    """Every field a query names, wherever it names it."""
    def listed(key):
        value = body.get(key)
        return value if isinstance(value, list) else []          # compile_query answers for a value that is no list

    names = listed("select") + listed("group_by") + [w.get("field") for w in listed("where") if isinstance(w, dict)]
    names += [_agg_spec(a)[1] for a in listed("aggregates") if isinstance(a, (str, dict))]
    return [n for n in names if n is not None]


def _held_to(p, source, kind, body):
    """What a request made for a person, or a job, may not ask for. A refusal here is the one answer, whatever was asked."""
    names = _named(body)
    if p.job:
        if source is not None or kind is None or not all(isinstance(n, str) and (n in JOB_FIELDS or _META.match(n)) for n in names):
            raise errors.forbidden(JOB_REFUSED)
    elif source not in OPEN_TO_ACTING:
        raise errors.forbidden(L.CLOSED_TO_ACTING)
    need = {"api:items.read" if source == "events" else L.own_kind_read(K.own_name(kind))}
    if not p.job:
        need |= {L.own_kind_read(m.group(1)) for m in (_LINK.match(n) for n in names if isinstance(n, str)) if m}
    if not need <= p.held:
        raise errors.forbidden(L.NOT_APPROVED)


def _agg_spec(a):
    """'count' | 'count:field' | 'sum:rating' | {fn, field} -> (fn, field or None, column label)."""
    if isinstance(a, dict):
        fn, field = str(a.get("fn") or ""), a.get("field")
    elif isinstance(a, str):
        fn, _, field = a.partition(":")
        field = field or None
    else:
        raise _bad("An aggregate is 'count', 'sum:<field>' or {fn, field}.")
    fn = fn.lower()
    if fn not in AGGREGATES:
        raise _bad("Unknown aggregate: %s" % fn[:20])
    if fn != "count" and not field:
        raise _bad("%s needs a field" % fn)
    return fn, field, ("%s(%s)" % (fn, field) if field else fn)


@sql_fragment
def _readable_filter(p, counting):
    """The permission filter. For a count or another grouped answer asked for a person (counting): the same records list_filter
    selects, written as engine.reach() deals it, the record's own columns first and the rule that reads another table as a
    list of record numbers. A count has to look at every record the person may read, and written as one OR the named
    rule is judged record by record: a team of 200,000 planned at 1,600,000 against a limit of 500,000 and answered 413
    to a person, while the site-scope key's count ran at once. Written this way the named rule is read once. It selects
    the same records (tests/unit/test_list_reach.py holds reach() to list_filter), so a person's total counts what they may
    read and nothing else."""
    if not counting or p.site_scope:
        return engine.list_filter(p, engine.READ, "r")
    halves, params = engine.reach(p, engine.READ)
    return "r.rid IN (" + " UNION ".join("SELECT r.rid FROM oap.records r WHERE " + h for h in halves) + ")", params


@sql_fragment
def compile_query(p, body, with_ids=False):
    """(sql, params, columns) for a query body, or 400. With with_ids, a record kind's statement carries one more column after
    the ones asked for, which is not one of the columns it answers: the record's id, or for a grouped or totalled query the
    ids of every record that went into the row (#103 R107 (2)), so the answer can be named without a second read."""
    if not isinstance(body, dict):
        raise _bad("The request body must be a JSON object")
    source = body.get("from") if isinstance(body.get("from"), str) and body.get("from") in SOURCE_FIELDS else None
    kind = None
    if source is None:
        try:
            kind = K.own(str(body.get("from") or ""))
        except Exception:                                                # noqa: BLE001
            if p.job:
                raise errors.forbidden(JOB_REFUSED)
            raise _bad("Incorrect value for from: one of %s" % ", ".join(list(K.BY_OWN_NAME) + list(SOURCE_FIELDS)))
    if p.acting or p.job or p.limit:            # an application's key alone is held to its permissions as when it acts
        _held_to(p, source, kind, body)
    c = Compiler(p, source)
    select = body.get("select") or (SOURCE_SELECT[source] if source else ["id", "title"])
    where = body.get("where") or []
    group_by = body.get("group_by") or []
    aggregates = body.get("aggregates") or []
    if not isinstance(select, list) or not isinstance(where, list) or not isinstance(group_by, list) \
            or not isinstance(aggregates, list):
        raise _bad("select, where, group_by and aggregates are lists")
    if len(select) > MAX_SELECT or len(group_by) > MAX_SELECT or len(where) > MAX_WHERE or len(aggregates) > 20:
        raise _bad("Too many fields, conditions or aggregates")
    try:
        limit = int(body.get("limit") or DEFAULT_LIMIT)
    except (TypeError, ValueError):
        raise _bad("Incorrect value for limit")
    if limit < 1 or limit > MAX_LIMIT:
        raise _bad("limit is 1 to %d" % MAX_LIMIT)
    # The cursor: "k<id>" continues a walk by id after that record (keyset); a plain number is a count of rows
    # to skip, as before, for every other order.
    cursor, after = body.get("cursor"), None
    if isinstance(cursor, str) and cursor.startswith("k"):
        try:
            after, offset = int(cursor[1:]), 0
        except ValueError:
            raise _bad("Incorrect value for cursor")
    else:
        try:
            offset = int(cursor or 0)
        except (TypeError, ValueError):
            raise _bad("Incorrect value for cursor")
    if offset < 0:
        raise _bad("Incorrect value for cursor")

    cols, exprs = [], []
    grouped = bool(group_by or aggregates)
    if grouped:
        for g in group_by:
            e, _l, _t = c.field(g)
            cols.append(g)
            exprs.append(e)
        for a in aggregates:
            fn, field, label = _agg_spec(a)
            if field:
                e, is_list, typ = c.field(field)
                if fn in NUMERIC_AGG and typ not in ("n", "m"):
                    raise _bad("%s needs a numeric field" % fn)
                if typ == "b" and fn != "count":
                    raise _bad("%s does not take a yes/no field" % fn)
                if typ == "m" and fn != "count":
                    # an extra field's value is text: only values that look like numbers are counted
                    e = "CASE WHEN %s ~ '^-?[0-9]+(\\.[0-9]+)?$' THEN (%s)::numeric END" % (e, e)
                exprs.append("%s(%s)" % (AGGREGATES[fn], e))
            else:
                exprs.append("count(*)")
            cols.append(label)
    else:
        for s in select:
            e, _l, _t = c.field(s)
            cols.append(s)
            exprs.append(e)

    conds = []
    if source is None:
        conds.append("r.kind_id = %s" % c.param(kind.id))
    if source in (None, "events"):
        perm, perm_params = engine.job_filter(p) if p.job else _readable_filter(p, source is None and grouped)
        conds.append(perm)
        c.params.update(perm_params)
    if source is not None and not sees_every_team(p):
        if engine.kept_apart(p):
            conds.append(SOURCE_NARROW_APART[source])
        else:
            conds.append(SOURCE_NARROW[source])
        c.params.update(engine.params(p))
    if source == "memberships":
        conds.append("u.deleted_at IS NULL")
    if source is None and not any(isinstance(w, dict) and w.get("field") == "state" for w in where):
        conds.append("r.state = 1")
    if body.get("team") not in (None, ""):
        try:
            team = int(body["team"])
        except (TypeError, ValueError):
            raise _bad("Incorrect value for team")
        conds.append("%s = %s" % (SOURCE_TEAM[source] if source else "r.team_id", c.param(team)))
    for w in where:
        conds.append(c.condition(w))

    order, named = [], []
    for o in body.get("order_by") or []:
        if isinstance(o, str):
            name, desc = (o[1:], True) if o.startswith("-") else (o, False)
        elif isinstance(o, dict):
            name, desc = o.get("field"), str(o.get("dir") or "asc").lower() == "desc"
        else:
            raise _bad("order_by entries are a field name or {field, dir}")
        if name not in cols:
            raise _bad("order_by names a column the query returns: %s" % str(name)[:80])
        order.append(ORDINALS[cols.index(name) + 1] + (" DESC" if desc else " ASC"))
        named.append((name, desc))
    # KEYSET. A walk of a record kind by id alone (every whole-team read the
    # Entries makes) continues from the last id instead of skipping rows: with OFFSET, page k read and threw away
    # k x limit rows, so 100,000 rows in pages of 10,000 touched about 550,000. Same rows, same order, same pages.
    keyset = None
    if source is None and not grouped and len(named) == 1 and named[0][0] == "id":
        keyset = {"col": cols.index("id"), "desc": named[0][1]}
        if after is not None:
            conds.append("r.id %s %s" % ("<" if keyset["desc"] else ">", c.param(after)))
    elif after is not None:
        raise _bad("Incorrect value for cursor")
    if source and not grouped:
        order.append(SOURCE_ORDER[source])                               # a stable walk for the cursor
    elif not order:
        order = ["1"] if grouped else ["r.id DESC"]
    if with_ids and source is None:
        exprs = exprs + ["array_agg(DISTINCT r.id)" if grouped else "r.id"]
    sql = "SELECT " + ", ".join(exprs) + " FROM " + (SOURCE_FROM[source] if source else "oap.records r " + JOINS)
    sql += " WHERE " + (" AND ".join(conds) if conds else "TRUE")
    if group_by:
        sql += " GROUP BY " + ", ".join(ORDINALS[i + 1] for i in range(len(group_by)))
    sql += " ORDER BY " + ", ".join(order) + " LIMIT %s OFFSET %s" % (c.param(limit + 1), c.param(offset))
    if c.meta_hidden:
        c.params[HIDDEN_KEY] = {"kind_id": kind.id if kind is not None else None, "names": c.meta_hidden}
    return sql, c.params, cols, limit, (offset, keyset)


HIDDEN_KEY = "__r117_hidden__"


def _fill_hidden(tx, p, params):
    """#103 R117: for each meta:<name> the query reads, the records whose value of it this reader can't see."""
    spec = params.pop(HIDDEN_KEY, None)
    if not spec:
        return
    from ..records import private_links
    for _name, key in spec["names"]:
        params[key] = []
    if spec["kind_id"] is None:
        return
    _every, by_name = private_links.hidden_rids(tx, p, spec["kind_id"], [n for n, _k in spec["names"]])
    for name, key in spec["names"]:
        params[key] = by_name[name]


def _out(v):
    if isinstance(v, (dt.datetime, dt.date)):
        return timefmt.out(v) if isinstance(v, dt.datetime) else v.isoformat()
    if isinstance(v, decimal.Decimal):
        return int(v) if v == v.to_integral_value() and abs(v) < 2 ** 53 else float(v)
    if isinstance(v, bool):
        return 1 if v else 0
    return v


def limits(cfg):
    extra = getattr(cfg, "extra", {}) or {}
    return (int(extra.get("OAP_QUERY_COST_LIMIT") or DEFAULT_COST_LIMIT),
            int(extra.get("OAP_QUERY_TIMEOUT_MS") or DEFAULT_TIMEOUT_MS))


def _timed_out(ex):
    return "57014" in str(ex) or "statement timeout" in str(ex)


def _link_kinds(body):
    """The kinds of linked record a query's fields show: any links.<kind>.* it selects, groups by or orders by."""
    if not isinstance(body, dict):
        return []
    names = []
    for key in ("select", "group_by"):
        v = body.get(key)
        names += v if isinstance(v, list) else []
    for o in body.get("order_by") or []:
        names.append(o.get("field") if isinstance(o, dict) else o)
    out = []
    for n in names:
        m = _LINK.match(n) if isinstance(n, str) else None
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


def _linked_shown(tx, p, kind, record_ids, link_kinds):
    """(#103 R107 (2)) The linked records of these records that the answer's links.<kind>.* fields show: those of the named kinds
    the reader may read, the same test the field itself applies. As (kind, id) pairs."""
    if not record_ids or not link_kinds:
        return []
    cond, perm = engine.list_filter(p, engine.READ, "o")
    out = []
    for name in link_kinds:
        lk = K.own(name)
        for r in tx.all("SELECT DISTINCT o.id FROM oap.record_links lk JOIN oap.records f ON f.rid = lk.from_rid "
                        "JOIN oap.records o ON o.rid = lk.to_rid WHERE f.kind_id = :r107_fk AND f.id = ANY(CAST(:r107_ids AS int[])) "
                        "AND o.kind_id = :r107_lk AND o.state <> 3 AND " + cond + " ORDER BY o.id",
                        r107_fk=kind.id, r107_ids=sorted(record_ids), r107_lk=lk.id, **perm):
            out.append((lk, r["id"]))
    return out



def run(pool, cfg, p, body, ids_out=None, linked_out=None):
    """The answer. With ids_out (a list), the record ids each row holds or came from, one list a row, are put in it, taken off
    the answer so it is exactly what was asked (#103 R107 (2))."""
    with_ids = ids_out is not None
    sql, params, cols, limit, offset = compile_query(p, body, True) if with_ids else compile_query(p, body)
    offset, keyset = offset if isinstance(offset, tuple) else (offset, None)
    cost_limit, timeout_ms = limits(cfg)
    with pool.tx(readonly=True) as tx:
        _fill_hidden(tx, p, params)
        try:
            plan = tx.val("EXPLAIN (FORMAT JSON) " + sql, **params)
            if isinstance(plan, str):
                plan = json.loads(plan)
            cost = float(plan[0]["Plan"]["Total Cost"])
            if cost > cost_limit:
                raise errors.OAPError(413, "The query is over the cost limit.",
                                      "Planned cost %.0f; the limit is %d. Narrow it with where, team or a smaller "
                                      "limit." % (cost, cost_limit))
            tx.run("SELECT set_config('statement_timeout', :t, true)", t="%dms" % timeout_ms)
            rows = tx.rows(sql, **params)
        except errors.OAPError:
            raise
        except Exception as ex:                                          # noqa: BLE001
            if _timed_out(ex):
                raise errors.OAPError(413, "The query ran over the time limit.",
                                      "It was stopped after %d ms. Narrow it with where, team or a smaller "
                                      "limit." % timeout_ms)
            raise
        link_kinds = _link_kinds(body) if linked_out is not None and source_kind(body) is not None else []
        if link_kinds and rows and len(rows[0]) > len(cols):
            shown = {i for r in rows[:limit] for i in (r[-1] if isinstance(r[-1], (list, tuple)) else [r[-1]])
                     if i is not None}
            linked_out.extend(_linked_shown(tx, p, source_kind(body), shown, link_kinds))
    ids = []
    if with_ids and rows and len(rows[0]) > len(cols):
        # an aggregate over no rows is still one row, and its array_agg of ids is NULL, not empty (D.5989): no record
        ids = [[i for i in (r[-1] if isinstance(r[-1], (list, tuple)) else [r[-1]]) if i is not None] for r in rows]
        rows = [r[:-1] for r in rows]
    rows = [[_out(v) for v in r] for r in (rows or [])]
    if len(rows) <= limit:
        nxt = None
    elif keyset is not None:
        nxt = "k%d" % int(rows[limit - 1][keyset["col"]])       # after the page's last id
    else:
        nxt = str(offset + limit)
    if with_ids:
        ids_out.extend(ids[:limit])
    return {"columns": cols, "rows": rows[:limit], "next": nxt}


def source_kind(body):
    return K.BY_OWN_NAME.get(body.get("from")) if isinstance(body, dict) and isinstance(body.get("from"), str) else None


def run_recorded(pool, cfg, p, body):
    """run(), and the records its answer discloses, as (kind, id) pairs for the access entry (#103 R107 (2)). A row of a
    record kind is each record that went into it: one record for a plain row, however many fields it selects (up to 50, with
    or without id), and every record of a group or a total for a grouped or totalled row, so a figure names what it was made
    from. The other sources answer no record."""
    kind = source_kind(body)
    if kind is None:
        return run(pool, cfg, p, body), []
    ids, linked = [], []
    answer = run(pool, cfg, p, body, ids, linked)
    pairs = [(kind, i) for row in ids for i in row]
    # a links.<kind>.* field shows linked records' ids, titles or numbers: the entry names those records too, in the same entry
    return answer, pairs + [x for x in dict.fromkeys(linked) if x not in pairs]
