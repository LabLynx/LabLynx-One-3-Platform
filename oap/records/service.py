# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Records of every kind: list and search, read, create, change, duplicate, delete.

Rules:
  * A PATCH is atomic: every field is validated first and all are applied in one transaction, or
    none is (2.x applies fields one by one and can save some before it refuses). A bad field
    answers 400 naming it, and nothing is written, not even history.
  * Every change writes one audit row per field with the previous and the new value; the record's
    changelog is read back from those rows.
  * Revisions follow 2.x: a record's first body is stored as its first
    revision, and a body change stores the NEW body when its length differs from the newest
    revision's by at least min_delta_revisions characters, or when the record was last changed
    min_days_revisions days ago or more. An empty body is never stored.
  * Delete is soft (state 3): still readable by id, gone from every list, as in 2.x;
    deleting again answers 204 (idempotent; 2.x answers 400 or 422).
"""
import datetime as dt
import hashlib
import json
import math
import re
import secrets

import nh3

from .. import errors, pagepolicy, timefmt
from ..audit import writer as audit
from ..auth.principal import fits_a_table
from ..db import ident, jsonb, sql_fragment
from ..packages import limits
from ..perms import engine
from ..search import grammar
from . import identifiers   # lxnum-123: Entry Numbering's record identifiers (held from a Platform release)
from . import kinds as K

# ---------------------------------------------------------------------------------------- reading
# The orders an index gives directly (migration 0012), each as the front of that index. A search looks this far along
# one before it stops following it. At 0, no list leaves the plain statement.
_WALK = 5000
_FRONT = {
    ("date", "desc"): "(SELECT * FROM oap.records r WHERE r.kind_id = :l_kind AND r.state = ANY(CAST(:l_states AS int[])) "
                      "ORDER BY r.date DESC NULLS LAST, r.id DESC LIMIT :l_walk) r",
    ("date", "asc"): "(SELECT * FROM oap.records r WHERE r.kind_id = :l_kind AND r.state = ANY(CAST(:l_states AS int[])) "
                     "ORDER BY r.date ASC NULLS LAST, r.id ASC LIMIT :l_walk) r",
    ("lastchange", "desc"): "(SELECT * FROM oap.records r WHERE r.kind_id = :l_kind AND r.state = ANY(CAST(:l_states AS int[])) "
                            "ORDER BY r.modified_at DESC NULLS LAST, r.id DESC LIMIT :l_walk) r",
}

# Where a list with no limit stops: 0, nowhere. It was 15 until such a list met its time target (p95 under
# 3 seconds at 10 clients on the demo data); on 2026-11-03 every live record of the largest area, 5,838 rows, read at a p95 of 2,204 ms
# (oap/docs/performance.json, no_limit_list), so a list with no limit answers the whole readable set, as 2.x does.
DEFAULT_LIST_CAP = 0

# The most rows one list answers. limit=-1 asks for everything and is answered up to here.
MOST_ROWS = 10000

_LOOKUPS = """
  LEFT JOIN oap.statuses s ON s.lookup_group = r.lookup_group AND s.id = r.status_id
  LEFT JOIN oap.categories c ON c.lookup_group = r.lookup_group AND c.id = r.category_id
"""

_ROW_SQL = """
SELECT r.rid, r.kind_id, r.id, r.title, r.custom_id, r.date, r.category_id, r.status_id, r.team_id, r.rating,
       r.owner_id, r.locked, r.locked_by, r.locked_at, r.state, r.canread_base, r.canwrite_base, r.canbook_base,
       r.canread_is_immutable, r.canwrite_is_immutable, r.created_at, r.modified_at, r.modified_by,
       r.signature_count, r.last_signed_at, r.last_signed_by, r.timestamped, r.timestamped_by, r.timestamped_at,
       r.elabid, r.access_key, r.hide_main_text, r.body_format, r.color, r.ordering, r.available,
       r.created_from_kind, r.created_from_id, r.canread_target, r.canwrite_target, {body}
       EXISTS (SELECT 1 FROM oap.corrections wc WHERE wc.rid = r.rid AND wc.status = 'approved') AS wrong_copy,  -- R104
       (SELECT ri.value FROM oap.record_identifiers ri WHERE ri.rid = r.rid AND ri.state = 'held') AS identifier,  -- lxnum-123
       EXISTS (SELECT 1 FROM oap.pins pn WHERE pn.rid = r.rid AND pn.user_id = :p_uid) AS is_pinned,
       s.title AS status_title, s.color AS status_color, c.title AS category_title, c.color AS category_color,
       u.firstname, u.lastname, u.orcid, t.name AS team_name,
       (SELECT cm.body FROM oap.comments cm WHERE cm.rid = r.rid AND cm.deleted_at IS NULL
         ORDER BY cm.created_at DESC, cm.id DESC LIMIT 1) AS recent_comment,
       (SELECT st.body FROM oap.steps st WHERE st.rid = r.rid AND st.deleted_at IS NULL AND NOT st.finished
         ORDER BY st.ordering NULLS LAST, st.id LIMIT 1) AS next_step,
       (SELECT string_agg(tg.tag, '|' ORDER BY tg.tag) FROM oap.record_tags rt JOIN oap.tags tg ON tg.id = rt.tag_id
         WHERE rt.rid = r.rid) AS tags,
       (SELECT string_agg(tg.id::text, ',' ORDER BY tg.tag) FROM oap.record_tags rt JOIN oap.tags tg ON tg.id = rt.tag_id
         WHERE rt.rid = r.rid) AS tags_id,
       (SELECT jsonb_agg(jsonb_build_object('id', tg.id, 'tag', tg.tag, 'is_favorite', ft.tag_id IS NOT NULL) ORDER BY tg.tag)
          FROM oap.record_tags rt JOIN oap.tags tg ON tg.id = rt.tag_id
          LEFT JOIN oap.favorite_tags ft ON ft.tag_id = tg.id AND ft.user_id = :p_uid
         WHERE rt.rid = r.rid) AS tags_decoded,
       (SELECT coalesce(jsonb_agg(jsonb_build_array(ra.access_right, ra.principal, ra.principal_id)), '[]'::jsonb)
         FROM oap.record_access ra WHERE ra.rid = r.rid) AS access
  FROM {source}
  JOIN oap.users u ON u.id = r.owner_id
  JOIN oap.teams t ON t.id = r.team_id
""" + _LOOKUPS


@sql_fragment
def _sql(full=False, front=None):
    return _ROW_SQL.format(body="r.body, r.body_text, r.metadata," if full else "", source=_FRONT[front] if front else "oap.records r")


# A list's rows, written by the database as shape_row()'s JSON text, one text per row. A long list spent most of its time
# in Python reading some fifty values a row off the wire, turning times into the site's zone and booleans into 0 and 1,
# and writing the row out again, and in the database looking up each row's tags, comment, step and access one row at a
# time. Here the statement first finds the page (which records, in what order: the same conditions, order and limit as
# any list), then reads the tags, comments, steps and access rows of that page in one pass each, and writes each row out
# in the order found. One statement, so one snapshot. shape_row() stays the definition: tests/unit/test_list_as_text.py
# holds every row written here equal to shape_row() of the same record. Times are in :p_tz, the site's zone, written as
# timefmt.out() writes them.
_ACCESS = (("r", "t"), ("r", "u"), ("r", "g"), ("w", "t"), ("w", "u"), ("w", "g"), ("b", "t"), ("b", "u"), ("b", "g"))

_TEXT_HEAD = """
WITH page AS MATERIALIZED (
SELECT r.rid, row_number() OVER ({window}) AS n
  FROM {source}
  JOIN oap.users u ON u.id = r.owner_id
  JOIN oap.teams t ON t.id = r.team_id
""" + _LOOKUPS


_RIGHTS = frozenset(("r", "w", "b"))
_BASES = frozenset(("canread_base", "canwrite_base", "canbook_base"))
_TIMES = frozenset(("r.created_at", "r.modified_at", "r.last_signed_at"))
_FLAGS = frozenset(("r.locked", "r.timestamped", "r.canread_is_immutable", "r.canwrite_is_immutable"))


@sql_fragment
def _access_text(right, base):
    """canread, canwrite or canbook as _access_json() writes them, for a record whose base is set."""
    col = ident(base, _BASES)
    agg = ident(right, _RIGHTS)
    return ("'{\"base\": ' || r." + col + " || ', \"teams\": [' || coalesce(xa." + agg + "_t, '') || '], \"users\": [' || "
            "coalesce(xa." + agg + "_u, '') || '], \"teamgroups\": [' || coalesce(xa." + agg + "_g, '') || ']}'")


@sql_fragment
def _when(col):
    return "to_char(" + ident(col, _TIMES) + " AT TIME ZONE :p_tz, 'YYYY-MM-DD HH24:MI:SS')"


@sql_fragment
def _bit(col):
    return "CASE WHEN " + ident(col, _FLAGS) + " THEN 1 ELSE 0 END"


_TEXT_SELECT = """
), x_access AS (
SELECT ra.rid, """ + ", ".join("string_agg(ra.principal_id::text, ', ' ORDER BY ra.principal_id) FILTER "
                                "(WHERE ra.access_right = '%s' AND ra.principal = '%s') AS %s_%s" % (a, b, a, b) for a, b in _ACCESS) + """
  FROM oap.record_access ra WHERE ra.rid IN (SELECT rid FROM page) GROUP BY ra.rid
), x_tags AS (
SELECT rt.rid, string_agg(tg.tag, '|' ORDER BY tg.tag) AS tags, string_agg(tg.id::text, ',' ORDER BY tg.tag) AS tags_id,
       jsonb_agg(jsonb_build_object('id', tg.id, 'tag', tg.tag, 'is_favorite', (ft.tag_id IS NOT NULL)) ORDER BY tg.tag) AS tags_decoded
  FROM oap.record_tags rt JOIN oap.tags tg ON tg.id = rt.tag_id
  LEFT JOIN oap.favorite_tags ft ON ft.tag_id = tg.id AND ft.user_id = :p_uid
 WHERE rt.rid IN (SELECT rid FROM page) GROUP BY rt.rid
), x_comment AS (
SELECT DISTINCT ON (cm.rid) cm.rid, cm.body FROM oap.comments cm
 WHERE cm.rid IN (SELECT rid FROM page) AND cm.deleted_at IS NULL ORDER BY cm.rid, cm.created_at DESC, cm.id DESC
), x_step AS (
SELECT DISTINCT ON (st.rid) st.rid, st.body FROM oap.steps st
 WHERE st.rid IN (SELECT rid FROM page) AND st.deleted_at IS NULL AND NOT st.finished ORDER BY st.rid, st.ordering NULLS LAST, st.id
)
SELECT left(json_build_object(
       -- lxnum-123: begin (a record's identifier is its custom_id: Entry Numbering, held from a Platform release)
       'id', r.id, 'title', r.title, 'custom_id', coalesce(to_json((SELECT ri.value FROM oap.record_identifiers ri WHERE ri.rid = r.rid AND ri.state = 'held')), to_json(r.custom_id)), 'date', to_char(r.date, 'YYYY-MM-DD'),
       -- lxnum-123: instead
       --> 'id', r.id, 'title', r.title, 'custom_id', r.custom_id, 'date', to_char(r.date, 'YYYY-MM-DD'),
       -- lxnum-123: end
       'category', r.category_id, 'status', r.status_id, 'team', r.team_id, 'rating', r.rating,
       'userid', r.owner_id, 'locked', """ + _bit("r.locked") + """, 'state', r.state,
       'canread', """ + _access_text("r", "canread_base") + """, 'canwrite', """ + _access_text("w", "canwrite_base") + """,
       'canread_base', r.canread_base, 'canwrite_base', r.canwrite_base,
       'canread_is_immutable', """ + _bit("r.canread_is_immutable") + """, 'canwrite_is_immutable', """ + _bit("r.canwrite_is_immutable") + """,
       'created_at', """ + _when("r.created_at") + """, 'modified_at', """ + _when("r.modified_at") + """,
       'signature_count', r.signature_count, 'last_signed_at', """ + _when("r.last_signed_at") + """,
       'last_signed_by', r.last_signed_by, 'timestamped', """ + _bit("r.timestamped") + """,
       'timestampedby', r.timestamped_by, 'is_pinned', CASE WHEN pn.rid IS NULL THEN 0 ELSE 1 END,
       'status_title', s.title, 'status_color', s.color, 'category_title', c.title, 'category_color', c.color,
       'recent_comment', xc.body, 'next_step', xs.body,
       'firstname', u.firstname, 'lastname', u.lastname, 'orcid', u.orcid,
       'fullname', btrim(u.firstname || ' ' || u.lastname, E' \\t\\n\\r\\f\\v'), 'team_name', t.name,
       'tags', xt.tags, 'tags_id', xt.tags_id, 'tags_decoded', coalesce(xt.tags_decoded, '[]'::jsonb))::text, -1)
       || CASE WHEN r.canbook_base IS NULL THEN ''
               ELSE ', "canbook_base" : ' || r.canbook_base || ', "canbook" : ' || to_json(""" + _access_text("b", "canbook_base") + """)::text END
"""
_TEXT_END = """       || '}'
"""
_TEXT_FULL_END = """       || ', "body": ' || coalesce(to_json(r.body)::text, 'null')
       || ', "metadata": ' || CASE WHEN r.metadata IS NULL THEN 'null' ELSE to_json(r.metadata::text)::text END
       || '}',
       CASE WHEN jsonb_typeof(r.metadata->'extra_fields') = 'object' AND EXISTS (SELECT 1 FROM jsonb_each(r.metadata->'extra_fields') e
            WHERE e.value->>'type' IN ('items', 'experiments')) THEN r.metadata END
"""
_TEXT_FROM = """  FROM page
  JOIN oap.records r ON r.rid = page.rid
  JOIN oap.users u ON u.id = r.owner_id
  JOIN oap.teams t ON t.id = r.team_id
""" + _LOOKUPS + """
  LEFT JOIN x_access xa ON xa.rid = r.rid
  LEFT JOIN x_tags xt ON xt.rid = r.rid
  LEFT JOIN x_comment xc ON xc.rid = r.rid
  LEFT JOIN x_step xs ON xs.rid = r.rid
  LEFT JOIN oap.pins pn ON pn.rid = r.rid AND pn.user_id = :p_uid
 ORDER BY page.n"""
_TEXT_RENDER = _TEXT_SELECT + _TEXT_END + _TEXT_FROM


# A full list (full=1) as text too (D.5710): the body and the metadata as shape_row() adds them, the metadata as the
# text the database stores, and beside each row its metadata as data only when it has a field that links another record,
# for #103 R117's reader view (list_records). A list of 664 entries with 40 fields each spent most of its time reading
# every row's values in Python and writing the metadata out again.
_TEXT_RENDER_FULL = _TEXT_SELECT + _TEXT_FULL_END + _TEXT_FROM


class FullText(str):
    """A full list's row as text (D.5710). meta: its metadata as data when it has a link field, else None."""
    meta = None


@sql_fragment
def _text_head(order_sql, front=None):
    """The start of a list read as text: the page's statement, which the caller ends with its conditions, order and limit,
    and then _TEXT_RENDER. order_sql is the list's own ORDER BY, which numbers the page."""
    return _TEXT_HEAD.format(window=order_sql, source=_FRONT[front] if front else "oap.records r")


def _norm(row):
    if row is None:
        return None
    row["access"] = [tuple(a) for a in (row.get("access") or [])]
    return row


def fetch(tx, p, kind, rec_id, full=True, for_update=False):
    """The record of `kind` with public id rec_id, or None. Locks its row when for_update."""
    if not fits_a_table(rec_id):
        return None
    if for_update:
        tx.run("SELECT 1 FROM oap.records WHERE kind_id = :k AND id = :id FOR UPDATE", k=kind.id, id=rec_id)
    return _norm(tx.one(_sql(full) + " WHERE r.kind_id = :k AND r.id = :id", k=kind.id, id=rec_id,
                        p_uid=p.user_id))


def fetch_many(tx, p, kind, rec_ids, full=True):
    """{public id: record} of `kind` for these ids, read in one statement; an id with no record is left out. The rows
    are fetch()'s, so a caller reading many records by id (the batch read) asks the database once, not once a record."""
    ids = sorted({int(i) for i in rec_ids if fits_a_table(i)})
    if not ids:
        return {}
    rows = tx.all(_sql(full) + " WHERE r.kind_id = :k AND r.id = ANY(:ids)", k=kind.id, ids=ids, p_uid=p.user_id)
    return {int(r["id"]): _norm(r) for r in rows}


def readable_rids(tx, p, rids):
    """The set of these records' rids the caller may read (the permission engine's list filter), in one statement. A
    listing that names a record it joins (its id and title) names it only when the rid is in this set (security code
    review of the 0.3.0 test copy, round 2, F-012, as reservations do since F-011)."""
    rids = sorted({int(x) for x in rids if x is not None})
    if not rids:
        return set()
    cond, params = engine.list_filter(p, engine.READ, "r")
    return {x["rid"] for x in tx.all("SELECT r.rid FROM oap.records r WHERE r.rid = ANY(CAST(:rids AS bigint[])) AND "
                                     + cond, rids=rids, **params)}


def _access_json(access, right, base=None):
    """canread/canwrite/canbook as JSON text, as 2.x returns them. The base is carried inside as well (a
    field LabLynx OAP adds), so a caller that wrote {"base": 20, ...} reads the same object back."""
    d = {"teams": [], "users": [], "teamgroups": []}
    if base is not None:
        d = {"base": base, **d}
    names = {"t": "teams", "u": "users", "g": "teamgroups"}
    for (rt, kind, pid) in access:
        if rt == right:
            d[names[kind]].append(pid)
    for k in ("teams", "users", "teamgroups"):
        d[k].sort()
    return json.dumps(d)


def _b(v):
    return 1 if v else 0


def shape_row(row, full=False):
    """The list row; booleans as 0/1 and permissions and metadata as JSON text, as 2.x answers."""
    out = {
        # lxnum-123: begin (a record's identifier, where it has one, is its custom_id: Entry Numbering, held from a Platform release)
        "id": row["id"], "title": row["title"], "custom_id": row.get("identifier") or row["custom_id"], "date": timefmt.out(row["date"]),
        # lxnum-123: instead
        #> "id": row["id"], "title": row["title"], "custom_id": row["custom_id"], "date": timefmt.out(row["date"]),
        # lxnum-123: end
        "category": row["category_id"], "status": row["status_id"], "team": row["team_id"], "rating": row["rating"],
        "userid": row["owner_id"], "locked": _b(row["locked"]), "state": row["state"],
        "canread": _access_json(row["access"], "r", row["canread_base"]),
        "canwrite": _access_json(row["access"], "w", row["canwrite_base"]),
        "canread_base": row["canread_base"], "canwrite_base": row["canwrite_base"],
        "canread_is_immutable": _b(row["canread_is_immutable"]),
        "canwrite_is_immutable": _b(row["canwrite_is_immutable"]),
        "created_at": timefmt.out(row["created_at"]), "modified_at": timefmt.out(row["modified_at"]),
        "signature_count": row["signature_count"], "last_signed_at": timefmt.out(row["last_signed_at"]),
        "last_signed_by": row["last_signed_by"], "timestamped": _b(row["timestamped"]),
        "timestampedby": row["timestamped_by"], "is_pinned": _b(row["is_pinned"]),
        "status_title": row["status_title"], "status_color": row["status_color"],
        "category_title": row["category_title"], "category_color": row["category_color"],
        "recent_comment": row["recent_comment"], "next_step": row["next_step"],
        "firstname": row["firstname"], "lastname": row["lastname"], "orcid": row["orcid"],
        "fullname": ("%s %s" % (row["firstname"], row["lastname"])).strip(), "team_name": row["team_name"],
        "tags": row["tags"], "tags_id": row["tags_id"],
        "tags_decoded": row["tags_decoded"] or [],
    }
    if row.get("canbook_base") is not None:
        out["canbook_base"] = row["canbook_base"]
        out["canbook"] = _access_json(row["access"], "b", row["canbook_base"])
    if full:
        out["body"] = row.get("body")
        out["metadata"] = json.dumps(row["metadata"]) if row.get("metadata") is not None else None
    return out


def can_read(p, row):
    return engine.check(p, row, engine.READ)


# ------------------------------------------------------------------------------------------ list
_ORDER = {"id": "r.id", "date": "r.date", "title": "r.title", "lastchange": "r.modified_at",
          "category": "c.title", "status": "s.title", "rating": "r.rating", "customid": "r.custom_id",
          "user": "u.lastname"}


def list_records(tx, p, kind, q, as_text=False, saved_metas=None, links_cache=None):
    """saved_metas: a list that receives each row's metadata as saved, before the reader's view is made (D.5696).
    links_cache: a dict that receives what was worked out about the rows' linked records (which this reader can open,
    each row's link fields), so the list's access entry reuses it instead of checking every linked record again (D.5710)."""
    rows = _list_records(tx, p, kind, q, as_text)
    if rows and isinstance(rows[0], FullText):  # #103 R117 on a full list read as text (D.5710)
        from . import private_links
        cache = {} if links_cache is None else links_cache
        metas = [r.meta for r in rows]          # only rows with a field that links another record carry one
        private_links.prime(tx, p, [m for m in metas if m is not None], cache)
        if saved_metas is not None:
            saved_metas.extend(metas)
        out = []
        for r, m in zip(rows, metas):
            view = private_links.reader_view(tx, p, m, cache) if isinstance(m, dict) else m
            if view is not m:                   # something is closed to this reader: the row is written again
                d = json.loads(r)
                d["metadata"] = json.dumps(view)
                r = json.dumps(d)
            out.append(r)
        return out
    if rows and isinstance(rows[0], dict):     # #103 R117: a row that carries metadata, as this reader may see it
        from . import private_links
        cache = {} if links_cache is None else links_cache
        metas = []
        for r in rows:          # the linked records of the whole page are checked together (D.5696)
            m = r.get("metadata_decoded")
            if m is None and isinstance(r.get("metadata"), dict):
                m = r["metadata"]
            elif m is None and isinstance(r.get("metadata"), str):
                try:
                    m = json.loads(r["metadata"])
                except ValueError:
                    m = None
            metas.append(m)
        private_links.prime(tx, p, metas, cache)
        if saved_metas is not None:
            saved_metas.extend(metas)
        rows = [private_links.redact_answer(tx, p, r, cache, meta=m if isinstance(m, dict) else None)
                if r.get("metadata") is not None else r for r, m in zip(rows, metas)]
    return rows


def _r117_hidden(tx, p, kind, names, sp, narrow_sql=None, narrow_params=None):
    """Fill the extended search's hidden-value parameters (#103 R117; grammar.Compiler with private). narrow_sql,
    narrow_params: the list's own filters so far (D.5693): a row they leave out is never returned, so its hidden values
    are not worked out."""
    from . import private_links
    every, by_name = private_links.hidden_rids(tx, p, kind.id, [n for n, _k in names],
                                                 narrow_sql=narrow_sql, narrow_params=narrow_params)
    sp["l_r117_any"] = every
    for name, key in names:
        sp[key] = by_name[name]


def _list_records(tx, p, kind, q, as_text=False):
    """List records. q: the query parameters as a dict (lists for repeated ones). as_text: each row as shape_row()'s JSON
    text, written by the database, for an answer that is only sent on (a search, or full=1, still reads its rows here)."""
    where = ["r.kind_id = :l_kind"]
    params = {"l_kind": kind.id, "p_uid": p.user_id}

    cond, perm_params = engine.list_filter(p, engine.READ)
    params.update(perm_params)

    states = _int_list(q.get("state"), "state") or [1]
    where.append("r.state = ANY(CAST(:l_states AS int[]))")
    params["l_states"] = [s for s in states if s in (1, 2, 3)] or [1]
    everything = len(where)

    prefs = q.get("_prefs") or {}
    scope = _int1(q.get("scope"), "scope") or int(prefs.get("scope_%s" % kind.code) or 3)
    if scope == 1:
        where.append("r.owner_id = :l_me")
        params["l_me"] = p.user_id
    elif scope == 2:
        where.append("r.team_id = :l_team")
        params["l_team"] = p.team_id
    if q.get("team") not in (None, ""):
        if not p.site_scope:
            raise errors.forbidden("team= is for site-scope keys only.")
        where.append("r.team_id = :l_only_team")
        params["l_only_team"] = _int1(q.get("team"), "team")

    for name, col in (("cat", "r.category_id"), ("status", "r.status_id"), ("owner", "r.owner_id")):
        v = q.get(name)
        if v not in (None, ""):
            ids = _int_list(v, name)
            where.append("%s = ANY(CAST(:l_%s AS int[]))" % (col, name))
            params["l_" + name] = ids

    for i, tag in enumerate(q.get("tags") or []):
        where.append("EXISTS (SELECT 1 FROM oap.record_tags rt JOIN oap.tags tg ON tg.id = rt.tag_id "
                     "WHERE rt.rid = r.rid AND tg.tag = :l_tag%d)" % i)
        params["l_tag%d" % i] = tag

    if q.get("related") not in (None, ""):
        # The records that LINK TO the named one, as the earlier version answers it (measured on the demonstration server 2026-11-12:
        # the 13 records that link to one item). Until then the filter read the links the other way, the records
        # the named one links to, so an item's 'Used in' was always empty.
        origin = K.get(q.get("related_origin") or "experiments")  # Compatibility API parameter
        where.append("EXISTS (SELECT 1 FROM oap.record_links lk JOIN oap.records o ON o.rid = lk.to_rid "
                     "WHERE lk.from_rid = r.rid AND o.kind_id = :l_rk AND o.id = :l_rid)")
        params["l_rk"] = origin.id
        params["l_rid"] = _int1(q.get("related"), "related")

    # oap-vocabulary: begin compatibility-api - the record answer and list filters of the Compatibility API, in the Compatibility API's field names (Charter Article 8)
    if kind.bookable and str(q.get("bookable") or "") in ("1", "true"):
        where.append("EXISTS (SELECT 1 FROM oap.resource_booking rb WHERE rb.rid = r.rid AND rb.is_bookable)")
    # oap-vocabulary: end

    narrowed = len(where) > everything
    search = False
    if q.get("q"):
        text = str(q["q"])
        # #103 R48: q is a case-insensitive substring of the title, body, extra-field values, tags, custom id, elabid and
        # identifier, which is what search_text holds, served by its trigram index (records_trgm_ix). It is the extended
        # search's bare token, compiled by the same code, so the two agree, and #103 R117 holds for it the same way: on a
        # record where something is hidden from the reader, only the title, body and identifiers are matched.
        match, qp, _names = grammar.compile_extended(text, private=True, whole_word=True)
        params.update(qp)
        from . import private_links
        params["l_r117_any"] = private_links.hidden_rids(tx, p, kind.id, like=qp["q0"],
                                                                narrow_sql=" AND ".join(where), narrow_params=params)[0]
        # The date is not in search_text, so a search that could be a date (digits and dashes) also asks the date itself.
        if re.fullmatch(r"[0-9-]+", text):
            params["l_q"] = "%" + grammar.like_escape(text) + "%"
            match = "(" + match + " OR CAST(r.date AS text) ILIKE :l_q)"
        else:
            piece = _index_piece(tx, text)
            if piece:   # the index is asked for the rare piece; the whole search still applies to every row it finds
                params["l_qi"] = "%" + grammar.like_escape(piece) + "%"
                match = "r.search_text ILIKE :l_qi AND " + match
        where.append(match)
        search = True
    if q.get("extended"):
        try:
            sql, sp, names = grammar.compile_extended(str(q["extended"]), private=True)
        except grammar.SearchError as e:
            raise errors.bad(str(e))
        _r117_hidden(tx, p, kind, names, sp, " AND ".join(where), params)   # #103 R117: the search never finds a value the reader can't see
        where.append(sql)
        params.update(sp)
        search = True

    order = q.get("order") or prefs.get("orderby") or "lastchange"
    if order not in _ORDER:
        raise errors.bad("Invalid order: %s" % order)
    sort = (q.get("sort") or prefs.get("sort") or "desc").lower()
    if sort not in SORTS:
        raise errors.bad("Invalid sort: %s" % sort)
    direction = ident(sort, SORTS)

    asked = _int1(q.get("limit"), "limit")
    if asked is not None and (asked < -1 or asked > MOST_ROWS):
        raise errors.bad("limit must be -1 or between 0 and %d" % MOST_ROWS)
    # -1 asks for everything, up to the most one list answers; a larger list comes back cut there.
    limit = MOST_ROWS if asked == -1 else asked or int(prefs.get("limit_nb") or DEFAULT_LIST_CAP)
    offset = _int1(q.get("offset"), "offset") or 0
    if offset < 0:
        raise errors.bad("offset must not be negative")
    if not asked:
        offset = 0              # as on 2.x: an offset counts only beside a limit, and 0 asks for none

    full = search or str(q.get("full") or "") in ("1", "true")
    in_order = " ORDER BY %s %s NULLS LAST, r.id %s" % (_ORDER[order], direction, direction)
    conditions = " AND ".join(where)
    plain = " WHERE " + cond + " AND " + conditions
    page = in_order
    if limit:
        page += " LIMIT :l_limit OFFSET :l_offset"
        params["l_limit"] = limit
        params["l_offset"] = offset
    indexed = (order, sort) in _FRONT and 0 < limit
    fits_front = indexed and offset + limit <= _WALK
    # Everything a person may read, in an order an index gives. Following the index is quickest when they may read most
    # of what it passes, and costs a pass over the whole table when they may read little of it. So each half of the rule
    # finds its own first rows, from whichever index suits that half, and the page is made from those. reach() only
    # narrows where to look: the statement still holds the whole rule and every other condition, so a fault there can
    # hide a record and cannot show one.
    two_halves = indexed and 0 < _WALK and not narrowed
    tail = plain
    if two_halves:
        lookups = _LOOKUPS if q.get("extended") else ""         # the search grammar writes s.title and c.title
        halves, reach_params = engine.reach(p, engine.READ)
        params.update(reach_params)
        params["l_reach"] = offset + limit
        looks = []
        for half in halves:
            looks.append("(SELECT r.rid FROM oap.records r" + lookups + " WHERE " + half + " AND " + conditions + in_order + " LIMIT :l_reach)")
        tail += " AND r.rid IN (" + " UNION ".join(looks) + ")"
    # The database judges following an index by how many records qualify, not by where they sit: by how common a word is,
    # or how many records a person may read. So the front of the index is tried first: when the first _WALK records of
    # this kind hold a full page, that page is the answer, because they are the first in this order whatever comes after
    # them. When they do not, following the index is the slow way, and the answer is worked out from the other indexes
    # instead. Compiling that statement (jit) costs more than it saves. A search asks the front for its page, a list only
    # whether the page is there, and the plain statement then reads it.
    text = as_text and not search          # a full list too (D.5710); a search still reads its rows in full
    if text:
        params["p_tz"] = timefmt.zone().key

    if fits_front and (search or two_halves):
        if search:          # never as text: a search reads its rows in full
            rows = tx.all(_sql(full, (order, sort)) + plain + page, l_walk=_WALK, **params)
            if len(rows) == limit:
                return [shape_row(_norm(r), full=full) for r in rows]
        elif tx.val("SELECT count(*) FROM (SELECT 1 FROM " + _FRONT[(order, sort)] + plain + " LIMIT :l_reach) x", l_walk=_WALK, **params) == offset + limit:
            if text:
                return _texts(tx, _text_head(in_order) + plain + page, params, limit, full)
            return [shape_row(_norm(r), full=full) for r in tx.all(_sql(full) + plain + page, **params)]
        tx.run("SET LOCAL enable_indexscan = off")
        tx.run("SET LOCAL jit = off")
        if text:
            rows = _texts(tx, _text_head(in_order) + tail + page, params, limit, full)
        else:
            rows = [shape_row(_norm(r), full=full) for r in tx.all(_sql(full) + tail + page, **params)]
        tx.run("SET LOCAL enable_indexscan = DEFAULT")
        tx.run("SET LOCAL jit = DEFAULT")
        return rows
    if text:
        return _texts(tx, _text_head(in_order) + tail + page, params, limit, full)
    return [shape_row(_norm(r), full=full) for r in tx.all(_sql(full) + tail + page, **params)]


# A search's words held by at least this share of records are not asked of the text index. The index answers a search by
# reading, for each three-letter piece of the words, the list of every record holding it, and a word nearly every record
# holds costs a list nearly as long as the table: with 1,000,000 records, 'synthetic record 77' spent about 100 ms reading
# the lists of 'synthetic' and 'record', which every record holds, against 6 ms for ' 77' alone. So when a search holds a
# word that common beside a rarer one, the index is asked for the rarest word with the spaces around it, which every
# record holding the whole search holds too, and the whole search is tested on each record the index finds. How common a
# word is comes from the statistics the database keeps on the words of search_tsv; with none gathered, every word counts
# as rare and the index is asked for the whole search, as before.
_COMMON_WORD = 0.05


def _index_piece(tx, text):
    """The part of a search to ask the text index for, or None for the whole search."""
    words = [(m.start(), m.end(), m.group().lower()) for m in re.finditer(r"\S+", text)]
    if len(words) < 2:
        return None
    shares = {w: f for w, f in tx.rows(
        "SELECT x.w, max(x.f) FROM pg_stats s, unnest(CAST(CAST(s.most_common_elems AS text) AS text[]), s.most_common_elem_freqs) "
        "AS x(w, f) WHERE s.schemaname = 'oap' AND s.tablename = 'records' AND s.attname = 'search_tsv' "
        "AND x.w = ANY(CAST(:l_words AS text[])) GROUP BY x.w", l_words=sorted({w for _s, _e, w in words})) or []}
    if not any(shares.get(w, 0) >= _COMMON_WORD for _s, _e, w in words):
        return None
    rare = [(shares.get(w, 0), s - e, s, e) for s, e, w in words if shares.get(w, 0) < _COMMON_WORD and e - s >= 2]
    if not rare:
        return None
    _share, _length, start, end = min(rare)          # the rarest, and of those the longest
    return text[max(0, start - 1):end + 1]


_LONG = 1000


def _texts(tx, head_sql, params, limit, full=False):
    """The rows of a list as text: head_sql is _text_head() ended with the list's conditions, order and limit. Compiling
    the statement (jit) took 1.4 s for a list of 5,838 rows that runs in 0.25 s without it, so it is off for this one.
    A long list (no limit, or more than _LONG rows) also never joins row by row: on a database whose statistics were not
    gathered yet, such as a copy just restored, the planner joined the page to its tags, comments, steps and access one
    row at a time and the same 5,838 rows took 57 s; joined whole, 0.25 s, with or without statistics."""
    long = not limit or limit > _LONG
    tx.run("SET LOCAL jit = off")
    if long:
        tx.run("SET LOCAL enable_nestloop = off")
    try:
        if not full:
            return [r[0] for r in tx.rows(head_sql + _TEXT_RENDER, **params) or []]
        out = []
        for r in tx.rows(head_sql + _TEXT_RENDER_FULL, **params) or []:
            t = FullText(r[0])
            t.meta = r[1]
            out.append(t)
        return out
    finally:
        tx.run("SET LOCAL jit = DEFAULT")
        if long:
            tx.run("SET LOCAL enable_nestloop = DEFAULT")


def _int1(v, name):
    if v in (None, ""):
        return None
    if isinstance(v, list):
        v = v[0]
    try:
        return int(v)
    except (TypeError, ValueError):
        raise errors.bad("%s must be a number" % name)


def _int_list(v, name):
    if v in (None, ""):
        return []
    vals = v if isinstance(v, list) else str(v).split(",")
    try:
        return [int(x) for x in vals if str(x).strip() != ""]
    except ValueError:
        raise errors.bad("%s must be a list of numbers" % name)


# ------------------------------------------------------------------------------------------ read
def read(tx, p, kind, rec_id, base_url, with_changelog=True):
    row = fetch(tx, p, kind, rec_id)
    engine.readable_or_raise(p, row, errors)
    return full_shape(tx, p, kind, row, base_url, with_changelog)


def _timestamp_trust(tx, row):
    """R100 (1): "trusted" only when the record's timestamp verifies against the site's approved certificate; else
    a label that says why not. None for a record with no timestamp. Read from the stored token; nothing is changed."""
    if not row["timestamped"]:
        return None
    from ..signing import trust
    return trust.record_label(tx, row["rid"])


def full_shape(tx, p, kind, row, base_url, with_changelog=True, only=None, parts=None, links_cache=None):
    """The whole record as GET answers it. `only` (a set of answer fields, or None for all of them) is what a caller
    will keep: a record's parts that each cost their own reads (its history, comments, steps, uploads, links) are read
    only when one of them is asked for, and answer empty otherwise, so a batch read of many records asking for a few
    fields reads only those. `parts` ({field: {rid: list}}, from parts_many) holds parts already read for many records at
    once; a part it holds is taken from there, not read again. `links_cache` (private_links' cache, primed by the caller
    for many records at once) is the reader's view of the linked records, so a batch read does not check them one record
    at a time (D.5702)."""
    from . import subs  # comments, steps, links: one module for a record's parts
    def wanted(field):
        return only is None or field in only

    def part(field, read):
        if not wanted(field):
            return []
        if parts is not None and field in parts:
            return parts[field].get(row["rid"], [])
        return read()
    out = shape_row(row, full=True)
    out.update({
        "body_html": row.get("body"), "content_type": row["body_format"], "elabid": row["elabid"],
        "access_key": str(row["access_key"]) if row["access_key"] else None,
        "sharelink": "%s/api/v2/%s/%d" % (base_url, kind.code, row["id"]),
        "page": kind.page, "type": kind.code, "hide_main_text": _b(row["hide_main_text"]),
        "locked_at": timefmt.out(row["locked_at"]), "lockedby": row["locked_by"], "lastchangeby": row["modified_by"],
        "timestamped_at": timefmt.out(row["timestamped_at"]),
        "timestamp_trust": _timestamp_trust(tx, row) if wanted("timestamp_trust") else None,
        "created_from_id": row["created_from_id"],
        "created_from_type": K.BY_ID[row["created_from_kind"]].code if row["created_from_kind"] else None,
        "created_from_type_human": K.BY_ID[row["created_from_kind"]].singular if row["created_from_kind"] else None,
        "exclusive_edit_mode": None,
        "canread_base_human": engine.BASE_HUMAN.get(row["canread_base"]),
        "canwrite_base_human": engine.BASE_HUMAN.get(row["canwrite_base"]),
        # the history is read LAST (below), keeping its place in the answer: it reads oap.audit_events, which appends
        # this transaction's queued audit rows and takes the chain's lock until COMMIT
        "changelog": [],
        "comments": part("comments", lambda: subs.list_comments(tx, p, row)),
        "steps": part("steps", lambda: subs.list_steps(tx, row)),
        "uploads": part("uploads", lambda: subs.list_uploads(tx, row)),
        # oap-vocabulary: begin compatibility-api - the record answer and list filters of the Compatibility API, in the Compatibility API's field names (Charter Article 8)
        "experiments_links": part("experiments_links", lambda: _links(tx, p, row, "experiments")),
        "items_links": part("items_links", lambda: _links(tx, p, row, "items")),
        "related_experiments_links": part("related_experiments_links",
                                          lambda: _links(tx, p, row, "experiments", related=True)),
        "related_items_links": part("related_items_links", lambda: _links(tx, p, row, "items", related=True)),
        "compounds_links": [], "containers": [], "surrounding_bookers": [],
        "events_start": None, "events_start_itemid": None,
    })
    if kind.is_template:
        out["color"] = row["color"]
        out["ordering"] = row["ordering"]
        out["canread_target"] = json.dumps(row["canread_target"]) if row["canread_target"] is not None else None
        out["canwrite_target"] = json.dumps(row["canwrite_target"]) if row["canwrite_target"] is not None else None
        # 2.x gives each target's base and its words beside it. 2.x's columns are never
        # empty (30 to read, 20 to write by default); a target with no base set reads as those defaults.
        for col, dflt in (("canread", 30), ("canwrite", 20)):
            base = (row[col + "_target"] or {}).get("base")
            base = base if base in engine.BASE_HUMAN else dflt
            out[col + "_target_base"] = base
            out[col + "_target_base_human"] = engine.BASE_HUMAN[base]
    if row.get("canbook_base") is not None:
        out["canbook_base_human"] = engine.BASE_HUMAN.get(row["canbook_base"])          # F4
    if row.get("metadata") is not None:
        out["metadata_decoded"] = row["metadata"]       # F2: 2.x decodes metadata beside the text, when it is set
    _rates = ("booking_hourly_rate_notax", "booking_hourly_rate_tax", "booking_hourly_rate_currency")
    if kind.code in ("items", "items_types"):
        out["available"] = _b(row["available"])
    # A resource's booking row is read only when a booking field is asked for; a batch
    # read of 1,000 resources asking for their titles read 1,000 booking rows nobody kept
    if kind.code in ("items", "items_types") and (only is None or any(wanted(f) for f in tuple(_BOOKING_COLS) + _rates)):
        b = tx.one("SELECT * FROM oap.resource_booking WHERE rid = :rid", rid=row["rid"])
        for col in _BOOKING_COLS:
            v = (b or {}).get(col, _BOOKING_DEFAULTS[col])
            out[col] = _b(v) if isinstance(v, bool) else (float(v) if hasattr(v, "as_integer_ratio") and not isinstance(v, int) else v)
        if kind.code == "items":
            # F3: a resource's hourly booking rate, as 2.x gives it: the prices as text with two decimals, the currency
            # a number (2.x gives the procurement prices as text too; that difference is by design, D5)
            for col in ("booking_hourly_rate_notax", "booking_hourly_rate_tax"):
                out[col] = "%.2f" % ((b or {}).get(col) or 0)
            out["booking_hourly_rate_currency"] = int((b or {}).get("booking_hourly_rate_currency") or 0)
        # oap-vocabulary: end
    if with_changelog and wanted("changelog"):
        out["changelog"] = changelog(tx, row["rid"])
    if only is not None and not (only & {"metadata", "metadata_decoded", "changelog"}):
        return out          # D.5702: nothing the caller keeps carries a copied value, so there is nothing to leave out
    from . import private_links             # #103 R117: values copied from records the reader can't open stay out
    return private_links.redact_answer(tx, p, out, links_cache)


# The parts full_shape reads one record at a time, and how each is read for many records in one statement.
# oap-vocabulary: begin compatibility-api - the link parts by their Compatibility API field names and kinds
_LINK_PARTS = {"experiments_links": ("experiments", False), "items_links": ("items", False),
               "related_experiments_links": ("experiments", True), "related_items_links": ("items", True)}
# oap-vocabulary: end


def parts_many(tx, p, rows, only=None):
    """{field: {rid: list}} for the parts of these records that `only` asks for (all of them when None): comments, steps,
    uploads and the four kinds of link, one statement per part for all the records, each list exactly as full_shape reads
    it for one record. A batch read of 1,000 records asking for their uploads was 1,000 statements."""
    from . import subs

    def wanted(field):
        return only is None or field in only
    out = {}
    if not rows:
        return out
    if wanted("comments"):
        out["comments"] = subs.comments_many(tx, p, rows)
    if wanted("steps"):
        out["steps"] = subs.steps_many(tx, rows)
    if wanted("uploads"):
        out["uploads"] = subs.uploads_many(tx, rows)
    for field, (target_code, related) in _LINK_PARTS.items():
        if wanted(field):
            if p.acting and limits.own_kind_read(K.own_name(target_code)) not in p.held:
                out[field] = {}
            else:
                out[field] = subs.links_many(tx, rows, target_code, related=related, only_team=p.only_team, p=p)
    return out


def _links(tx, p, row, target_code, related=False):
    """A record's links of one kind, as this caller may see them. A link shows the record at its other end, so a request made
    for a person sees it only with the read permission for that kind."""
    from . import subs
    if p.acting and limits.own_kind_read(K.own_name(target_code)) not in p.held:
        return []
    return subs.list_links(tx, row, target_code, related=related, only_team=p.only_team, p=p)


def changelog(tx, rid):
    """The whole history, newest first. A row copied from 2.x says when it happened there, not when it was copied, and is
    placed by that time; rows copied from 2.x that share a second keep arrival order (by id, oldest first), as 2.x lists
    them (its changelog is ordered by a time to the second only, a known divergence). Rows written here carry their time to
    the microsecond, so only the rows of one write share it, and those come newest first.
    (This read was once ordered by id alone, so a 2.x record's same-second rows came in reverse and a row
    copied from 2.x after a native one was listed above it.)"""
    rows = tx.all("SELECT a.id, coalesce(a.orig_at, a.at) AS at, a.target, a.new_value, a.old_value, a.actor_user_id, a.origin, "
                  "a.category = 'record.note' AS is_note, "
                  "CASE WHEN a.category = 'record.identifier' THEN a.detail->>'reason' END AS reason, "   # lxnum-123
                  "u.firstname, u.lastname FROM oap.audit_events a LEFT JOIN oap.users u ON u.id = a.actor_user_id "
                  "WHERE a.rid = :rid AND a.category LIKE 'record.%' "
                  "ORDER BY coalesce(a.orig_at, a.at) DESC, CASE WHEN a.orig_at IS NULL THEN -a.id ELSE a.id END", rid=rid)
    return [{"id": r["id"], "created_at": timefmt.out(r["at"]), "target": r["target"], "content": r["new_value"],
             "old_value": r["old_value"], "fullname": ("%s %s" % (r["firstname"] or "", r["lastname"] or "")).strip(),
             "userid": r["actor_user_id"], "origin": r["origin"],
             # a history note names any target it likes, so it says it is a note: a reader never takes one for a change
             # of that field (security code review of the 0.3.0 test copy, F-016)
             **({"note": 1} if r["is_note"] else {}),
             # lxnum-123: begin (an identifier changed with a reason carries it; no other row has the key: Entry Numbering, held from a Platform release)
             **({"reason": r["reason"]} if r["reason"] else {})} for r in rows]
             # lxnum-123: instead
             #> } for r in rows]
             # lxnum-123: end


# ------------------------------------------------------------------------------------ validation
# oap-vocabulary: begin compatibility-api - an item's scheduling and procurement fields, the Compatibility API's names, read and written through the Compatibility API (Charter 7.4, Article 8)
_BOOKING_COLS = ("is_bookable", "book_max_minutes", "book_max_slots", "book_can_overlap", "book_users_can_in_past",
                 "book_is_cancellable", "book_cancel_minutes", "booking_window_days", "is_procurable",
                 "proc_pack_qty", "proc_price_notax", "proc_price_tax", "proc_currency")
_BOOKING_DEFAULTS = {"is_bookable": False, "book_max_minutes": 0, "book_max_slots": 0, "book_can_overlap": True,
                     "book_users_can_in_past": False, "book_is_cancellable": True, "book_cancel_minutes": 0,
                     "booking_window_days": 0, "is_procurable": False, "proc_pack_qty": 1,
                     "proc_price_notax": 0, "proc_price_tax": 0, "proc_currency": 0,
                     "booking_hourly_rate_notax": 0, "booking_hourly_rate_tax": 0, "booking_hourly_rate_currency": 0}
# A resource's hourly booking rate: written on a resource only, as 2.x's published API document lists them for PATCH
# /items/{id} (prices decimal(10,2), not negative; the currency one of ten, 0 to 9). Read as text with two decimals.
_HOURLY_COLS = ("booking_hourly_rate_notax", "booking_hourly_rate_tax", "booking_hourly_rate_currency")
_HOURLY_MAX = 99999999.99
# Closed lists of identifiers that may be put into SQL text: values are always parameters.
RECORD_COLUMNS = frozenset(("title", "date", "body", "body_format", "hide_main_text", "category_id", "status_id",
                            "custom_id", "rating", "color", "ordering", "metadata", "canread_base",
                            "canwrite_base", "canbook_base", "canread_is_immutable", "canwrite_is_immutable",
                            "canread_target", "canwrite_target", "available", "owner_id", "team_id"))
BOOKING_COLUMNS = frozenset(_BOOKING_COLS + _HOURLY_COLS)
SORTS = frozenset(("asc", "desc"))
_BOOKING_BOOL = {"is_bookable", "book_can_overlap", "book_users_can_in_past", "book_is_cancellable", "is_procurable"}
# oap-vocabulary: end

_HEX = re.compile(r"^#?([0-9A-Fa-f]{6})$")


def _bool(name, v):
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("1", "true", "on", "yes"):
        return True
    if s in ("0", "false", "off", "no", ""):
        return False
    raise errors.bad("Incorrect value for %s" % name)


def _int_strict(name, v):
    if isinstance(v, bool):
        raise errors.bad("Incorrect value for %s" % name)
    if isinstance(v, int):
        return v
    s = str(v).strip()
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    raise errors.bad("Incorrect value for %s: it must be a whole number" % name)


def sanitize_body(html):
    if html is None:
        return None
    out = nh3.clean(str(html), tags=_BODY_TAGS, attributes=_BODY_ATTRS, link_rel=None, attribute_filter=_body_attr,
                    url_schemes={"http", "https", "mailto", "data"}, tag_attribute_values=_BODY_ATTR_VALUES)
    # 2.x's filter writes a picture's alt last; an editor that writes it earlier would change a text it did
    # not touch. The output is nh3's own, so every attribute is name="value" with any quote in a value escaped.
    return _IMG.sub(lambda m: _alt_last(m.group(0)), out)


_IMG = re.compile(r"<img\b[^>]*>")
_URL_NOISE = re.compile("[\x00-\x20\x7f\ufffd]")
_SCRIPT_URL = re.compile(r"(javascript|vbscript|livescript):")
_ALT = re.compile(r' alt="[^"]*"')


def _alt_last(tag):
    alt = _ALT.search(tag)
    if not alt:
        return tag
    rest = tag[:alt.start()] + tag[alt.end():]
    close = "/>" if rest.endswith("/>") else ">"
    return rest[:-len(close)].rstrip() + alt.group(0) + close


def _body_attr(tag, attr, value):
    """A style is stored as 2.x's filter stores it, each declaration 'name:value;' with no space after the
    colon, so the same text saved from either editor is stored the same, character for character.
    A data: address is kept only as a picture's source, and no address names a script scheme, even behind control
    characters or a replacement character: a link may not carry a document or a script of its own."""
    if attr in ("href", "src"):
        bare = _URL_NOISE.sub("", str(value)).lower()
        if _SCRIPT_URL.search(bare) or (attr == "href" and bare.startswith("data:")):
            return None
    if attr != "style":
        return value
    parts = []
    for decl in _declarations(str(value)):
        name, sep, val = decl.partition(":")
        if sep and name.strip() and val.strip() and _style_ok(name.strip().lower(), val.strip()):
            parts.append("%s:%s;" % (name.strip().lower(), val.strip()))
    return "".join(parts) or None


# WHAT A STYLE IN A RECORD MAY KEEP (#103 R101). Only the declarations on the allow list in pagepolicy.py, with a safe
# value: nothing on it lifts an element out of the text and over the page (no position, top, z-index, transform or
# display), and a value that loads or runs something, reads a variable, escapes characters or is negative is dropped.
# The product's record document and text filter keep the same list, so a text saved from either place is kept the same.
def _style_ok(name, value):
    return (pagepolicy.style_declaration_ok(name, value)
            and not pagepolicy.STYLE_BAD.search(_URL_NOISE.sub("", value)))


def _declarations(style):
    """A style's declarations, split at each ';' outside brackets and quotes (a url() or a quoted font name may hold one)."""
    out, cur, depth, quote = [], [], 0, None
    for ch in style:
        if quote:
            quote = None if ch == quote else quote
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == ";" and not depth:
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur))
    return out


_BODY_TAGS = {"a", "abbr", "b", "blockquote", "br", "caption", "cite", "code", "col", "colgroup", "dd", "del", "div",
              "dl", "dt", "em", "figcaption", "figure", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img", "ins",
              "kbd", "li", "mark", "ol", "p", "pre", "q", "s", "samp", "small", "span", "strong", "sub", "sup",
              "table", "td", "tfoot", "th", "thead", "tr", "u", "ul", "math", "mi", "mn", "mo", "mrow",
              "msup", "msub", "mfrac", "msqrt", "mtext", "details", "summary"}
# No tbody: 2.x's filter keeps none (a text from its own editor, which writes one into every table, is
# stored without it), and the parser here would add one to every table, so a text stored by 2.x would come back changed.
_BODY_ATTRS = {"*": {"class", "style", "title", "id", "lang", "dir"},
               "a": {"href", "target", "name"}, "img": {"src", "alt", "width", "height"},
               "td": {"colspan", "rowspan", "align"}, "th": {"colspan", "rowspan", "align", "scope"},
               "col": {"span", "width"}, "ol": {"start", "type"}}
# A sortable table's mark, as 2.x's body filter keeps it (an attribute of table, true or false only), so a
# table made sortable is stored with it and view mode draws the sort control. nh3 takes an attribute restricted to some
# values here and not in _BODY_ATTRS; any other value is dropped, as 2.x drops it.
_BODY_ATTR_VALUES = {"table": {"data-table-sort": {"true", "false"}}}


def body_text(html):
    if not html:
        return ""
    t = re.sub(r"<(br|/p|/div|/li|/h\d|/tr)\b[^>]*>", "\n", html, flags=re.I)
    t = re.sub(r"<[^>]+>", " ", t)
    t = (t.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"')
         .replace("&#39;", "'").replace("&amp;", "&"))
    return re.sub(r"[ \t]+", " ", t).strip()


def _metadata(v):
    """'' or null clears (2.x answers 500 to both); an object or JSON text of an object is accepted."""
    if v is None or (isinstance(v, str) and v.strip() == ""):
        return None
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except ValueError:
            raise errors.bad("Incorrect value for metadata: it is not valid JSON")
    if not isinstance(v, dict):
        raise errors.bad("Incorrect value for metadata: it must be a JSON object")
    _refuse_endless(v)
    return v


def _refuse_endless(document):
    """A number too large for a float reads as infinity, which JSON cannot hold, so it is refused here rather than failing
    at the database."""
    waiting = [document]
    while waiting:
        v = waiting.pop()
        if isinstance(v, dict):
            waiting.extend(v.values())
        elif isinstance(v, list):
            waiting.extend(v)
        elif isinstance(v, float) and not math.isfinite(v):
            raise errors.bad("Incorrect value for metadata: it holds a number too large to keep")


def _perm(p, row, name, v):
    """canread/canwrite/canbook: {base, teams, users, teamgroups} as an object or JSON text."""
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except ValueError:
            raise errors.bad("Incorrect value for %s" % name)
    if not isinstance(v, dict):
        raise errors.bad("Incorrect value for %s" % name)
    base = v.get("base")
    try:
        base = int(base)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for %s: base is required" % name)
    if base not in engine.BASES:
        raise errors.bad("Incorrect value for %s: base must be one of 10, 20, 30, 40, 50" % name)
    lists = {}
    for key, kind in (("teams", "t"), ("users", "u"), ("teamgroups", "g")):
        vals = v.get(key) or []
        if not isinstance(vals, list):
            raise errors.bad("Incorrect value for %s: %s must be a list" % (name, key))
        try:
            lists[kind] = sorted({int(x) for x in vals})
        except (TypeError, ValueError):
            raise errors.bad("Incorrect value for %s: %s must hold ids" % (name, key))
    return base, lists


# Which bases a record may be given: each site setting governs one base, and is on unless set to 0.
# A record that already has a base keeps it; only setting a base is limited.
# oap-vocabulary: begin compatibility-api - the Compatibility API's site setting names, read and written through the Compatibility API (Charter Article 8)
BASE_SETTINGS = {50: "allow_permission_full", 40: "allow_permission_organization", 30: "allow_permission_team",
                 20: "allow_permission_user", 10: "allow_permission_useronly"}
# oap-vocabulary: end


def _base_is_on(tx, base):
    return str(_site(tx, BASE_SETTINGS[base], "1")).strip().lower() not in ("0", "false", "no", "off")


def narrowest_allowed(tx, base):
    """The base a new record starts with when it takes the person's or the template's default: that base if the site allows
    it, otherwise the next narrower one the site allows (#103 R36, C59: 'every connected user' and 'anyone with the link'
    are off on a new installation, so a default of either never makes a wide record). A record given a base in the request is
    refused by _base_allowed instead, as before."""
    for b in (50, 40, 30, 20, 10):
        if b <= base and _base_is_on(tx, b):
            return b
    return base


def _base_allowed(tx, name, base):
    setting = BASE_SETTINGS[base]
    if str(_site(tx, setting, "1")).strip().lower() in ("0", "false", "no", "off"):
        raise errors.bad("Incorrect value for %s: this site does not allow the base %d (%s), because %s is off"
                         % (name, base, engine.BASE_HUMAN.get(base, base), setting))


# --------------------------------------------------------------------------------------- writing
def _check_can_write_key(p):
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")


def _writable(tx, p, kind, rec_id, unlocking=False, allow_deleted=False):
    row = fetch(tx, p, kind, rec_id, for_update=True)
    engine.readable_or_raise(p, row, errors)
    _check_can_write_key(p)
    if row["state"] == 3 and not allow_deleted:
        raise errors.forbidden("This entry is deleted: it accepts only restore.")
    probe = dict(row, state=1) if allow_deleted else row
    if not engine.check(p, probe, engine.WRITE):
        raise errors.forbidden()
    blocked = engine.write_block(p, row, unlocking=unlocking)
    if blocked:
        raise errors.OAPError(*blocked)
    return row


def _site(tx, name, default=None):
    v = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=name)
    return default if v is None else v


LOOKUP_TABLES = frozenset(("statuses", "categories"))
LOOKUP_COLUMNS = frozenset(("status_id", "category_id"))


def _lookup_ok(tx, p, kind, table, lookup_id, team_id):
    if not fits_a_table(lookup_id):
        return False
    row = tx.one("SELECT id, team_id, is_private, state FROM oap.%s WHERE lookup_group = :g AND id = :id"
                 % ident(table, LOOKUP_TABLES), g=kind.lookup_group, id=lookup_id)
    if row is None or row["state"] == 3:
        return False
    if row["team_id"] == team_id:
        return True
    if engine.kept_apart(p):
        # D.5714: another team's entry only when the team's own records already carry it (the list shows those)
        return bool(tx.val("SELECT 1 FROM oap.records ur WHERE ur.team_id = :t AND ur.lookup_group = :g AND ur.%s = :id LIMIT 1"
                           % ident("status_id" if table == "statuses" else "category_id", LOOKUP_COLUMNS),
                           t=team_id, g=kind.lookup_group, id=lookup_id))
    return not row["is_private"]


def validate_fields(tx, p, kind, row, body):
    """Every field checked before anything is written. Returns [(field, column, new value)]."""
    out = []
    team_id = row["team_id"] if row else p.team_id
    for name, v in body.items():
        if name == "title":
            t = "" if v is None else str(v).strip()
            out.append(("title", "title", t or "Untitled"))
        elif name == "date":
            if v is None or str(v).strip() == "":
                out.append(("date", "date", None))
            else:
                try:
                    out.append(("date", "date", timefmt.parse_date(v)))
                except ValueError:
                    raise errors.bad("Incorrect value for date: use YYYY-MM-DD")
        elif name == "body":
            out.append(("body", "body", sanitize_body(v)))
        elif name == "content_type":
            ct = _int_strict(name, v)
            if ct not in (1, 2):
                raise errors.bad("Incorrect value for content_type: 1 (HTML) or 2 (Markdown)")
            out.append((name, "body_format", ct))
        elif name in ("category", "status"):
            if v is None or str(v).strip() == "":
                out.append((name, name + "_id", None))
            else:
                lid = _int_strict(name, v)
                table = "categories" if name == "category" else "statuses"
                if not _lookup_ok(tx, p, kind, table, lid, team_id):
                    raise errors.bad("Incorrect value for %s: no such %s in this team" % (name, name))
                out.append((name, name + "_id", lid))
        elif name == "rating":
            if v is None or str(v).strip() == "":
                out.append(("rating", "rating", 0))
            else:
                r = _int_strict(name, v)
                if r < 0 or r > 5:
                    raise errors.bad("Incorrect value for rating: it must be between 0 and 5")
                out.append(("rating", "rating", r))
        elif name == "custom_id":
            identifiers.refuse_typed(tx, row.get("team_id"))   # lxnum-123
            if v is None or str(v).strip() == "":
                out.append(("custom_id", "custom_id", None))
            else:
                out.append(("custom_id", "custom_id", _int_strict(name, v)))
        elif name == "metadata":
            out.append(("metadata", "metadata", _metadata(v)))
        elif name in ("canread", "canwrite", "canbook"):
            if name == "canbook" and kind.code not in ("items", "items_types"):
                raise errors.bad("Invalid update target: canbook")
            perm = _perm(p, row, name, v)
            if perm[0] != row.get(name + "_base"):
                _base_allowed(tx, name, perm[0])
            out.append((name, name, perm))
        elif name == "hide_main_text":
            out.append((name, name, _bool(name, v)))
        elif name == "color":
            if kind.code != "items_types":
                raise errors.bad("Invalid update target: color")
            m = _HEX.match(str(v or ""))
            if not m:
                raise errors.bad("Incorrect value for color: six hexadecimal digits")
            out.append((name, name, m.group(1).upper()))
        elif name == "ordering":
            if not kind.is_template:
                raise errors.bad("Invalid update target: ordering")
            out.append((name, name, None if v in (None, "") else _int_strict(name, v)))
        elif name == "available":
            if kind.code not in ("items", "items_types"):
                raise errors.bad("Invalid update target: available")
            out.append((name, name, _bool(name, v)))     # 2.x refuses 'available'; LabLynx OAP writes it
        # oap-vocabulary: begin compatibility-api - an item's scheduling and procurement fields, the Compatibility API's names, read and written through the Compatibility API (Charter 7.4, Article 8)
        elif name in _BOOKING_COLS:
            if kind.code not in ("items", "items_types"):
                raise errors.bad("Invalid update target: %s" % name)
            if name in _BOOKING_BOOL:
                out.append((name, "booking." + name, _bool(name, v)))
            else:
                n = _int_strict(name, v) if not name.startswith("proc_price") else _rate(name, v)   # decimal(10,2) unsigned in 2.x
                if not isinstance(n, float) and n < 0:
                    raise errors.bad("Incorrect value for %s: it must not be negative" % name)
                out.append((name, "booking." + name, n))
        elif name in _HOURLY_COLS:
            if kind.code != "items":
                raise errors.bad("Invalid update target: %s" % name)
            if name == "booking_hourly_rate_currency":
                n = _int_strict(name, v)
                if not 0 <= n <= 9:
                    raise errors.bad("Incorrect value for %s: one of 0 to 9" % name)
            else:
                n = _rate(name, v)
            out.append((name, "booking." + name, n))
        # oap-vocabulary: end
        elif name in ("canread_target", "canwrite_target"):
            if not kind.is_template:
                raise errors.bad("Invalid update target: %s" % name)
            base, lists = _perm(p, row, name, v)
            out.append((name, name, {"base": base, "teams": lists["t"], "users": lists["u"], "teamgroups": lists["g"]}))
        else:
            raise errors.bad("Invalid update target: %s" % name)
    for (field, _col, val) in out:
        if field in ("canread", "canwrite") and row is not None:
            imm = row.get(field + "_is_immutable")
            if imm and row["team_id"] not in p.admin_teams:
                raise errors.forbidden("%s is set as immutable: only team admins can change it." % field)
    return out


def _rate(name, v):
    """A price of decimal(10,2): a finite number from 0 to 99,999,999.99, rounded to cents."""
    if isinstance(v, bool):
        raise errors.bad("Incorrect value for %s" % name)
    n = _decimal(name, v)
    if not math.isfinite(n) or n < 0 or round(n, 2) > _HOURLY_MAX:
        raise errors.bad("Incorrect value for %s: a number from 0 to %.2f" % (name, _HOURLY_MAX))
    return round(n, 2)


def _decimal(name, v):
    try:
        return float(v)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for %s" % name)


def _val_text(v):
    if v is None:
        return None
    if isinstance(v, (dict, list)):
        return json.dumps(v)
    if isinstance(v, (dt.date, dt.datetime)):
        return timefmt.out(v)
    if isinstance(v, bool):
        return "1" if v else "0"
    return str(v)


def _metadata_changes(old, new):
    """[(target, old, new)] for a metadata change: one per extra field, named metadata_<field> as 2.x's changelog
    names it, holding that field's values. A field whose value held but whose definition changed (its type,
    its options) holds the definitions instead, and a change outside the extra fields is one row named metadata,
    so nothing that changed goes unrecorded. A document with no extra-fields object is one row, as the document."""
    before, after = old or {}, new or {}
    whole = [("metadata", _val_text(old), _val_text(new))]
    if not isinstance(before, dict) or not isinstance(after, dict):
        return whole
    a, b = before.get("extra_fields") or {}, after.get("extra_fields") or {}
    if not isinstance(a, dict) or not isinstance(b, dict):
        return whole
    out = []
    for name in sorted(set(a) | set(b)):
        fa, fb = a.get(name), b.get(name)
        if fa == fb:
            continue
        va, vb = (x.get("value") if isinstance(x, dict) else x for x in (fa, fb))
        if va == vb:
            va, vb = fa, fb
        out.append(("metadata_%s" % name, _val_text(va), _val_text(vb)))
    rest_a, rest_b = ({k: v for k, v in d.items() if k != "extra_fields"} for d in (before, after))
    if rest_a != rest_b:
        out.append(("metadata", _val_text(rest_a or None), _val_text(rest_b or None)))
    return out or whole


def apply_fields(tx, p, actor, kind, row, fields):
    """Apply validated fields to row (locked FOR UPDATE). One audit row per changed field."""
    changed = []
    booking = {}  # Compatibility API item fields
    for field, col, new in fields:
        if col in ("canread", "canwrite", "canbook"):
            base, lists = new
            right = {"canread": "r", "canwrite": "w", "canbook": "b"}[col]
            old_lists = {k: sorted(pid for (rt, kk, pid) in row["access"] if rt == right and kk == k) for k in "tug"}
            old_base = row[col + "_base"]
            if old_base == base and old_lists == lists:
                continue
            tx.run("UPDATE oap.records SET %s = :b WHERE rid = :rid" % ident(col + "_base", RECORD_COLUMNS), b=base,
                   rid=row["rid"])
            tx.run("DELETE FROM oap.record_access WHERE rid = :rid AND access_right = :rt", rid=row["rid"], rt=right)
            for k, ids in lists.items():
                for pid in ids:
                    tx.run("INSERT INTO oap.record_access (rid, access_right, principal, principal_id) "
                           "VALUES (:rid, :rt, :k, :pid)", rid=row["rid"], rt=right, k=k, pid=pid)
            old_t = json.dumps({"base": old_base, "teams": old_lists["t"], "users": old_lists["u"],
                                "teamgroups": old_lists["g"]})
            new_t = json.dumps({"base": base, "teams": lists["t"], "users": lists["u"], "teamgroups": lists["g"]})
            changed.append((field, old_t, new_t))
            continue
        # oap-vocabulary: begin compatibility-api - an item's scheduling and procurement fields, the Compatibility API's names, read and written through the Compatibility API (Charter 7.4, Article 8)
        if col.startswith("booking."):
            booking[col[8:]] = (field, new)
        # oap-vocabulary: end
            continue
        old = row.get(col)
        if old == new:
            continue
        if col == "body":
            _maybe_revision(tx, p, row, old, new)
            tx.run("UPDATE oap.records SET body = :v, body_text = :t WHERE rid = :rid",
                   v=new, t=body_text(new), rid=row["rid"])
        elif col in ("metadata", "canread_target", "canwrite_target"):
            if col == "metadata":                    # #103 R102 (3): formulas are a system administrator's
                from . import calculated, formulas, private_links
                new = private_links.keep_hidden(tx, p, old, new)     # #103 R117: never cleared by who can't see it
                calculated.check_states(new)                         # #9 R25: no number beside a state
                new = calculated.recalculate(tx, p, row, old, new)   # #103 R117: worked out from frozen copies
                if old == new:
                    continue
                formulas.on_change(tx, p, actor, kind, row, old, new,
                                   signed=(tx.val("SELECT signature_count FROM oap.records WHERE rid = :r",
                                                  r=row["rid"]) or 0) > 0)
            tx.run("UPDATE oap.records SET %s = CAST(:v AS jsonb) WHERE rid = :rid" % ident(col, RECORD_COLUMNS),
                   v=jsonb(new), rid=row["rid"])
            if col == "metadata":
                changed.extend(_metadata_changes(old, new))
                continue
        else:
            tx.run("UPDATE oap.records SET %s = :v WHERE rid = :rid" % ident(col, RECORD_COLUMNS), v=new,
                   rid=row["rid"])
        changed.append((field, _val_text(old), _val_text(new)))
    # oap-vocabulary: begin compatibility-api - an item's scheduling and procurement fields, the Compatibility API's names, read and written through the Compatibility API (Charter 7.4, Article 8)
    if booking:
        cur = tx.one("SELECT * FROM oap.resource_booking WHERE rid = :rid", rid=row["rid"]) or {}
        if not cur:
            tx.run("INSERT INTO oap.resource_booking (rid) VALUES (:rid)", rid=row["rid"])
        for col, (field, new) in booking.items():
            old = cur.get(col, _BOOKING_DEFAULTS[col])
            if old == new or (not isinstance(new, bool) and old is not None and float(old) == float(new)):
                continue
            tx.run("UPDATE oap.resource_booking SET %s = :v WHERE rid = :rid" % ident(col, BOOKING_COLUMNS), v=new,
    # oap-vocabulary: end
                   rid=row["rid"])
            changed.append((field, _val_text(old), _val_text(new)))
    for field, old, new in changed:
        audit.write(tx, actor, "record.update", kind_id=kind.id, record_id=row["id"], rid=row["rid"],
                    team_id=row["team_id"], target=field, old=old, new=new)
    if changed:
        touch(tx, p, row["rid"])
    return changed


def touch(tx, p, rid):
    """Changed now, by this person, and the search text worked out again: ONE update of the row.
    It was two, modified_at and then search_text, and every row version adds an entry to each of the
    records table's indexes, two of them full text."""
    tx.run("UPDATE oap.records r SET modified_at = now(), modified_by = :u, search_text = " + _SEARCH_TEXT
           + " WHERE r.rid = :rid", u=p.user_id, rid=rid)


def refresh_search(tx, rid):
    """search_text: title, plain body, extra-field values, tag names, custom id, elabid and identifier."""
    tx.run("UPDATE oap.records r SET search_text = " + _SEARCH_TEXT + " WHERE r.rid = :rid", rid=rid)


_SEARCH_TEXT = """concat_ws(' ', r.title, r.body_text,
            (SELECT string_agg(coalesce(e.value->>'value', ''), ' ')
               FROM jsonb_each(CASE WHEN jsonb_typeof(r.metadata->'extra_fields') = 'object'
                                    THEN r.metadata->'extra_fields' ELSE '{}'::jsonb END) e),
            (SELECT string_agg(tg.tag, ' ') FROM oap.record_tags rt JOIN oap.tags tg ON tg.id = rt.tag_id
              WHERE rt.rid = r.rid),
            -- lxnum-123: begin (a record's identifier is in its search text: Entry Numbering, held from a Platform release)
            r.custom_id::text, r.elabid,
            (SELECT ri.value FROM oap.record_identifiers ri WHERE ri.rid = r.rid AND ri.state = 'held'))
            -- lxnum-123: instead
            --> r.custom_id::text, r.elabid)
            -- lxnum-123: end
"""                     # ends on a new line: the marker lines above are SQL comments to the end of their line


def _maybe_revision(tx, p, row, old, new):
    """Store the NEW body as a revision the way 2.x does, so the
    newest revision is the text as it was last kept, not the text before it.

    * The first body a record is given by a change is always stored. A record that has a body but no
      revision yet (created with one, or brought over without any) has its old body stored first, so
      its first text is kept too; 2.x would keep only the new one.
    * After that, the new body is stored when its length differs from the newest revision's by at least
      min_delta_revisions characters, or when the record was last changed min_days_revisions days ago or
      more (2.x measures length only, so a same-length rewrite is not stored on its own).
    * An empty body is never stored."""
    if not new or old == new:
        return
    newest = tx.one("SELECT body FROM oap.revisions WHERE rid = :rid ORDER BY created_at DESC, id DESC LIMIT 1",
                    rid=row["rid"])
    if newest is None:
        if old:
            _store_revision(tx, p, row["rid"], old, row["body_format"])
        _store_revision(tx, p, row["rid"], new, row["body_format"])
        return
    kept = newest["body"] or ""
    if kept == new:
        return
    min_delta = int(_site(tx, "min_delta_revisions", "100") or 100)
    min_days = int(_site(tx, "min_days_revisions", "23") or 23)
    if abs(len(new) - len(kept)) >= min_delta or tx.val(
            "SELECT coalesce(now() - modified_at >= make_interval(days => :d), false) FROM oap.records WHERE rid = :rid",
            d=min_days, rid=row["rid"]):
        _store_revision(tx, p, row["rid"], new, row["body_format"])


def _store_revision(tx, p, rid, body, body_format):
    tx.run("INSERT INTO oap.revisions (rid, body, body_format, body_sha256, user_id) "
           "VALUES (:rid, :b, :f, :h, :u)", rid=rid, b=body, f=body_format,
           h=hashlib.sha256(body.encode("utf-8")).digest(), u=p.user_id)


# All a request made for a person may send to change a record, and to make one. These are allow-lists held where the work
# is done, so a route opened later cannot miss them: a name that is not here is refused whatever it is, and an action or
# field added later is closed to acting until someone adds it here.
ACTING_FIELDS = frozenset(("title", "date", "body", "category", "status", "rating", "metadata"))
ACTING_CREATE_FIELDS = ACTING_FIELDS | {"template", "team", "canwrite"}
ACTING_CREATE_TOP_BASE = 30


def _refuse_acting_change(body):
    """One refusal for all of it, made before the record is looked at, so it says nothing about the record."""
    if not ACTING_FIELDS.issuperset(body):
        raise errors.forbidden("A request made for a person can change only a record's title, date, body, category, status, rating and metadata.")


def _inside_the_team(tx, team_id, lists):
    """Whether a permission's lists name only this team, its active members and its groups. Anything else, and a name that
    does not exist, is simply not among them. An archived or deleted account can outlast its row in the team."""
    if set(lists["t"]) - {team_id}:
        return False
    members = tx.val("SELECT count(*) FROM oap.memberships m JOIN oap.users u ON u.id = m.user_id WHERE m.team_id = :t AND NOT m.is_archived "
                     "AND u.archived_at IS NULL AND u.deleted_at IS NULL AND m.user_id = ANY(CAST(:u AS int[]))", t=team_id, u=lists["u"])
    groups = tx.val("SELECT count(*) FROM oap.team_groups WHERE team_id = :t AND id = ANY(CAST(:g AS int[]))", t=team_id, g=lists["g"])
    return members == len(lists["u"]) and groups == len(lists["g"])


def _refuse_acting_create(tx, p, body):
    """One refusal for all of it, whatever was sent, made before anything the body names is looked at, so it says nothing
    about that either. A value it cannot read is refused like one it can, and so is an id no table can hold. This rules what
    the request sends: a template's target permissions and the person's defaults are not sent."""
    refused = errors.forbidden("A request made for a person cannot send that when making a record.")
    if not ACTING_CREATE_FIELDS.issuperset(body):
        raise refused
    if "canwrite" in body:
        try:
            base, lists = _perm(p, None, "canwrite", body["canwrite"])
        except (errors.OAPError, OverflowError):
            raise refused
        if base > ACTING_CREATE_TOP_BASE or not all(fits_a_table(i) for ids in lists.values() for i in ids):
            raise refused
        if p.only_team is not None and not _inside_the_team(tx, p.only_team, lists):
            raise refused


def job_record(tx, p, kind, rec_id):
    """The record a job may change, or the answer it gets. Outside the teams it serves a record does not exist. Inside them,
    a record it may not change is refused with the reason, so the application can list it."""
    row = fetch(tx, p, kind, rec_id, for_update=True)
    if row is None or engine.out_of_reach(p, row):
        raise errors.not_found()
    _check_can_write_key(p)
    if row["state"] == 3:
        raise errors.forbidden("This entry is deleted: it accepts only restore.")
    if not engine.job_reach(p, row):
        raise errors.forbidden("A job cannot change a record only its owner may write.")
    blocked = engine.write_block(p, row)
    if blocked:
        raise errors.OAPError(*blocked)
    return row


def _job_change(tx, p, actor, kind, rec_id, body):
    """A job changes a record's status and nothing else, and reads nothing through it. The refusal comes before the record is
    looked at, so it says nothing about the record."""
    if set(body) != {"status"}:
        raise errors.forbidden("A job can change only a record's status.")
    row = job_record(tx, p, kind, rec_id)
    apply_fields(tx, p, actor, kind, row, validate_fields(tx, p, kind, row, body))
    return {"id": rec_id}


def patch(tx, p, actor, kind, rec_id, body, base_url):
    """Change fields, or perform one action. Answers the full record."""
    if not isinstance(body, dict):
        raise errors.bad("The request body must be a JSON object")
    if p.job:
        return _job_change(tx, p, actor, kind, rec_id, body)
    if p.acting:
        _refuse_acting_change(body)
    action = body.get("action")
    if action is not None:
        return _action(tx, p, actor, kind, rec_id, str(action), body, base_url)
    if not body:
        raise errors.bad("Nothing to change")
    row = _writable(tx, p, kind, rec_id)
    fields = validate_fields(tx, p, kind, row, body)
    apply_fields(tx, p, actor, kind, row, fields)
    if p.user_id:     # #103 R96 (2): saved, so the person's own draft of it is no longer needed (records/drafts.py)
        tx.run("DELETE FROM oap.drafts WHERE user_id = :u AND rid = :rid", u=p.user_id, rid=row["rid"])
    if p.acting:
        return {"id": rec_id}       # every read of a record is closed to acting, so a change must not become one
    return read(tx, p, kind, rec_id, base_url)


def _action(tx, p, actor, kind, rec_id, action, body, base_url):
    if action == "lock":
        row = fetch(tx, p, kind, rec_id, for_update=True)
        engine.readable_or_raise(p, row, errors)
        _check_can_write_key(p)
        if row["state"] == 3:
            raise errors.forbidden("This entry is deleted: it accepts only restore.")
        if row["locked"]:
            if engine.write_block(p, row, unlocking=True):
                raise errors.forbidden("Only the person who locked it, its owner or a team admin can unlock it.")
            tx.run("UPDATE oap.records SET locked = false, locked_by = NULL, locked_at = NULL WHERE rid = :rid",
                   rid=row["rid"])
            audit.write(tx, actor, "record.lock", kind_id=kind.id, record_id=row["id"], rid=row["rid"],
                        team_id=row["team_id"], target="locked", old="1", new="0")
        else:
            if not engine.check(p, row, engine.WRITE):
                raise errors.forbidden()
            tx.run("UPDATE oap.records SET locked = true, locked_by = :u, locked_at = now() WHERE rid = :rid",
                   u=p.user_id, rid=row["rid"])
            audit.write(tx, actor, "record.lock", kind_id=kind.id, record_id=row["id"], rid=row["rid"],
                        team_id=row["team_id"], target="locked", old="0", new="1")
        touch(tx, p, row["rid"])
        return read(tx, p, kind, rec_id, base_url)

    if action == "pin":
        row = fetch(tx, p, kind, rec_id)
        engine.readable_or_raise(p, row, errors)
        if row["is_pinned"]:
            tx.run("DELETE FROM oap.pins WHERE user_id = :u AND rid = :rid", u=p.user_id, rid=row["rid"])
        else:
            tx.run("INSERT INTO oap.pins (user_id, rid) SELECT :u, :rid WHERE NOT EXISTS "
                   "(SELECT 1 FROM oap.pins WHERE user_id = :u AND rid = :rid)",
                   u=p.user_id, rid=row["rid"])
        return read(tx, p, kind, rec_id, base_url)

    if action == "updatemetadatafield":
        row = _writable(tx, p, kind, rec_id)
        values = {k: v for k, v in body.items() if k != "action"}
        if not values:
            raise errors.bad("updatemetadatafield needs at least one field")
        meta = json.loads(json.dumps(row["metadata"])) if row["metadata"] else {}
        ef = meta.setdefault("extra_fields", {})
        if not isinstance(ef, dict):
            raise errors.bad("This record's extra fields are not an object")
        for name, value in values.items():
            f = ef.get(name)
            if not isinstance(f, dict):
                f = {"type": "text"}          # a field the record lacks is added (2.x drops the value)
                ef[name] = f
            f["value"] = value
        apply_fields(tx, p, actor, kind, row, [("metadata", "metadata", meta)])
        return read(tx, p, kind, rec_id, base_url)

    if action in ("archive", "unarchive"):
        row = _writable(tx, p, kind, rec_id)
        new_state = 2 if action == "archive" else 1
        if row["state"] != new_state:
            tx.run("UPDATE oap.records SET state = :s WHERE rid = :rid", s=new_state, rid=row["rid"])
            audit.write(tx, actor, "record.update", kind_id=kind.id, record_id=row["id"], rid=row["rid"],
                        team_id=row["team_id"], target="state", old=row["state"], new=new_state)
            touch(tx, p, row["rid"])
        return read(tx, p, kind, rec_id, base_url)

    if action == "destroy":
        delete(tx, p, actor, kind, rec_id)
        return read(tx, p, kind, rec_id, base_url)

    if action == "restore":
        row = _writable(tx, p, kind, rec_id, allow_deleted=True)
        if row["state"] == 3:
            tx.run("UPDATE oap.records SET state = 1 WHERE rid = :rid", rid=row["rid"])
            audit.write(tx, actor, "record.restore", kind_id=kind.id, record_id=row["id"], rid=row["rid"],
                        team_id=row["team_id"], target="state", old=3, new=1)
            touch(tx, p, row["rid"])
        return read(tx, p, kind, rec_id, base_url)

    if action == "updateowner":
        try:
            new_owner = int(body.get("userid"))
        except (TypeError, ValueError):
            raise errors.bad("updateowner needs userid")
        leaver = _leavers_record(tx, p, kind, rec_id, body)
        if leaver is not None:
            return _reassign_leavers_record(tx, p, actor, kind, leaver, new_owner)
        row = _writable(tx, p, kind, rec_id)
        team = body.get("team")
        team = int(team) if team not in (None, "") else row["team_id"]
        if row["owner_id"] != p.user_id and row["team_id"] not in p.admin_teams:
            raise errors.forbidden("Only the owner or a team admin can change the owner.")
        if team != row["team_id"] and team not in p.admin_teams and not p.is_sysadmin:
            raise errors.forbidden("Moving a record to another team needs admin rights there.")
        member = tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t AND NOT is_archived",
                        u=new_owner, t=team)
        if not member:
            raise errors.bad("The new owner is not a member of that team.")
        changes = []
        if new_owner != row["owner_id"]:
            changes.append(("userid", "owner_id", row["owner_id"], new_owner))
        if team != row["team_id"]:
            changes.append(("team", "team_id", row["team_id"], team))
        for target, col, old, new in changes:
            tx.run("UPDATE oap.records SET %s = :v WHERE rid = :rid" % ident(col, RECORD_COLUMNS), v=new,
                   rid=row["rid"])
            audit.write(tx, actor, "record.update", kind_id=kind.id, record_id=row["id"], rid=row["rid"],
                        team_id=row["team_id"], target=target, old=old, new=new)
        if changes:
            touch(tx, p, row["rid"])
        return read(tx, p, kind, rec_id, base_url)

    if action in ("forcelock", "forceunlock"):
        # An admin of the record's team sets the lock either way whoever holds it; anyone else is refused, a sysadmin who
        # is not that team's admin included. Not a toggle, so a repeat changes nothing.
        row = fetch(tx, p, kind, rec_id, for_update=True)
        engine.readable_or_raise(p, row, errors)
        _check_can_write_key(p)
        if row["team_id"] not in p.admin_teams:
            raise errors.forbidden("Only an admin of the record's team can force a lock.")
        want = action == "forcelock"
        if bool(row["locked"]) != want:
            if want:
                tx.run("UPDATE oap.records SET locked = true, locked_by = :u, locked_at = now() WHERE rid = :rid",
                       u=p.user_id, rid=row["rid"])
            else:
                tx.run("UPDATE oap.records SET locked = false, locked_by = NULL, locked_at = NULL WHERE rid = :rid",
                       rid=row["rid"])
            audit.write(tx, actor, "record.lock", kind_id=kind.id, record_id=row["id"], rid=row["rid"],
                        team_id=row["team_id"], target="locked", old="1" if row["locked"] else "0",
                        new="1" if want else "0", detail={"forced": True})
            touch(tx, p, row["rid"])
        return read(tx, p, kind, rec_id, base_url)

    if action == "setnextcustomid":
        # The next custom id is one more than the highest in use among records of
        # the same kind, team and category (1 when none); a record without a category is refused.
        row = _writable(tx, p, kind, rec_id)
        identifiers.refuse_typed(tx, row["team_id"])   # lxnum-123
        if row["category_id"] is None:
            raise errors.bad("setnextcustomid needs the record to have a category")
        nxt = tx.val("SELECT coalesce(max(custom_id), 0) + 1 FROM oap.records WHERE kind_id = :k AND team_id = :t "
                     "AND category_id = :c AND rid <> :rid", k=kind.id, t=row["team_id"], c=row["category_id"],
                     rid=row["rid"])
        apply_fields(tx, p, actor, kind, row, [("custom_id", "custom_id", nxt)])
        return read(tx, p, kind, rec_id, base_url)

    if action in ("sign", "timestamp"):
        # Served by oap/signing/service.py (it needs the file store and, for timestamps, a call to the
        # authority outside the transaction); the router sends them there.
        raise errors.bad("Invalid action: %s" % action)
    raise errors.bad("Invalid action: %s" % action)


# ------------------------------------------------------------------- a leaver's records (#103 R36, H-06)
def _is_member(tx, user, team):
    return bool(tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t AND NOT is_archived",
                       u=user, t=team))


def _leavers_record(tx, p, kind, rec_id, body):
    """The record, locked for update, when this is a team administrator reassigning a record whose owner has left the
    record's team (John Jones, 2026-12-07, H-06); else None, and updateowner follows its ordinary rule. Since access ends
    with team membership (R36's owner rule), a record only its owner could read (base 10) would otherwise be reachable by
    nobody but a named share. The way it opens is narrow: the caller administers the record's team and is a current
    member of it, the key may write, the owner has no current membership in that team, and the record stays in its
    team. A record whose owner is still a member never takes this way, and nobody else ever does. A locked record takes it
    and stays locked; a deleted one does not."""
    if not p.admin_teams:
        return None
    row = fetch(tx, p, kind, rec_id, for_update=True)
    if row is None or row["team_id"] not in p.admin_teams or row["team_id"] not in p.member_teams:
        return None
    if _is_member(tx, row["owner_id"], row["team_id"]):
        return None
    team = body.get("team")
    if team not in (None, "") and int(team) != row["team_id"]:
        raise errors.forbidden("A leaver's record is reassigned within its own team only.")
    _check_can_write_key(p)
    if row["state"] == 3:
        raise errors.forbidden("This entry is deleted: it accepts only restore.")
    # A LOCKED record is reassigned too (step 5.2, H-06 edge): the lock stays as it is. Only its leaver-owner could read it, so
    # its administrator can neither read it nor unlock it (forceunlock needs a read); the change is of its owner alone, a
    # metadata change that touches none of its contents, signatures or lock, and it is recorded like any other.
    return row


def _reassign_leavers_record(tx, p, actor, kind, row, new_owner):
    """Give a leaver's record to a current member of its team, recorded as who did it, from whom, to whom and which
    record. The answer names the record, its team and its new owner only, never its contents: the administrator who
    reassigned it may still have no right to read it."""
    team = row["team_id"]
    if not _is_member(tx, new_owner, team):
        raise errors.bad("The new owner is not a member of that team.")
    if new_owner != row["owner_id"]:
        tx.run("UPDATE oap.records SET owner_id = :v WHERE rid = :rid", v=new_owner, rid=row["rid"])
        audit.write(tx, actor, "record.update", kind_id=kind.id, record_id=row["id"], rid=row["rid"], team_id=team,
                    target="userid", old=row["owner_id"], new=new_owner,
                    detail={"reassigned": "owner left the team", "by": p.user_id, "from_user": row["owner_id"],
                            "to_user": new_owner, "record": {"kind": kind.code, "id": row["id"], "rid": row["rid"]}})
        touch(tx, p, row["rid"])
    return {"id": row["id"], "team": team, "userid": new_owner, "reassigned": True}


# -------------------------------------------------------------------------------------- creating
def _new_id(tx, kind):
    # One creator of a kind at a time (found 2026-11-12): the id is the sequence moved past the highest id held, and two
    # transactions doing that together could set the sequence back under an id the other had just taken, so one of them
    # failed with a duplicate id (a 500).
    #
    # HELD FOR THE ALLOCATION ONLY. The lock was held until the creating
    # transaction ended, so every create of a kind on the site waited for the whole of the one before it (its tags, extra
    # fields, search text and audit rows). It is needed only around the three statements below: under it the sequence
    # only ever moves forward (setval goes to a value above the one just drawn), so an id drawn after it is above every
    # id drawn before it, committed or not. A session lock, released here; if anything fails while it is held, the
    # connection is never used again (out_of_step), and closing it releases the lock.
    tx.run("SELECT pg_advisory_lock(:a, :b)", a=0x0A0D1D, b=int(kind.id))
    try:
        floor = tx.val("SELECT local_id_floor FROM oap.sync_settings WHERE id = 1 AND enabled AND direction = 'A'")
        v = tx.val("SELECT nextval(CAST(:s AS regclass))", s=kind.sequence)
        top = tx.val("SELECT coalesce(max(id), 0) FROM oap.records WHERE kind_id = :k", k=kind.id)
        if floor and v < floor:
            v = floor
        if v <= top:
            v = top + 1
        tx.val("SELECT setval(CAST(:s AS regclass), :v)", s=kind.sequence, v=v)
        tx.run("SELECT pg_advisory_unlock(:a, :b)", a=0x0A0D1D, b=int(kind.id))
    except BaseException:
        tx.out_of_step = True
        raise
    return v


def new_elabid():
    return "%s-%s" % (timefmt.today().strftime("%Y%m%d"), secrets.token_hex(20))


def _team_flags(tx, team_id):
    return tx.one("SELECT * FROM oap.teams WHERE id = :t", t=team_id)


def create(tx, p, actor, kind, body):
    """Create a record. Returns the new public id."""
    if not isinstance(body, dict):
        raise errors.bad("The request body must be a JSON object")
    if p.acting:
        _refuse_acting_create(tx, p, body)
    _check_can_write_key(p)
    team_id = p.team_id
    if body.get("team") not in (None, ""):
        t = _int_strict("team", body["team"])
        if t != team_id:
            if t not in p.admin_teams:                        # 2.x ignores team; LabLynx OAP honors it for that team's admins
                raise errors.forbidden("Creating in another team needs admin rights there.")
            team_id = t
    if team_id not in p.member_teams:
        raise errors.forbidden("You are not a member of that team.")
    team = _team_flags(tx, team_id)
    setting = K.CREATE_SETTING[kind.code]
    if not team[setting] and team_id not in p.admin_teams:
        raise errors.forbidden("Only team admins can create %s in this team." % kind.code.replace("_", " "))

    template = None
    if body.get("template") not in (None, "", 0, "0", -1, "-1"):
        if kind.is_template:
            raise errors.bad("Invalid update target: template")
        tkind = K.get(kind.template_kind)
        tid = _int_strict("template", body["template"])
        trow = fetch(tx, p, tkind, tid)
        if trow is None or trow["state"] == 3 or not engine.check(p, trow, engine.READ):
            raise errors.bad("Incorrect value for template: no such template")
        template = (tkind, trow)
    elif not kind.is_template:
        # oap-vocabulary: begin record-kind - compares the stored kind code, which waits on Charter 7.3
        force = team["force_exp_tpl"] if kind.code == "experiments" else team["force_res_tpl"]
        # oap-vocabulary: end
        if force:
            raise errors.bad("A template is required in this team.")

    u = tx.one("SELECT default_read_base, default_write_base, default_read, default_write, prefs FROM oap.users "
               "WHERE id = :u", u=p.user_id)
    read_base, write_base = u["default_read_base"], u["default_write_base"]
    # The body's format, as 2.x sets it: the template's own, or else the person's default editor
    # (use_markdown: Markdown, content type 2; otherwise HTML, 1). A content_type in the request still wins below.
    body_format = 2 if str((u["prefs"] or {}).get("use_markdown") or 0) in ("1", "true", "True") else 1
    read_lists = _lists_from(u["default_read"])
    write_lists = _lists_from(u["default_write"])
    fixed = {"canread_is_immutable": False, "canwrite_is_immutable": False}       # a template's flags carry
    category = status = None
    tpl_body = None
    meta = None
    if template:
        tkind, trow = template
        full_t = fetch(tx, p, tkind, trow["id"], full=True)
        tpl_body = full_t["body"]
        meta = full_t["metadata"]
        body_format = trow["body_format"] or body_format
        category, status = trow["category_id"], trow["status_id"]
        if trow["canread_target"]:
            read_base = trow["canread_target"].get("base", read_base)
            read_lists = _lists_from(trow["canread_target"])
        if trow["canwrite_target"]:
            write_base = trow["canwrite_target"].get("base", write_base)
            write_lists = _lists_from(trow["canwrite_target"])
        fixed = {name: bool(trow[name]) for name in fixed}
    else:
        category = tx.val("SELECT id FROM oap.categories WHERE team_id = :t AND lookup_group = :g AND is_default "
                          "AND state = 1", t=team_id, g=kind.lookup_group)
        status = tx.val("SELECT id FROM oap.statuses WHERE team_id = :t AND lookup_group = :g AND is_default "
                        "AND state = 1", t=team_id, g=kind.lookup_group)

    # lxnum-123: begin (Entry Numbering, held from a Platform release)
    # Links made with the record, and the record it is created under (records/identifiers.py): read and checked before
    # anything is written, so the identifier the record's rule gives can name them in the same transaction.
    links, parent = _create_links(tx, p, body)
    fields_in = {k: v for k, v in body.items() if k not in ("template", "team", "tags", "links", "identifier_parent")}
    # lxnum-123: instead
    #> fields_in = {k: v for k, v in body.items() if k not in ("template", "team", "tags")}
    # lxnum-123: end
    read_base, write_base = narrowest_allowed(tx, read_base), narrowest_allowed(tx, write_base)
    stub = {"team_id": team_id, "access": [], **fixed}      # so the create body is held to the flags it just took
    fields = validate_fields(tx, p, kind, stub, fields_in)      # all checked before anything is written
    vals = {"title": "Untitled", "date": None if kind.is_template else timefmt.today(), "body": tpl_body,
            "category_id": category, "status_id": status, "metadata": meta}
    extra = []
    for field, col, new in fields:
        if col in ("title", "date", "body", "category_id", "status_id", "metadata"):
            vals[col] = new
        elif col == "canread":
            read_base, read_lists = new
        elif col == "canwrite":
            write_base, write_lists = new
        else:
            extra.append((field, col, new))
    tags = body.get("tags") or []
    if isinstance(tags, str):
        tags = [t for t in tags.split(",") if t.strip()]
    if not isinstance(tags, list):
        raise errors.bad("Incorrect value for tags: a list of tag names")

    from . import formulas                          # #103 R102 (3): a new record's formulas
    formulas.on_create(p, vals["metadata"], template_metadata=meta if template else None)
    from . import calculated
    calculated.check_states(vals["metadata"])          # #9 R25: no number beside a state
    rec_id = _new_id(tx, kind)
    rid = tx.val("""
        INSERT INTO oap.records (kind_id, id, elabid, team_id, owner_id, title, date, body, body_text, body_format,
                                 category_id, status_id, metadata, canread_base, canwrite_base, canbook_base,
                                 canread_is_immutable, canwrite_is_immutable, created_by, modified_by,
                                 created_from_kind, created_from_id)
        VALUES (:k, :id, :elabid, :team, :owner, :title, :date, :body, :btext, :bf, :cat, :st, CAST(:meta AS jsonb),
                :rb, :wb, :bb, :ri, :wi, :owner, :owner, :fk, :fid)
        RETURNING rid""",
        k=kind.id, id=rec_id, elabid=new_elabid(), team=team_id, owner=p.user_id, title=vals["title"],
        date=vals["date"], body=vals["body"], btext=body_text(vals["body"]), bf=body_format, cat=vals["category_id"],
        st=vals["status_id"], meta=jsonb(vals["metadata"]), rb=read_base, wb=write_base,
        bb=30 if kind.code in ("items", "items_types") else None,
        ri=fixed["canread_is_immutable"], wi=fixed["canwrite_is_immutable"],
        fk=template[0].id if template else None, fid=template[1]["id"] if template else None)
    for right, lists in (("r", read_lists), ("w", write_lists)):
        for k, ids in lists.items():
            for pid in ids:
                tx.run("INSERT INTO oap.record_access (rid, access_right, principal, principal_id) "
                       "VALUES (:rid, :rt, :k, :pid) ON CONFLICT DO NOTHING", rid=rid, rt=right, k=k, pid=pid)
    audit.write(tx, actor, "record.create", kind_id=kind.id, record_id=rec_id, rid=rid, team_id=team_id,
                target="created", new="%s was created" % kind.singular,
                detail={name: True for name, on in fixed.items() if on} or None)

    from . import subs
    if template:
        tkind, trow = template
        subs.copy_children(tx, trow["rid"], rid, tags=True, steps=True, links=True, only_team=p.only_team)
    for t in tags:
        subs.attach_tag(tx, p, actor, kind, {"rid": rid, "id": rec_id, "team_id": team_id}, str(t))
    # lxnum-123: begin (links made with the record, and its identifier: Entry Numbering, held from a Platform release)
    for (lcode, lrid, lid) in links:
        if tx.run("INSERT INTO oap.record_links (from_rid, to_rid, created_by) VALUES (:f, :t, :u) ON CONFLICT DO NOTHING",
                  f=rid, t=lrid, u=p.user_id):
            audit.write(tx, actor, "link.add", kind_id=kind.id, record_id=rec_id, rid=rid, team_id=team_id,
                        target=lcode + "_links", new=str(lid))
    identifiers.give(tx, p, actor, kind, rid, rec_id, team_id, links=[x[1] for x in links],
                     parent_rid=parent[1] if parent else None)
    # lxnum-123: end
    if extra:
        row = fetch(tx, p, kind, rec_id, for_update=True)
        apply_fields(tx, p, actor, kind, row, extra)
    refresh_search(tx, rid)
    return rec_id


# lxnum-123: begin (create's links and identifier_parent: Entry Numbering, held from a Platform release)
def _create_links(tx, p, body):
    """create's `links` ([{kind, id}], kinds by the platform's own names) and `identifier_parent` ({kind, id}): the record
    the new one is created under, which is linked as well. Each must be a live record the caller can read."""
    want = body.get("links") or []
    parent = body.get("identifier_parent")
    if not isinstance(want, list) or len(want) > 50:
        raise errors.bad("Incorrect value for links: a list of up to 50 {kind, id}")
    if parent not in (None, ""):
        if not isinstance(parent, dict):
            raise errors.bad("Incorrect value for identifier_parent: {kind, id}")
        want = [parent] + [w for w in want if w != parent]
    out = []
    for i, w in enumerate(want):
        if not isinstance(w, dict) or w.get("kind") not in ("entries", "items"):
            raise errors.bad("Incorrect value for links: each is {kind: entries or items, id}")
        lk = K.own(w["kind"])
        lid = _int_strict("id", w.get("id"))
        row = fetch(tx, p, lk, lid, full=False)
        if row is None or row["state"] == 3 or engine.out_of_reach(p, row) or not engine.check(p, row, engine.READ):
            raise errors.bad("Incorrect value for links: no %s %d you can read" % (lk.singular.lower(), lid))
        out.append((lk.code, row["rid"], lid))
    return out, (out[0] if parent not in (None, "") else None)
# lxnum-123: end


def _lists_from(obj):
    obj = obj or {}
    out = {}
    for key, k in (("teams", "t"), ("users", "u"), ("teamgroups", "g")):
        try:
            out[k] = sorted({int(x) for x in (obj.get(key) or [])})
        except (TypeError, ValueError):
            out[k] = []
    return out


def duplicate(tx, p, actor, kind, rec_id, body):
    """Duplicate, as 2.x does: title + ' I', tags, body, links and steps copied, dated today; files only with copyFiles."""
    if not isinstance(body, dict) or body.get("action") != "duplicate":
        raise errors.bad("Invalid action")
    _check_can_write_key(p)
    src = fetch(tx, p, kind, rec_id, full=True)
    engine.readable_or_raise(p, src, errors)
    if p.team_id not in p.member_teams:
        raise errors.forbidden()
    # A copy is a new record, so the team's creation rules apply to it as they do in create() (security code review of
    # the 0.3.0 test copy, round 2, F-010): who may create this kind in the team, the team's forced template (a copy
    # meets it only when its source was itself made from a template), and the site's allowed permission bases.
    team = _team_flags(tx, p.team_id)
    if not team[K.CREATE_SETTING[kind.code]] and p.team_id not in p.admin_teams:
        raise errors.forbidden("Only team admins can create %s in this team." % kind.code.replace("_", " "))
    if not kind.is_template:
        # oap-vocabulary: begin record-kind - compares the stored kind code, which waits on Charter 7.3
        force = team["force_exp_tpl"] if kind.code == "experiments" else team["force_res_tpl"]
        # oap-vocabulary: end
        from_kind = K.BY_ID.get(src["created_from_kind"]) if src.get("created_from_kind") is not None else None
        if force and not (from_kind is not None and from_kind.is_template):
            raise errors.bad("A template is required in this team.")
    for name in ("canread", "canwrite", "canbook"):
        if src.get(name + "_base") in BASE_SETTINGS:
            _base_allowed(tx, name, src[name + "_base"])
    copy_files = body.get("copyFiles") in (True, 1, "1", "true")
    new_id = _new_id(tx, kind)
    rid = tx.val("""
        INSERT INTO oap.records (kind_id, id, elabid, team_id, owner_id, title, date, body, body_text, body_format,
               category_id, status_id, metadata, canread_base, canwrite_base, canbook_base, canread_is_immutable,
               canwrite_is_immutable, color, hide_main_text, created_by, modified_by, created_from_kind, created_from_id)
        SELECT kind_id, :nid, :elabid, :team, :owner, title || ' I', CASE WHEN date IS NULL THEN NULL ELSE CAST(:today AS date) END,
               body, body_text, body_format, category_id, status_id, metadata, canread_base, canwrite_base,
               canbook_base, canread_is_immutable, canwrite_is_immutable, color, hide_main_text, :owner, :owner, kind_id, id
          FROM oap.records WHERE rid = :src RETURNING rid""",
        nid=new_id, elabid=new_elabid(), team=p.team_id, owner=p.user_id, today=timefmt.today(), src=src["rid"])
    tx.run("INSERT INTO oap.record_access (rid, access_right, principal, principal_id) "
           "SELECT :rid, access_right, principal, principal_id FROM oap.record_access WHERE rid = :src",
           rid=rid, src=src["rid"])
    from . import subs
    subs.copy_children(tx, src["rid"], rid, tags=True, steps=True, links=True)
    audit.write(tx, actor, "record.create", kind_id=kind.id, record_id=new_id, rid=rid, team_id=p.team_id,
                target="created", new="%s was created" % kind.singular,
                detail={"duplicate_of": {"kind": kind.code, "id": rec_id},
                        **{name: True for name in ("canread_is_immutable", "canwrite_is_immutable") if src[name]}})
    # lxnum-123: begin (a copy takes a new identifier from its team's rule, never the original's: Entry Numbering, held from a Platform release)
    identifiers.give(tx, p, actor, kind, rid, new_id, p.team_id,
                     links=[r["to_rid"] for r in tx.all("SELECT to_rid FROM oap.record_links WHERE from_rid = :r", r=rid)])
    # lxnum-123: end
    if copy_files:
        # Files only with copyFiles, as in 2.x. The copy points at the same stored bytes (stored once per SHA-256).
        from ..files import uploads as U
        for up in tx.all("SELECT real_name, comment, mime, size, sha256 FROM oap.uploads WHERE rid = :s AND state = 1 "
                         "ORDER BY id", s=src["rid"]):
            uid = tx.val("INSERT INTO oap.uploads (rid, real_name, storage_name, comment, user_id, mime, size, sha256) "
                         "VALUES (:rid, :rn, :sn, :c, :u, :m, :n, :s) RETURNING id", rid=rid, rn=up["real_name"],
                         sn=U.storage_name_for(up["real_name"]), c=up["comment"], u=p.user_id, m=up["mime"],
                         n=up["size"], s=up["sha256"])
            audit.write(tx, actor, "upload.add", kind_id=kind.id, record_id=new_id, rid=rid, team_id=p.team_id,
                        target="uploads", new=up["real_name"], detail={"upload_id": uid, "copied": True})
    refresh_search(tx, rid)
    return new_id


def delete(tx, p, actor, kind, rec_id):
    """Soft delete (state 3). Deleting a deleted record answers 204, so a repeat is harmless."""
    row = fetch(tx, p, kind, rec_id, for_update=True)
    engine.readable_or_raise(p, row, errors)
    _check_can_write_key(p)
    if row["state"] == 3:
        if not engine.check(p, dict(row, state=1), engine.WRITE):
            raise errors.forbidden()
        return
    if not engine.check(p, row, engine.WRITE):
        raise errors.forbidden()
    blocked = engine.write_block(p, row)
    if blocked:
        raise errors.OAPError(*blocked)
    tx.run("UPDATE oap.records SET state = 3 WHERE rid = :rid", rid=row["rid"])
    audit.write(tx, actor, "record.delete", kind_id=kind.id, record_id=row["id"], rid=row["rid"],
                team_id=row["team_id"], target="state", old=row["state"], new=3)
    touch(tx, p, row["rid"])
