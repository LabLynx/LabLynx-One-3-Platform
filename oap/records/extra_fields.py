# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""One answer for the extra fields of an area: the live records the caller may read, summed field by field.

The Queries and What's Due screens need every field name of an area, its types, groups, teams and the values people
use. Reading that record by record took about 70 calls and a minute, so this reads it once, as one set: the database
unpacks every record's fields, groups them, and hands back one row of text. It keeps no sample and no count of its own.

The read is one statement with two halves. The first half always runs and is cheap: a stamp, a hash over the identity
and row version of everything the answer depends on (this area's records, the teams, and the named permissions unless
the caller reads everything). The second half is the expensive one, and the database only runs it when the stamp
differs from the one the last answer was built on. Both come from one snapshot, so an answer handed back unchanged is
exactly the answer a fresh read would have built at that moment: any write to a record, any change of a permission and
any new or removed record changes the stamp. There is no time limit on an answer and no way for one to go stale.

Answers are kept per caller's reach: the area, the team asked for and every value the permission filter uses, so two
callers share an answer only when the filter is the same text with the same values. Only one read of an answer runs at
a time in a worker, so a burst of callers after a change costs one build and not one each.

Building takes about a second on the demo data, so a worker builds the answers for a caller who reads everything as it
starts: that is LabLynx.One's site-scope key, whose first opening of Queries after a restart would otherwise pay for it.
These are answers like any other and are checked by the same stamp on every read.
"""
import collections
import html
import json
import logging
import threading

from ..auth import principal
from ..db import read_json, sql_fragment
from ..perms import engine
from . import kinds as K

TOP = 500
KEEP = 16              # answers kept in a worker: each is a few MB at most
_SPOT = 1048576        # order is held as one number while it is grouped: group * _SPOT + place, a million for no group


@sql_fragment
def _number(field_sql):
    """A field's number, whichever way the record wrote it, or NULL. Text that is no number, or a number too long for a
    float, must not stop the read. A float and not a numeric because this runs for every field of every record."""
    v = "e.value->>'%s'" % field_sql
    return ("CASE WHEN length(%s) > 300 THEN NULL ELSE CASE jsonb_typeof(e.value->'%s') WHEN 'number' THEN CAST(%s AS float8) WHEN 'string' "
            "THEN CASE WHEN pg_input_is_valid(%s, 'float8') THEN CAST(%s AS float8) END END END" % (v, field_sql, v, v, v))


_ROWS = """
SELECT json_build_array(array_agg(name), array_agg(team_id), array_agg(kind), array_agg(grp), array_agg(vtype), array_agg(val),
                        array_agg(opts), array_agg(n), array_agg(first_id), array_agg(spot))
  FROM (SELECT f.name, d.team_id, f.kind, d.groups->>f.gid AS grp, f.vtype, f.val, f.opts, count(*) AS n, min(d.id) AS first_id,
               min(CAST(trunc(least(greatest(coalesce(f.g, 1000000), CAST(-1e12 AS float8)), CAST(1e12 AS float8))) AS bigint) * 1048576 + f.at) AS spot
          FROM (SELECT r.id, r.team_id, r.metadata->'extra_fields' AS fields,
                       (SELECT jsonb_object_agg(q->>'id', q->>'name') FILTER (WHERE q->>'id' IS NOT NULL)
                          FROM jsonb_array_elements(
                               CASE WHEN jsonb_typeof(r.metadata#>'{{lablynx,extra_fields_groups}}') = 'array'
                                    THEN r.metadata#>'{{lablynx,extra_fields_groups}}' END) q) AS groups
                  FROM oap.records r
                 WHERE r.kind_id = :k AND r.state = 1 AND r.metadata IS NOT NULL AND {reach} {team}
                OFFSET 0) d
         CROSS JOIN LATERAL (
               SELECT x.*, row_number() OVER (ORDER BY coalesce(x.g, CAST(1e9 AS float8)), coalesce(x.p, x.ord - 1), x.ord) - 1 AS at
                 FROM (SELECT e.key AS name, e.ord, coalesce(nullif(e.value->>'type', ''), 'text') AS kind,
                              e.value->>'group_id' AS gid, {group_number} AS g, {position} AS p,
                              jsonb_typeof(e.value->'value') AS vtype, e.value->>'value' AS val,
                              CASE WHEN jsonb_typeof(e.value->'options') = 'array' THEN e.value->>'options' END AS opts
                         FROM jsonb_each(CASE WHEN jsonb_typeof(d.fields) = 'object' THEN d.fields END)
                              WITH ORDINALITY e(key, value, ord)
                       OFFSET 0) x) f
         GROUP BY 1, 2, 3, 4, 5, 6, 7) s
"""


@sql_fragment
def _version(table_sql, key_sql, where_sql=""):
    """Every row's own hash folded together, so the order of the rows does not matter. Each hash is seeded by the row's
    own id, so two rows moving to one transaction together still show."""
    return ("(SELECT concat(count(*), '.', bit_xor(hashint8extended(v.%s, CAST(CAST(v.xmin AS text) AS bigint)))) FROM %s v %s)"
            % (key_sql, table_sql, where_sql))


@sql_fragment
def _statement(reach_sql, named, team):
    stamp = [_version("oap.records", "rid", "WHERE v.kind_id = :k"), _version("oap.teams", "id")]
    if named:
        stamp.append("(SELECT concat(count(*), '.', bit_xor(hashtextextended(concat(v.rid, '.', v.access_right, '.', v.principal, '.', v.principal_id), 0))) "
                     "FROM oap.record_access v)")
    rows = _ROWS.format(reach=reach_sql, team="AND r.team_id = :team" if team else "",
                        group_number=_number("group_id"), position=_number("position"))
    return ("SELECT st.stamp, CASE WHEN st.stamp = CAST(:known AS text) THEN NULL ELSE CAST((%s) AS text) END AS rows, "
            "CASE WHEN st.stamp = CAST(:known AS text) THEN NULL ELSE "
            "CAST((SELECT json_object_agg(t.id, t.name) FROM oap.teams t) AS text) END AS team_names, "
            "CASE WHEN st.stamp = CAST(:known AS text) THEN NULL ELSE "
            "CAST((SELECT json_agg(r.id ORDER BY r.id) FROM oap.records r WHERE r.kind_id = :k AND r.state = 1 "
            "AND jsonb_typeof(r.metadata->'extra_fields') = 'object' AND r.metadata->'extra_fields' <> '{}'::jsonb AND %s %s) "
            "AS text) END AS record_ids "
            "FROM (SELECT concat_ws('/', %s) AS stamp OFFSET 0) st"
            % (rows, reach_sql, "AND r.team_id = :team" if team else "", ", ".join(stamp)))


def _clean(value):
    """One value as a person reads it, or None. The earlier product holds extra fields HTML-escaped, so a record that reads
    "<2.0 mg/L" may be held as "&lt;2.0 mg/L": unescaped once, never twice, and trimmed of every kind of space."""
    if value is None:
        return None
    return html.unescape(str(value)).strip() or None


def _text(vtype, val):
    """A value as a person reads it, or None when it shows nothing. LabLynx.One's own rule for a text cell, so a pick-list
    reads the same on either position: a list shows as its non-blank members joined by a comma and a space, and anything
    else that is not text shows as Python's str of it, which is why true reads "True"."""
    if vtype == "string":
        return _clean(val)
    if vtype in (None, "null"):
        return None
    return _shown(read_json(val))


def _shown(value):
    """A value that is not known to be text, as a person reads it: a list as its non-blank members, and anything else as
    Python's str of it. Nothing for null and blank."""
    if isinstance(value, list):
        return ", ".join(x for x in (_clean(i) for i in value) if x) or None
    return _clean(value)


def _holds(vtype, val):
    """Whether a record counts as filling this field. A separate question from _text: "   " and [""] are filled in and show
    no value, as they do on 2.x."""
    return not (vtype in (None, "null") or (vtype == "string" and val == "") or (vtype == "array" and val == "[]"))


def _choices(opts, known):
    """A declared list, read once however many records repeat it. A choice reads by the rule a value reads by."""
    if opts not in known:
        known[opts] = tuple(c for c in (_shown(o) for o in read_json(opts)) if c)
    return known[opts]


def _rolled_up(rows, team_names):
    """The database's groups as the answer's fields. A value is ranked here, where 'lower-cased' means what it means to
    the reader, and a tie goes to the value seen first."""
    found, known = {}, {}
    for name, team, kind, grp, vtype, val, opts, n, first_id, spot in rows:
        e = found.get(name)
        if e is None:
            e = found[name] = {"name": name, "types": {}, "groups": {}, "order": None, "records": 0, "filled": 0, "teams": {}}
        t = e["teams"].get(team)
        if t is None:
            t = e["teams"][team] = {"id": team, "name": team_names[str(team)], "records": 0, "filled": 0, "choices": set(), "values": {}}
        e["types"][kind] = e["types"].get(kind, 0) + n
        if grp:
            e["groups"][grp] = e["groups"].get(grp, 0) + n
        e["order"] = spot if e["order"] is None else min(e["order"], spot)
        e["records"] += n
        t["records"] += n
        if opts:
            t["choices"].update(_choices(opts, known))
        if _holds(vtype, val):
            e["filled"] += n
            t["filled"] += n
        text = _text(vtype, val)
        if text is not None:
            seen = t["values"].get(text)
            t["values"][text] = [n, first_id] if seen is None else [seen[0] + n, min(seen[1], first_id)]
    for e in found.values():
        e["order"] = list(divmod(e["order"], _SPOT))
        teams = []
        for t in e["teams"].values():
            ranked = sorted(t["values"].items(), key=lambda kv: (-kv[1][0], kv[0].lower(), kv[1][1]))
            teams.append(dict(t, choices=sorted(t["choices"], key=str.lower), values=[{"value": v, "records": c[0]} for v, c in ranked[:TOP]],
                              more_values=len(ranked) > TOP))
        e["teams"] = sorted(teams, key=lambda t: t["id"])
    return sorted(found.values(), key=lambda e: e["name"])


class _Kept:
    __slots__ = ("lock", "stamp", "body", "count", "ids")

    def __init__(self):
        self.lock = threading.Lock()
        self.stamp, self.body, self.count, self.ids = None, None, 0, ()


class Answers:
    """The last answer for each caller's reach, in this worker. See the top of this file for why one cannot be stale."""

    def __init__(self, keep=KEEP):
        self.keep = keep
        self._kept = collections.OrderedDict()
        self._lock = threading.Lock()

    def _slot(self, key):
        with self._lock:
            slot = self._kept.get(key)
            if slot is None:
                slot = self._kept[key] = _Kept()
            self._kept.move_to_end(key)
            while len(self._kept) > self.keep:
                self._kept.popitem(last=False)
            return slot

    def read(self, pool, p, kind, team):
        """The answer as JSON bytes."""
        return self.read_counted(pool, p, kind, team)[0]

    def read_counted(self, pool, p, kind, team):
        """(the answer as JSON bytes, how many fields it holds), built on one database statement."""
        return self.read_named(pool, p, kind, team)[:2]

    def read_named(self, pool, p, kind, team):
        """(the answer as JSON bytes, how many fields it holds, the ids of the records its values and counts were made from).
        The ids come from the same statement and snapshot as the answer and are kept with it, so a kept answer names exactly
        the records it was built from (#103 R107 (2))."""
        reach, params = engine.list_filter(p)
        key = (kind.id, team, reach, tuple(sorted((k, tuple(v) if isinstance(v, list) else v) for k, v in params.items())))
        sql = _statement(reach, named=reach != "TRUE", team=team is not None)
        if team is not None:
            params = dict(params, team=team)
        slot = self._slot(key)
        with slot.lock:
            with pool.tx(readonly=True) as tx:
                tx.run("SET LOCAL work_mem = '32MB'")   # enough to group an area's fields without spilling to disk
                row = tx.one(sql, k=kind.id, known=slot.stamp, **params)
            if row["stamp"] != slot.stamp:
                columns = json.loads(row["rows"])
                fields = _rolled_up(zip(*columns), json.loads(row["team_names"] or "{}")) if columns[0] else []
                slot.stamp, slot.body, slot.count = row["stamp"], json.dumps({"fields": fields}, separators=(",", ":")).encode("utf-8"), len(fields)
                slot.ids = tuple(json.loads(row["record_ids"] or "[]"))
            return slot.body, slot.count, slot.ids

    def warm(self, pool):
        """Build what a caller who reads everything will ask for first. A failure here costs that caller a second, so it
        is noted and nothing more."""
        everything = principal.Principal(user_id=0, team_id=0, site_scope=True)
        try:
            for kind in K.BY_OWN_NAME.values():
                self.read(pool, everything, kind, None)
        except Exception:  # noqa: BLE001 - a worker must start whatever this finds
            logging.getLogger("oap").warning("the extra-fields answers were not built at start", exc_info=True)

    def warm_in_background(self, pool):
        threading.Thread(target=self.warm, args=(pool,), name="extra-fields-warm", daemon=True).start()
