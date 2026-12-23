# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Statuses and categories, and reordering them in one call (PUT .../{lookup}/order).

They are keyed (lookup_group, id): entries and items number them separately. A team's
list also carries the other teams' entries that are not private, flagged is_current_team 0, as
the 2.x answer does, unless the site keeps teams apart (team_isolation, D.5714): then a team's list is its own entries,
plus, read-only and without the other team's name, any other team's entry that the team's own records already carry
(records are never re-pointed, so what a record shows stays shown and can be kept on an edit). Writing needs team admin, or membership when the team's users_canwrite_*
setting allows it. Delete is soft (state 3); records keep their value.
"""
import re

from .. import errors
from ..auth.principal import MOST_ID, fits_a_table
from ..perms.engine import kept_apart
from ..db import ident, sql_fragment
from ..audit import writer as audit
from . import kinds as K

_HEX = re.compile(r"^#?([0-9A-Fa-f]{6})$")


TEAM_SETTINGS = frozenset(v[2] for v in K.LOOKUPS.values())
LOOKUP_COLUMNS = frozenset(("title", "color", "ordering", "is_default", "is_private", "state"))


@sql_fragment
def _which(lookup):
    if lookup not in K.LOOKUPS:
        raise errors.bad("Invalid endpoint: %s" % lookup)
    return K.LOOKUPS[lookup]


def resolve_team(p, team):
    if str(team) == "current":
        return p.team_id
    try:
        return int(team)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for team")


def _member(p, team_id):
    if team_id not in p.member_teams and not p.is_sysadmin and not p.site_scope and not p.reads_teams:
        raise errors.forbidden("You are not a member of that team.")


def _may_write(tx, p, team_id, setting):
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    if p.acting and team_id != p.team_id:      # a list belongs to a team: an application stays in the one the request named
        raise errors.forbidden("An application changes the list of the team it acts in, and no other.")
    if team_id in p.admin_teams:
        return
    if team_id in p.member_teams and tx.val("SELECT %s FROM oap.teams WHERE id = :t" % ident(setting, TEAM_SETTINGS), t=team_id):
        return
    raise errors.forbidden("Only team admins can change this list.")


def _shape(r, team_id, apart=False):
    out = {"id": r["id"], "title": r["title"], "color": r["color"], "ordering": r["ordering"], "state": r["state"],
           "team": r["team_id"], "is_private": 1 if r["is_private"] else 0, "is_default": 1 if r["is_default"] else 0,
           "team_name": r["team_name"], "is_current_team": 1 if r["team_id"] == team_id else 0}
    if apart and r["team_id"] != team_id:      # D.5714: another team's entry the team's records carry; nothing of that team
        out.update(team=team_id, team_name="", is_default=0, is_current_team=1, read_only=1)
    return out


_USED_COLUMN = {"statuses": "status_id", "categories": "category_id"}


@sql_fragment
def used_by_team(table):
    """SQL: the entry l is carried by a record of team :t (D.5714). The table is one of the two lookup tables."""
    return ("EXISTS (SELECT 1 FROM oap.records ur WHERE ur.team_id = :t AND ur.lookup_group = l.lookup_group "
            "AND ur.%s = l.id)" % _USED_COLUMN[table])


def _rows(tx, table_sql, group, where_sql, **params):
    return tx.all("SELECT l.id, l.title, l.color, l.ordering, l.state, l.team_id, l.is_private, l.is_default, "
                  "t.name AS team_name FROM oap.%s l JOIN oap.teams t ON t.id = l.team_id "
                  "WHERE l.lookup_group = :g AND %s" % (table_sql, where_sql), g=group, **params)


def list_lookup(tx, p, team, lookup, state=None):
    """The live rows, as 2.x lists them. With state=all, also the team's own retired rows (archived or deleted), after
    the live ones, each marked retired: a record whose history moves onto or off a retired status can still name it.
    Any other value of state reads as no value, as 2.x reads a parameter it does not take."""
    table, group, _ = _which(lookup)
    team_id = resolve_team(p, team)
    _member(p, team_id)
    every = str(state or "") == "all"
    apart = kept_apart(p)
    if p.only_team is not None:              # a request confined to one team is shown no other team's shared entries
        live = "l.state = 1 AND l.team_id = :t"
    elif apart:                              # D.5714: the team's own, and what its own records already carry
        live = "l.state = 1 AND (l.team_id = :t OR " + used_by_team(table) + ")"
    else:
        live = "l.state = 1 AND (l.team_id = :t OR NOT l.is_private)"
    if not every:
        rows = _rows(tx, table, group, live + " ORDER BY l.ordering NULLS FIRST, l.id", t=team_id)
        return [_shape(r, team_id, apart) for r in rows]
    rows = _rows(tx, table, group, "((" + live + ") OR (l.state <> 1 AND l.team_id = :t)) "
                 "ORDER BY l.state <> 1, l.ordering NULLS FIRST, l.id", t=team_id)
    return [dict(_shape(r, team_id, apart), retired=0 if r["state"] == 1 else 1) for r in rows]


def _one(tx, table_sql, group, lookup_id):
    if not fits_a_table(lookup_id):
        raise errors.not_found()
    rows = _rows(tx, table_sql, group, "l.id = :id", id=lookup_id)
    if not rows:
        raise errors.not_found()
    return rows[0]


def get_lookup(tx, p, team, lookup, lookup_id):
    table, group, _ = _which(lookup)
    team_id = resolve_team(p, team)
    _member(p, team_id)
    r = _one(tx, table, group, lookup_id)
    apart = kept_apart(p)
    if r["team_id"] != team_id:
        if apart or p.only_team is not None:
            if p.only_team is not None or not tx.val("SELECT 1 FROM oap.%s l WHERE l.lookup_group = :g AND l.id = :id AND %s"
                                                     % (table, used_by_team(table)), g=group, id=lookup_id, t=team_id):
                raise errors.not_found()
        elif r["is_private"]:
            raise errors.not_found()
    return _shape(r, team_id, apart)


def _color(v):
    m = _HEX.match(str(v or ""))
    if not m:
        raise errors.bad("Incorrect value for color: six hexadecimal digits")
    return m.group(1).upper()


def _job_list(tx, p, table, team_id):
    """A job adds to a status list, never a category, in a team it serves."""
    if table != "statuses":
        raise errors.forbidden("A job can add only to a status list.")
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    if (p.only_team is not None and team_id != p.only_team) or tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=team_id) is None:
        raise errors.not_found()


def create_lookup(tx, p, actor, team, lookup, body):
    table, group, setting = _which(lookup)
    team_id = resolve_team(p, team)
    if p.job:
        _job_list(tx, p, table, team_id)
    else:
        _member(p, team_id)
        _may_write(tx, p, team_id, setting)
    body = body or {}
    title = str(body.get("name") or body.get("title") or "").strip()      # 2.x takes only 'name'; LabLynx OAP takes name or title
    if not title:
        raise errors.bad("Incorrect value for name: it is empty")
    color = _color(body["color"]) if body.get("color") not in (None, "") else "29AEB9"
    is_default = _bool(body.get("is_default", False))
    # Private unless the body says otherwise, as 2.x makes one (its column defaults to 1, and a status or category
    # made through its API or with a new team is private). Shared by default, every list made without the field reached
    # every other team's lists: a newcomer alone in a new team was offered another team's statuses.
    is_private = _bool(body.get("is_private", True))
    if is_default:
        tx.run("UPDATE oap.%s SET is_default = false WHERE team_id = :t AND lookup_group = :g" % table, t=team_id, g=group)
    new_id = tx.val("INSERT INTO oap.%s (lookup_group, team_id, title, color, is_default, is_private) "
                    "VALUES (:g, :t, :title, :c, :d, :pv) RETURNING id" % table,
                    g=group, t=team_id, title=title, c=color, d=is_default, pv=is_private)
    audit.write(tx, actor, "team.%s.create" % lookup, team_id=team_id, target=lookup, new=title,
                detail={"id": new_id})
    return new_id


# #103 R125 (Home 1380 q742): the experiment statuses every new team starts with, as a new 2.x team does, in 2.x's order
# and colors. Private to the team, as 2.x makes them; none is the default (2.x's status table has none).
NEW_TEAM_STATUSES = (("Running", "29AEB9"), ("Success", "54AA08"), ("Need to be redone", "C0C0C0"), ("Fail", "C24F3D"))


def add_new_team_statuses(tx, actor, team_id):
    """Give a team the platform has just made its four starting experiment statuses, one audit entry each. Called by
    every route that makes a team (POST /teams, the first administrator's Home team, `oap bootstrap`); never for a team
    that already exists."""
    table, group, _setting = _which("experiments_status")
    for title, color in NEW_TEAM_STATUSES:
        new_id = tx.val("INSERT INTO oap.%s (lookup_group, team_id, title, color, is_default, is_private) "
                        "VALUES (:g, :t, :title, :c, false, true) RETURNING id" % table,
                        g=group, t=team_id, title=title, c=color)
        audit.write(tx, actor, "team.experiments_status.create", team_id=team_id, target="experiments_status",
                    new=title, detail={"id": new_id, "by": "new team"})


def _bool(v):
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "on", "yes")


def patch_lookup(tx, p, actor, team, lookup, lookup_id, body):
    table, group, setting = _which(lookup)
    team_id = resolve_team(p, team)
    _member(p, team_id)
    r = _one(tx, table, group, lookup_id)
    if r["team_id"] != team_id or r["state"] == 3:
        raise errors.not_found()
    _may_write(tx, p, team_id, setting)
    body = body or {}
    changes = []
    for name, v in body.items():
        if name in ("title", "name"):                                          # name accepted too
            t = str(v or "").strip()
            if not t:
                raise errors.bad("Incorrect value for title: it is empty")
            changes.append(("title", r["title"], t))
        elif name == "color":
            changes.append(("color", r["color"], _color(v)))
        elif name == "ordering":                                               # 2.x refuses ordering here; LabLynx OAP writes it
            try:
                order = None if v in (None, "") else int(v)
            except (TypeError, ValueError, OverflowError):
                raise errors.bad("Incorrect value for ordering")
            if order is not None and abs(order) > MOST_ID:
                raise errors.bad("Incorrect value for ordering")
            changes.append(("ordering", r["ordering"], order))
        elif name in ("is_default", "is_private"):
            changes.append((name, r[name], _bool(v)))
        elif name == "state":
            try:
                st = int(v)
            except (TypeError, ValueError):
                raise errors.bad("Incorrect value for state")
            if st not in (1, 2):
                raise errors.bad("Incorrect value for state")
            changes.append(("state", r["state"], st))
        else:
            raise errors.bad("Invalid update target: %s" % name)
    for col, old, new in changes:
        if old == new:
            continue
        if col == "is_default" and new:
            tx.run("UPDATE oap.%s SET is_default = false WHERE team_id = :t AND lookup_group = :g" % table,
                   t=team_id, g=group)
        tx.run("UPDATE oap.%s SET %s = :v, modified_at = now() WHERE lookup_group = :g AND id = :id"
               % (table, ident(col, LOOKUP_COLUMNS)),
               v=new, g=group, id=lookup_id)
        audit.write(tx, actor, "team.%s.update" % lookup, team_id=team_id, target="%s.%s" % (lookup, col),
                    old=old, new=new, detail={"id": lookup_id})
    return get_lookup(tx, p, team, lookup, lookup_id)


def delete_lookup(tx, p, actor, team, lookup, lookup_id):
    table, group, setting = _which(lookup)
    team_id = resolve_team(p, team)
    _member(p, team_id)
    r = _one(tx, table, group, lookup_id)
    if r["team_id"] != team_id:
        raise errors.not_found()
    _may_write(tx, p, team_id, setting)
    if r["state"] != 3:
        tx.run("UPDATE oap.%s SET state = 3, is_default = false, modified_at = now() "
               "WHERE lookup_group = :g AND id = :id" % table, g=group, id=lookup_id)
        audit.write(tx, actor, "team.%s.delete" % lookup, team_id=team_id, target=lookup, old=r["title"],
                    detail={"id": lookup_id})


def reorder(tx, p, actor, team, lookup, body):
    """Reorder: {ids: [...]} in the new order. It names each of the team's own live entries exactly once, so the list
    exactly as a read gives it is accepted (a proof run found it refused). Ids a read may also show or a migrated team
    still carries are accepted too: another team's shared entries are left as they are, as 2.x writes an ordering
    only to its own team's rows, and the team's own archived or deleted entries take the place they were sent in.
    Any other id is refused."""
    table, group, setting = _which(lookup)
    team_id = resolve_team(p, team)
    _member(p, team_id)
    _may_write(tx, p, team_id, setting)
    ids = (body or {}).get("ids")
    if not isinstance(ids, list):
        raise errors.bad("Incorrect value for ids: a list in the new order")
    try:
        ids = [int(x) for x in ids]
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for ids")
    if len(set(ids)) != len(ids):
        raise errors.bad("ids must name every entry of the list exactly once")
    own = [r["id"] for r in _rows(tx, table, group, "l.team_id = :t AND l.state = 1", t=team_id)]
    if p.only_team is not None:
        shown = set()
    elif kept_apart(p):
        shown = {r["id"] for r in _rows(tx, table, group, "l.team_id <> :t AND l.state = 1 AND " + used_by_team(table),
                                        t=team_id)}
    else:
        shown = {r["id"] for r in _rows(tx, table, group, "l.team_id <> :t AND l.state = 1 AND NOT l.is_private",
                                        t=team_id)}
    retired = {r["id"] for r in _rows(tx, table, group, "l.team_id = :t AND l.state <> 1", t=team_id)}
    mine = set(own)
    if not mine <= set(ids) or not set(ids) <= mine | shown | retired:
        raise errors.bad("ids must name every entry of the list exactly once")
    ids = [x for x in ids if x in mine or x in retired]         # the team's own rows take the positions sent
    for pos, lid in enumerate(ids, 1):
        tx.run("UPDATE oap.%s SET ordering = :o, modified_at = now() WHERE lookup_group = :g AND id = :id "
               "AND ordering IS DISTINCT FROM :o" % table, o=pos, g=group, id=lid)
    audit.write(tx, actor, "team.%s.reorder" % lookup, team_id=team_id, target=lookup, new=",".join(map(str, ids)))
    # The answer is the list as a read gives it, in the same order (ordering, empty first, then id)
    return list_lookup(tx, p, team, lookup)
