# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Shared app storage (3.0.3, D.5805; specification 142-app-storage-spec-v1, approved 2026-12-25 4:52 PM CST).

ONE TABLE (R2). Every app's own records are rows of oap.app_records (migration 0050): app, collection, scope, the team or
lab, an optional key, the content as JSON (at most MAX_CONTENT bytes), a version that rises on every change, who made and
last changed it and when, and a removed mark. A new app or collection needs no migration.

APP PERMISSIONS (R3). An app declares its collections in its package manifest (storage.collections: {name: {scope, searchable,
reason, write}}) and asks for storage:<collection>:read and storage:<collection>:write; an administrator approves them with
the application (oap.app_permissions). Nothing is reachable before approval. An application's key reaches only its own app's
collections; a person reaches an app's records only in a team they belong to (read for every member, write as the manifest
says: member or admin), and a site-scope key gives no reach across teams here.

TEAM ISOLATION (R4). Every query here names the team (or lab), and the database's row filter on oap.app_records is set to the
same team for the transaction (set_config oap.store_team / oap.store_labs), so a mistake in one query still shows no other
team's rows. A record of another team answers "not found", never "forbidden".

ACCESS LOG (R5). Every read names the records it disclosed (Ctx.disclosed, kind APP_RECORD_KIND), and the access middleware
writes the entry before the answer leaves (audit/access.py: each store read route is in ROUTES).

AUDIT (R6). Every create, change, removal and restore writes an audit row in the same transaction, naming the app,
collection, team, record, version and each changed field's old and new value; a change carries the version it read and a
stale one is refused; a collection marked reason-required refuses a change without a reason.

The fourteen tables carried in by 0050 (LabPortal's and the core app's) are served to their screens by the Platform's own
routes through same-named views over this table; this module's routes do not open them (CARRIED)."""
import json
import re

from .. import errors
from ..db import sql_fragment
from ..audit import writer as audit
from ..packages import limits

APP_RECORD_KIND = 90               # the access log's kind number for an app record (not a kind of the record substrate)
MAX_CONTENT = 262144               # 256 KB a record (R2); bigger content goes in the file store
MOST_PER_PAGE = 100
COLLECTION = re.compile(r"^[a-z][a-z0-9_]{0,62}\Z")
APP = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\Z")
FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}\Z")
SORTS = {"id": "id", "created_at": "created_at", "updated_at": "updated_at"}
# The tables 0050 carried in: served by their own Platform routes through views, not by these routes.
CARRIED = frozenset([("labportal", c) for c in ("labportal_requests", "labportal_messages", "lab_staff")] +
                    [("lablynx-one", c) for c in ("resource_booking", "events", "storage_units", "record_containers",
                                                  "compounds", "record_compounds", "procurement_requests", "todo_items",
                                                  "favorite_tags", "pins", "request_actions")])
NOT_APPROVED = limits.NOT_APPROVED
STALE = "This record was changed since you read it, so nothing was changed. Read it again and make your change on that."
WRITE_ROLES = ("member", "admin")
SCOPES = ("team", "lab")


def permission(collection, what):
    return "storage:%s:%s" % (collection, what)


def _manifest(tx, app):
    row = tx.one("SELECT p.manifest FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id WHERE w.app = :a", a=app)
    return (row or {}).get("manifest") or {}


def declared(tx, app, collection):
    """A collection as its app declares it: {scope, searchable, reason, write}. A collection with approved storage
    permissions and no manifest entry (an application with no package on the record) is team-scoped with no searchable
    fields, no reason asked, and write for every member."""
    m = _manifest(tx, app)
    entry = ((m.get("storage") or {}).get("collections") or {}).get(collection) or {}
    scope = entry.get("scope", "team")
    write = entry.get("write", "member")
    searchable = [f for f in entry.get("searchable") or [] if isinstance(f, str) and FIELD.match(f)]
    return {"scope": scope if scope in SCOPES else "team", "searchable": searchable, "reason": bool(entry.get("reason")),
            "write": write if write in WRITE_ROLES else "member"}


def in_force(tx, app):
    """What is in force for the application: approved and, with a package on the record, asked for by it."""
    return limits.held_for_a_person(tx, app)


def _names(app, collection):
    if not isinstance(app, str) or not APP.match(app):
        raise errors.not_found("No such app collection")
    if not isinstance(collection, str) or not COLLECTION.match(collection) or (app, collection) in CARRIED:
        raise errors.not_found("No such app collection")


def _int(v, name):
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for %s: a number" % name)
    if n < 1:
        raise errors.bad("Incorrect value for %s: a number" % name)
    return n


def _lab_member(tx, lab_id, user_id):
    from ..people import labportal as LP
    return LP.is_staff(tx, lab_id, user_id)


def _lab_manager(tx, lab_id, user_id):
    """The lab's owner or one of its administrators: what write=admin means for a lab-scope collection (6.2r0 B-04)."""
    return bool(tx.val("SELECT 1 FROM oap.labs WHERE id = :l AND owner_id = :u UNION ALL "
                       "SELECT 1 FROM oap.lab_admins WHERE lab_id = :l AND user_id = :u LIMIT 1", l=lab_id, u=user_id))


class Place:
    """Where a request reaches: the app, collection, its declaration, and the team or lab."""

    def __init__(self, app, collection, decl, team_id=None, lab_id=None):
        self.app, self.collection, self.decl, self.team_id, self.lab_id = app, collection, decl, team_id, lab_id

    def where(self):
        return _where(self)


@sql_fragment
def _where(pl):
    """The SQL condition and parameters that keep a query inside this place."""
    if pl.decl["scope"] == "lab":
        return "app = :app AND collection = :coll AND scope = 'lab' AND lab_id = :lab", \
            {"app": pl.app, "coll": pl.collection, "lab": pl.lab_id}
    return "app = :app AND collection = :coll AND scope = 'team' AND team_id = :team", \
        {"app": pl.app, "coll": pl.collection, "team": pl.team_id}


def place(tx, p, app, collection, q, what):
    """The place this request reaches, or a refusal. what is 'read' or 'write'. Sets the database's row filter (R4)."""
    _names(app, collection)
    limit = p.limit
    if limit and limit.get("role") != "application":
        raise errors.forbidden(NOT_APPROVED)                      # the Host's and units' keys reach no app storage
    if limit and limit.get("app") != app:
        raise errors.forbidden(NOT_APPROVED)                      # one app never reaches another app's records
    have = in_force(tx, app)
    if permission(collection, what) not in have:
        raise errors.forbidden(NOT_APPROVED)
    decl = declared(tx, app, collection)
    if what == "write" and not p.can_write:
        raise errors.forbidden("This key can only read.")
    alone = bool(limit) and not p.acting                          # an application's key naming nobody
    if decl["scope"] == "lab":
        lab = _int(q.get("lab"), "lab")
        if alone:
            # 6.2r0 B-04: as for a team, an application's key naming nobody reaches only a lab that holds its own team,
            # unless it was approved to act for the whole site
            if limit.get("act_for_scope") != "site" and not tx.val(
                    "SELECT 1 FROM oap.lab_teams WHERE lab_id = :l AND team_id = :t", l=lab, t=p.team_id):
                raise errors.not_found("No such app collection")
            if tx.val("SELECT 1 FROM oap.labs WHERE id = :l", l=lab) is None:
                raise errors.not_found("No such app collection")
        else:
            if not _lab_member(tx, lab, p.user_id):
                raise errors.not_found("No such app collection")
            if what == "write" and decl["write"] == "admin" and not _lab_manager(tx, lab, p.user_id):
                raise errors.forbidden("Only the lab's owner or a lab administrator may change these records.")   # 6.2r0 B-04
        pl = Place(app, collection, decl, lab_id=lab)
        tx.run("SELECT set_config('oap.store_team', '0', true), set_config('oap.store_labs', :l, true)", l=str(lab))
        return pl
    team = _int(q["team"], "team") if q.get("team") not in (None, "") else p.team_id
    if team is None:
        raise errors.bad("Name the team: team=<number>")
    if alone:
        if limit.get("act_for_scope") != "site" and team != p.team_id:
            raise errors.not_found("No such app collection")
        if tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=team) is None:
            raise errors.not_found("No such app collection")
    else:
        if team not in p.member_teams or (p.only_team is not None and team != p.only_team):
            raise errors.not_found("No such app collection")     # nothing of a team you are not in exists for you
        if what == "write" and decl["write"] == "admin" and team not in p.admin_teams:
            raise errors.forbidden("Only a team administrator may change these records.")
    tx.run("SELECT set_config('oap.store_team', :t, true), set_config('oap.store_labs', '', true)", t=str(team))
    return Place(app, collection, decl, team_id=team)


def _shape(r):
    return {"id": r["id"], "app": r["app"], "collection": r["collection"], "scope": r["scope"], "team": r["team_id"],
            "lab": r["lab_id"], "key": r["key"], "content": r["content"], "version": r["version"],
            "created_by": r["created_by"], "created_at": r["created_at"].isoformat(), "updated_by": r["updated_by"],
            "updated_at": r["updated_at"].isoformat(), "removed": bool(r["removed"])}


COLUMNS = "id, app, collection, scope, team_id, lab_id, key, content, version, created_by, created_at, updated_by, updated_at, removed"


def _content(body):
    if not isinstance(body, dict):
        raise errors.bad("The body is an object with content")
    content = body.get("content")
    if not isinstance(content, dict):
        raise errors.bad("Incorrect value for content: an object")
    text = json.dumps(content, separators=(",", ":"), ensure_ascii=False)
    if len(text.encode("utf-8")) > MAX_CONTENT:
        raise errors.OAPError(413, "This record is larger than 256 KB. Keep larger content in a file and name the file here.")
    return content


def _key(body):
    key = body.get("key")
    if key is None:
        return None
    if not isinstance(key, str) or not 0 < len(key) <= 200:
        raise errors.bad("Incorrect value for key: text up to 200 characters")
    return key


def _reason_given(decl, body):
    reason = body.get("reason") if isinstance(body, dict) else None
    if reason is not None and not isinstance(reason, str):
        raise errors.bad("Incorrect value for reason: text")
    reason = (reason or "").strip() or None
    if decl["reason"] and reason is None:
        raise errors.bad("A reason is needed for a change to these records.")
    return reason


def _changes(old, new):
    """Each changed field: {field: [old, new]}."""
    out = {}
    for k in sorted(set(old) | set(new)):
        if old.get(k) != new.get(k):
            out[k] = [old.get(k), new.get(k)]
    return out


def _audit(tx, actor, what, pl, rec_id, version, changes=None, reason=None):
    detail = {"app": pl.app, "collection": pl.collection, "record": rec_id, "version": version}
    if pl.lab_id is not None:
        detail["lab"] = pl.lab_id
    if changes is not None:
        detail["changes"] = changes
    if reason:
        detail["reason"] = reason
    audit.write(tx, actor, "app_record." + what, kind_id=APP_RECORD_KIND, record_id=rec_id, team_id=pl.team_id,
                target="app_record", detail=detail)


def _fetch_record(tx, pl, rec_id, lock=False):
    cond, prm = _where(pl)
    r = tx.one("SELECT " + COLUMNS + " FROM oap.app_records WHERE id = :id AND " + cond + (" FOR UPDATE" if lock else ""),
               id=rec_id, **prm)
    if r is None:
        raise errors.not_found("Nothing to show with this id")
    return r


def _version_read(body, q=None):
    v = (body or {}).get("version") if isinstance(body, dict) else None
    if v is None and q is not None:
        v = q.get("version")
    if v is None:
        raise errors.bad("Send the version you read: version=<number>")
    return _int(v, "version")


# ------------------------------------------------------------------------------------------------------------ reads
def list_records(tx, pl, q):
    """A page of the team's (or lab's) records of one collection: filtered by declared searchable fields
    (field.<name>=<value>), sorted (sort=id|created_at|updated_at, a leading - for newest first)."""
    cond, prm = _where(pl)
    limit = min(_int(q.get("limit", 20), "limit"), MOST_PER_PAGE)
    offset = int(q.get("offset", 0) or 0) if str(q.get("offset", "0")).isdigit() else None
    if offset is None:
        raise errors.bad("Incorrect value for offset: a number")
    sort = q.get("sort", "id")
    desc = sort.startswith("-")
    if sort.lstrip("-") not in SORTS:
        raise errors.bad("Incorrect value for sort: id, created_at or updated_at, with - in front for newest first")
    filters = {}
    for k, v in q.items():
        if k.startswith("field."):
            name = k[len("field."):]
            if name not in pl.decl["searchable"]:
                raise errors.bad("Incorrect value for %s: the app declares no such searchable field" % k)
            filters[name] = v
    sql = " AND NOT removed"
    if filters:
        sql += " AND content @> CAST(:flt AS jsonb)"
        prm["flt"] = json.dumps({k: _typed(v) for k, v in filters.items()})
    total = tx.val("SELECT count(*) FROM oap.app_records WHERE " + cond + sql, **prm)
    order = SORTS[sort.lstrip("-")] + (" DESC" if desc else "") + ", id" + (" DESC" if desc else "")
    rows = tx.all("SELECT " + COLUMNS + " FROM oap.app_records WHERE " + cond + sql + " ORDER BY " + order +
                  " LIMIT :lim OFFSET :off", lim=limit, off=offset, **prm)
    return {"total": total, "limit": limit, "offset": offset, "records": [_shape(r) for r in rows]}


def _typed(v):
    """A filter's value as JSON: a number or true/false when it reads as one, else text."""
    if v in ("true", "false"):
        return v == "true"
    try:
        return int(v)
    except ValueError:
        return v


def read_record(tx, pl, rec_id):
    return _shape(_fetch_record(tx, pl, _int(rec_id, "id")))


def export_records(tx, pl, q):
    """Every record of the collection in the team (or lab), removed ones included and marked, as JSON (R7, R10)."""
    cond, prm = _where(pl)
    rows = tx.all("SELECT " + COLUMNS + " FROM oap.app_records WHERE " + cond + " ORDER BY id", **prm)
    return {"app": pl.app, "collection": pl.collection, "team": pl.team_id, "lab": pl.lab_id,
            "count": len(rows), "records": [_shape(r) for r in rows]}


def pairs(answer):
    """The (kind, id) pairs an answer discloses, for its access entry."""
    if "records" in answer:
        return [(APP_RECORD_KIND, r["id"]) for r in answer["records"]]
    return [(APP_RECORD_KIND, answer["id"])]


# ----------------------------------------------------------------------------------------------------------- writes
def create(tx, p, actor, pl, body):
    content = _content(body)
    key = _key(body)
    reason = _reason_given(pl.decl, body)
    if key is not None:
        cond, prm = _where(pl)
        if tx.val("SELECT 1 FROM oap.app_records WHERE key = :k AND NOT removed AND " + cond, k=key, **prm):
            raise errors.conflict("A record with this key already exists in this collection.")
    rec_id = tx.val("INSERT INTO oap.app_records (app, collection, scope, team_id, lab_id, key, content, created_by, "
                    "updated_by) VALUES (:a, :c, :s, :t, :l, :k, CAST(:x AS jsonb), :u, :u) RETURNING id",
                    a=pl.app, c=pl.collection, s=pl.decl["scope"], t=pl.team_id, l=pl.lab_id, k=key,
                    x=json.dumps(content), u=p.user_id)
    _audit(tx, actor, "create", pl, rec_id, 1, _changes({}, content), reason)
    return read_record(tx, pl, rec_id)


def change(tx, p, actor, pl, rec_id, body):
    rec_id = _int(rec_id, "id")
    content = _content(body)
    version = _version_read(body)
    reason = _reason_given(pl.decl, body)
    r = _fetch_record(tx, pl, rec_id, lock=True)
    if r["removed"]:
        raise errors.conflict("This record is removed. Restore it first.")
    if r["version"] != version:
        raise errors.conflict(STALE)
    tx.run("UPDATE oap.app_records SET content = CAST(:x AS jsonb), version = version + 1, updated_by = :u, "
           "updated_at = clock_timestamp() WHERE id = :id", x=json.dumps(content), u=p.user_id, id=rec_id)
    _audit(tx, actor, "change", pl, rec_id, version + 1, _changes(r["content"], content), reason)
    return read_record(tx, pl, rec_id)


def remove(tx, p, actor, pl, rec_id, body, q):
    rec_id = _int(rec_id, "id")
    version = _version_read(body, q)
    reason = _reason_given(pl.decl, body if isinstance(body, dict) else {"reason": q.get("reason")})
    r = _fetch_record(tx, pl, rec_id, lock=True)
    if r["removed"]:
        raise errors.conflict("This record is already removed.")
    if r["version"] != version:
        raise errors.conflict(STALE)
    tx.run("UPDATE oap.app_records SET removed = true, version = version + 1, updated_by = :u, "
           "updated_at = clock_timestamp() WHERE id = :id", u=p.user_id, id=rec_id)
    _audit(tx, actor, "remove", pl, rec_id, version + 1, {"removed": [False, True]}, reason)
    return read_record(tx, pl, rec_id)


def restore(tx, p, actor, pl, rec_id, body):
    rec_id = _int(rec_id, "id")
    version = _version_read(body)
    reason = _reason_given(pl.decl, body or {})
    r = _fetch_record(tx, pl, rec_id, lock=True)
    if not r["removed"]:
        raise errors.conflict("This record is not removed.")
    if r["version"] != version:
        raise errors.conflict(STALE)
    if r["key"] is not None:
        cond, prm = _where(pl)
        if tx.val("SELECT 1 FROM oap.app_records WHERE key = :k AND NOT removed AND id <> :id AND " + cond,
                  k=r["key"], id=rec_id, **prm):
            raise errors.conflict("Another record now has this record's key, so it cannot be restored.")
    tx.run("UPDATE oap.app_records SET removed = false, version = version + 1, updated_by = :u, "
           "updated_at = clock_timestamp() WHERE id = :id", u=p.user_id, id=rec_id)
    _audit(tx, actor, "restore", pl, rec_id, version + 1, {"removed": [True, False]}, reason)
    return read_record(tx, pl, rec_id)
