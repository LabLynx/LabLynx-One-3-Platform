# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A team's app records, carried out of one installation and into another (3.0.3, D.5805, specification R10).

R10 says everything that copies records copies the store: a team export and the Teams-to-Enterprise account export carry
a team's app records with their audit history, and a moved team's app records are counted equal to the source. This is
the part of both that reads and writes oap.app_records; the account export (people, records, files) calls it for the
team's app records, and nothing else copies them.

    bundle = team_bundle(tx, team_id)                       every app record of the team, removed ones included, each
                                                            with its audit history; counts and a fingerprint
    answer = import_bundle(tx, actor, bundle, team_id, people)
                                                            the records into a team of this installation; each gets one
                                                            audit row app_record.import carrying its source history; then
                                                            the team's records are counted and fingerprinted again, and
                                                            any difference refuses the import with nothing changed

The fingerprint covers every carried value (app, collection, key, content, version, removed, who made and last changed it,
by email, and when), and never the installation's own numbers (record, team), which a move changes. A team's lab-scoped
records belong to the lab, which several teams may share: they move with the lab, not here. Scratch-proved by
tests/unit/test_app_storage_copies_d5805.py."""
import hashlib
import json

from .. import errors
from ..audit import writer as audit
from .store import APP_RECORD_KIND, COLUMNS

# the column list is written out in _team_rows (the SQL check reads only text in this file); it must stay the store's
assert COLUMNS == ("id, app, collection, scope, team_id, lab_id, key, content, version, created_by, created_at, "
                   "updated_by, updated_at, removed")

FORMAT = "lablynx-app-records/1"
HISTORY = "at, actor_kind, actor_user_id, category, kind_id, record_id, team_id, target, detail"


def _canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _carried(r, emails):
    """What of a record a move must keep: its values, and the people by email."""
    return {"app": r["app"], "collection": r["collection"], "key": r["key"], "content": r["content"],
            "version": r["version"], "removed": bool(r["removed"]), "created_by": emails.get(r["created_by"]),
            "updated_by": emails.get(r["updated_by"]), "created_at": _ts(r["created_at"]), "updated_at": _ts(r["updated_at"])}


def _ts(v):
    """An instant as UTC text, so two installations in different time zones write the same value."""
    import datetime as dt
    return v if isinstance(v, str) else v.astimezone(dt.timezone.utc).isoformat()


def fingerprint(carried):
    """The SHA-256 of every carried value, in a fixed order whatever the record numbers are."""
    lines = sorted(_canon(c) for c in carried)
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def counts(carried):
    out = {}
    for c in carried:
        k = "%s/%s" % (c["app"], c["collection"])
        out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items()))


def _team_rows(tx, team_id):
    tx.run("SELECT set_config('oap.store_team', :t, true), set_config('oap.store_labs', '', true)", t=str(team_id))
    return tx.all("SELECT id, app, collection, scope, team_id, lab_id, key, content, version, created_by, created_at, "
                  "updated_by, updated_at, removed FROM oap.app_records WHERE scope = 'team' AND team_id = :t ORDER BY id",
                  t=team_id)


def _emails(tx, ids):
    ids = sorted({i for i in ids if i is not None})
    if not ids:
        return {}
    return {r["id"]: r["email"] for r in tx.all("SELECT id, email FROM oap.users WHERE id = ANY(CAST(:i AS int[]))", i=ids)}


def team_bundle(tx, team_id):
    """Every app record of the team, with its audit history (R10)."""
    if tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=team_id) is None:
        raise errors.not_found("No such team")
    rows = _team_rows(tx, team_id)
    ids = [r["id"] for r in rows]
    history = {}
    if ids:
        for h in tx.all("SELECT " + HISTORY + " FROM oap.audit_events WHERE kind_id = :k AND record_id = ANY(CAST(:i AS int[])) "
                        "ORDER BY id", k=APP_RECORD_KIND, i=ids):
            history.setdefault(h["record_id"], []).append(
                {"at": _ts(h["at"]), "actor_kind": h["actor_kind"], "actor_user_id": h["actor_user_id"],
                 "category": h["category"], "target": h["target"], "detail": h["detail"]})
    emails = _emails(tx, [r["created_by"] for r in rows] + [r["updated_by"] for r in rows] +
                     [e["actor_user_id"] for hs in history.values() for e in hs])
    for hs in history.values():
        for e in hs:
            e["actor"] = emails.get(e.pop("actor_user_id"))
    records = [dict(_carried(r, emails), source_id=r["id"], history=history.get(r["id"], [])) for r in rows]
    carried = [_carried(r, emails) for r in rows]
    return {"format": FORMAT, "team": team_id, "count": len(records), "counts": counts(carried),
            "history_rows": sum(len(r["history"]) for r in records), "fingerprint": fingerprint(carried),
            "records": records}


def _check_bundle(bundle):
    if not isinstance(bundle, dict) or bundle.get("format") != FORMAT or not isinstance(bundle.get("records"), list):
        raise errors.bad("This is not a team's app records export (%s)." % FORMAT)
    carried = [{k: r.get(k) for k in ("app", "collection", "key", "content", "version", "removed", "created_by",
                                      "updated_by", "created_at", "updated_at")} for r in bundle["records"]]
    if len(carried) != bundle.get("count") or fingerprint(carried) != bundle.get("fingerprint"):
        raise errors.bad("This export does not match its own count and fingerprint, so nothing was imported.")
    return carried


def import_bundle(tx, actor, bundle, team_id, people=None):
    """The bundle's records into team_id of this installation, each with one audit row carrying its source history, then
    counted and fingerprinted against the bundle. people maps an email to this installation's user id (default: by email
    in oap.users). A record whose people are not here, or any difference afterwards, refuses the whole import."""
    carried = _check_bundle(bundle)
    if tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=team_id) is None:
        raise errors.not_found("No such team")
    if _team_rows(tx, team_id):
        raise errors.conflict("This team already has app records; a move goes into a team that has none.")
    wanted = sorted({e for c in carried for e in (c["created_by"], c["updated_by"]) if e})
    if people is None:
        people = {r["email"]: r["id"] for r in tx.all("SELECT id, email FROM oap.users WHERE email = ANY(CAST(:e AS text[]))",
                                                      e=wanted)}
    missing = [e for e in wanted if e not in people]
    if missing:
        raise errors.conflict("These people are not in this installation yet, so nothing was imported: %s" % ", ".join(missing))
    for rec in bundle["records"]:
        new_id = tx.val("INSERT INTO oap.app_records (app, collection, scope, team_id, key, content, version, created_by, "
                        "created_at, updated_by, updated_at, removed) VALUES (:a, :c, 'team', :t, :k, CAST(:x AS jsonb), :v, "
                        ":cb, CAST(:ca AS timestamptz), :ub, CAST(:ua AS timestamptz), :rm) RETURNING id",
                        a=rec["app"], c=rec["collection"], t=team_id, k=rec["key"], x=json.dumps(rec["content"]),
                        v=rec["version"], cb=people.get(rec["created_by"]), ca=rec["created_at"],
                        ub=people.get(rec["updated_by"]), ua=rec["updated_at"], rm=bool(rec["removed"]))
        audit.write(tx, actor, "app_record.import", kind_id=APP_RECORD_KIND, record_id=new_id, team_id=team_id,
                    target="app_record", detail={"app": rec["app"], "collection": rec["collection"], "record": new_id,
                                                 "version": rec["version"], "source": {"team": bundle.get("team"),
                                                                                       "record": rec.get("source_id")},
                                                 "history": rec.get("history") or []})
    here = team_bundle(tx, team_id)
    if here["count"] != bundle["count"] or here["fingerprint"] != bundle["fingerprint"] or here["counts"] != bundle["counts"]:
        raise errors.conflict("The imported app records do not count equal to the export, so nothing was imported.")
    return {"team": team_id, "count": here["count"], "counts": here["counts"], "fingerprint": here["fingerprint"],
            "history_rows": sum(len(r.get("history") or []) for r in bundle["records"])}
