# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Unsaved work kept on the server (#103 R96 (2)).

A person's draft of a record is private to that person and that record. It is read and written only through the
person's own request, only while they can open the record (the same permission engine as the record itself), and lives
in the same database as the records. Saving a draft makes no record version, writes no change to the record and is not
activity (R42): nothing here moves a session's idle time. A draft never overwrites, and is never overwritten by, anyone
else's change to the record: it keeps the record's last change as it was when the draft began, and when the record has
changed since, the answer says so (conflict) and leaves both sides as they are. A draft goes when the person saves the
record, or discards it, or when the lab's retention setting (draft_retention_days, 0 for no end, the starting value)
says an abandoned one has been kept long enough. Reading or searching records never reads this table.
"""
import json

from .. import errors, timefmt
from ..perms import engine
from . import kinds as K
from . import service as S
from . import subs

MOST_CHARACTERS = 2000000
RETENTION_SETTING = "draft_retention_days"


def _own_request(p):
    if p.job or p.acting:
        raise errors.forbidden("A draft belongs to the person's own request, not to an application acting for them.")


def _content(body):
    c = body.get("content") if isinstance(body, dict) else None
    if not isinstance(c, dict) or not c:
        raise errors.bad("Incorrect value for content: give the unsaved work as an object")
    text = json.dumps(c, ensure_ascii=False)
    if len(text) > MOST_CHARACTERS:
        raise errors.bad("Incorrect value for content: at most %d characters" % MOST_CHARACTERS)
    return text


def _base(body):
    v = body.get("base_modified_at") if isinstance(body, dict) else None
    if v in (None, ""):
        return None
    try:
        return timefmt.parse_datetime(v)
    except ValueError:
        raise errors.bad("Incorrect value for base_modified_at: a date and time")


def _shape(r, record, k):
    return {"kind": K.own_name(k), "id": record["id"], "saved_at": timefmt.out(r["updated_at"]),
            "started_at": timefmt.out(r["created_at"]), "base_modified_at": timefmt.out(r["base_modified_at"]),
            "conflict": r["base_modified_at"] != record["modified_at"]}


def save(tx, p, kind, rec_id, body):
    """Keep the person's draft of this record. They need the right to change the record to keep one."""
    _own_request(p)
    row = subs._record(tx, p, kind, rec_id, right=engine.WRITE, for_update=False)
    text = _content(body)
    base = _base(body)
    if base is not None and timefmt.out(base) == timefmt.out(row["modified_at"]):
        base = row["modified_at"]       # the page's second-resolution time is this very change: use the exact one
    saved = tx.one(
        "INSERT INTO oap.drafts (user_id, rid, base_modified_at, content) VALUES (:u, :rid, :base, CAST(:c AS jsonb)) "
        "ON CONFLICT (user_id, rid) DO UPDATE SET content = EXCLUDED.content, updated_at = now(), "
        "base_modified_at = coalesce(CAST(:given AS timestamptz), oap.drafts.base_modified_at) "
        "RETURNING created_at, updated_at, base_modified_at",
        u=p.user_id, rid=row["rid"], base=base or row["modified_at"], c=text, given=base)
    return _shape(saved, row, kind)


def read(tx, p, kind, rec_id):
    """The person's own draft of this record, with whether the record has changed since it began. Anyone who can't open
    the record, and anyone with no draft of it, gets the same 404."""
    _own_request(p)
    try:
        row = subs._record(tx, p, kind, rec_id, right=engine.READ, for_update=False)
    except errors.OAPError:
        raise errors.not_found()
    r = tx.one("SELECT created_at, updated_at, base_modified_at, content FROM oap.drafts WHERE user_id = :u AND rid = :rid",
               u=p.user_id, rid=row["rid"])
    if r is None:
        raise errors.not_found()
    content = r["content"]
    return dict(_shape(r, row, kind), content=json.loads(content) if isinstance(content, str) else content)


def discard(tx, p, kind, rec_id):
    """Remove the person's own draft of this record. Idempotent, and the same answer whether or not there was one."""
    _own_request(p)
    row = S.fetch(tx, p, kind, rec_id, full=False)
    n = 0
    if row is not None:
        n = tx.run("DELETE FROM oap.drafts WHERE user_id = :u AND rid = :rid", u=p.user_id, rid=row["rid"])
    return {"discarded": 1 if n else 0}


def list_own(tx, p):
    """The person's own drafts of records they can still open: which record, when saved, whether it has since changed.
    No draft text. A draft of a record they can no longer open is not listed."""
    _own_request(p)
    rows = tx.all("SELECT d.rid, d.created_at, d.updated_at, d.base_modified_at, r.kind_id, r.id, r.modified_at "
                  "FROM oap.drafts d JOIN oap.records r ON r.rid = d.rid WHERE d.user_id = :u ORDER BY d.updated_at DESC",
                  u=p.user_id)
    open_ = S.readable_rids(tx, p, [r["rid"] for r in rows])
    kinds = {k.id: k for k in K.KINDS.values()}
    return [_shape(r, r, kinds[r["kind_id"]]) for r in rows if r["rid"] in open_]


def purge(tx):
    """Remove drafts abandoned longer than the lab's setting says; 0 or no setting means never. Returns how many."""
    v = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=RETENTION_SETTING)
    try:
        days = int(str(v).strip()) if v not in (None, "") else 0
    except ValueError:
        days = 0
    if days <= 0:
        return 0
    return tx.run("DELETE FROM oap.drafts WHERE updated_at < now() - make_interval(days => :d)", d=days)
