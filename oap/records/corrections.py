# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Correcting a record entered on the wrong patient, subject or sample (#103 R104).

A person who can change a record asks for it to be corrected, and says why. Someone the lab approved (the site
administrators, and, when the lab's setting correction_approvers is team_admin, the administrators of the record's
team) approves or refuses it. Approving marks the record a wrong copy and nothing else: the record, its versions, its
signatures, its timestamps, its comments and its audit rows are left exactly as they were, and nothing here removes
anything (1.0.0 offers no full removal; a record that has a correction cannot be purged). From then on the permission
engine (perms/engine.py) closes the wrong copy to everyone except the lab's reviewers, in a read, a list, a search, an
export and a file. Each step is audited with who asked, who approved or refused, and why. Nobody approves their own
request.
"""
from .. import errors, timefmt
from ..audit import writer as audit
from ..perms import engine
from . import kinds as K
from . import service as S

MOST_CHARACTERS = 1000


def _own_request(p):
    if p.job or p.acting or p.limit or not p.user_id:
        raise errors.forbidden("A correction is asked for and decided by a person, not by an application.")


def _text(body, name, required):
    v = body.get(name) if isinstance(body, dict) else None
    if v is None or v == "":
        if required:
            raise errors.bad("Incorrect value for %s: say why, in at most %d characters" % (name, MOST_CHARACTERS))
        return None
    if not isinstance(v, str) or not v.strip() or len(v) > MOST_CHARACTERS:
        raise errors.bad("Incorrect value for %s: say why, in at most %d characters" % (name, MOST_CHARACTERS))
    return v.strip()


def _shape(r):
    kinds = {k.id: k for k in K.KINDS.values()}
    out = {"id": r["id"], "kind": K.own_name(kinds[r["kind_id"]]), "record": r["record_id"], "status": r["status"],
           "team": r["team_id"], "requested_by": r["requested_by"], "requested_at": timefmt.out(r["requested_at"]),
           "reason": r["reason"], "decided_by": r["decided_by"], "decided_at": timefmt.out(r["decided_at"]),
           "decision_reason": r["decision_reason"]}
    if r["replacement_rid"] is not None:
        out["replacement"] = {"kind": K.own_name(kinds[r["rep_kind_id"]]), "id": r["rep_id"]}
    return out


_SELECT = ("SELECT c.id, c.status, c.team_id, c.requested_by, c.requested_at, c.reason, c.replacement_rid, c.decided_by, "
           "c.decided_at, c.decision_reason, c.rid, r.kind_id, r.id AS record_id, rr.kind_id AS rep_kind_id, rr.id AS rep_id "
           "FROM oap.corrections c JOIN oap.records r ON r.rid = c.rid LEFT JOIN oap.records rr ON rr.rid = c.replacement_rid")


def _audit(tx, actor, category, row, kind, detail):
    audit.write(tx, actor, category, kind_id=kind.id, record_id=row["id"], rid=row["rid"], team_id=row["team_id"],
                target="record", detail=detail)


def ask(tx, p, actor, kind, rec_id, body):
    """Ask for a record to be corrected. Needs the right to change the record; works on a signed or locked record,
    because those are the ones whose evidence must stay."""
    _own_request(p)
    row = S.fetch(tx, p, kind, rec_id, full=False, for_update=True)
    engine.readable_or_raise(p, row, errors)
    S._check_can_write_key(p)
    if row["state"] == 3 or not engine.check(p, row, engine.WRITE):
        raise errors.forbidden()
    reason = _text(body, "reason", True)
    rep = None
    given = body.get("replacement_id") if isinstance(body, dict) else None
    if given not in (None, ""):
        if isinstance(given, bool) or not isinstance(given, int):
            raise errors.bad("Incorrect value for replacement_id: the id of the record that replaces this one")
        rep = S.fetch(tx, p, kind, given, full=False)
        if rep is None or rep["rid"] == row["rid"] or rep["state"] == 3 or not engine.check(p, rep, engine.READ):
            raise errors.bad("Incorrect value for replacement_id: no such record")
    if row["wrong_copy"]:
        raise errors.conflict("This record has already been corrected.")
    if tx.val("SELECT 1 FROM oap.corrections WHERE rid = :r AND status = 'requested'", r=row["rid"]):
        raise errors.conflict("A correction of this record is already waiting for a decision.")
    cid = tx.val("INSERT INTO oap.corrections (rid, team_id, requested_by, reason, replacement_rid) "
                 "VALUES (:r, :t, :u, :why, :rep) RETURNING id", r=row["rid"], t=row["team_id"], u=p.user_id, why=reason,
                 rep=rep["rid"] if rep else None)
    _audit(tx, actor, "correction.request", row, kind,
           {"correction": cid, "requested_by": p.user_id, "reason": reason,
            **({"replacement": rep["id"]} if rep else {})})
    return one(tx, p, cid)


def _may_decide(p, team_id):
    return not (p.acting or p.job or p.limit) and (p.is_sysadmin or team_id in p.review_teams)


def one(tx, p, cid):
    r = tx.one(_SELECT + " WHERE c.id = :i", i=cid)
    if r is None or not (_may_decide(p, r["team_id"]) or r["requested_by"] == p.user_id):
        raise errors.not_found()
    return _shape(r)


def decide(tx, p, actor, cid, approve, body):
    """Approve or refuse a waiting correction. Only the lab's approvers, never the person who asked."""
    _own_request(p)
    S._check_can_write_key(p)
    r = tx.one("SELECT c.id, c.rid, c.team_id, c.status, c.requested_by, c.reason, r.kind_id, r.id AS record_id "
               "FROM oap.corrections c JOIN oap.records r ON r.rid = c.rid WHERE c.id = :i FOR UPDATE OF c", i=cid)
    if r is None or not (_may_decide(p, r["team_id"]) or r["requested_by"] == p.user_id):
        raise errors.not_found()
    if not _may_decide(p, r["team_id"]):
        raise errors.forbidden("Only the people your lab approved to review corrections can decide one.")
    if r["requested_by"] == p.user_id:
        raise errors.forbidden("Someone else must decide a correction you asked for.")
    if r["status"] != "requested":
        raise errors.conflict("This correction has already been decided.")
    why = _text(body, "reason", not approve)
    tx.run("UPDATE oap.corrections SET status = :s, decided_by = :u, decided_at = now(), decision_reason = :why WHERE id = :i",
           s="approved" if approve else "refused", u=p.user_id, why=why, i=cid)
    if approve:
        tx.run("UPDATE oap.records SET wrong_copy = true WHERE rid = :r", r=r["rid"])
    kind = {k.id: k for k in K.KINDS.values()}[r["kind_id"]]
    row = {"id": r["record_id"], "rid": r["rid"], "team_id": r["team_id"]}
    _audit(tx, actor, "correction.approve" if approve else "correction.refuse", row, kind,
           {"correction": cid, "requested_by": r["requested_by"], "approved_by" if approve else "refused_by": p.user_id,
            "reason": r["reason"], **({"decision_reason": why} if why else {})})
    return one(tx, p, cid)


def listing(tx, p, status=None):
    """The corrections the person decides (every one for a site administrator, those of their teams for a reviewing team
    administrator) and the ones they asked for. No record content: which record, who, when and why."""
    _own_request(p)
    if status is not None and status not in ("requested", "approved", "refused"):
        raise errors.bad("Incorrect value for status: requested, approved or refused")
    rows = tx.all(_SELECT + " WHERE (CAST(:s AS text) IS NULL OR c.status = :s) AND (:sys OR c.requested_by = :u "
                  "OR c.team_id = ANY(CAST(:teams AS int[]))) ORDER BY c.id", s=status, sys=bool(p.is_sysadmin), u=p.user_id,
                  teams=sorted(p.review_teams))
    return [_shape(r) for r in rows]
