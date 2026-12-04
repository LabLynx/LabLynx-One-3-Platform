# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The one approved route for a later sealed record (#103 R115 (3), #111 R67 (1) (c)).

A later 3 stack record ('stack') or LabLynx OAP release record ('oap') reaches an installation only this way:

    1. a site administrator, in their own signed-in session, hands in the record's exact bytes;
    2. a different site administrator, in their own signed-in session, approves its exact fingerprint (the SHA-256 of
       those bytes, as 64 lowercase hex digits);
    3. LabLynx OAP Host checks the record's seal, its approval and its matching fingerprint, and reports what it found.

Only then is the record accepted. The site administrator right is the permission. No API key (a person's own, a
site-scope key, an application's, a grant's or the Host's), application, unit or application session can hand a record
in or approve one, and the Host only checks and reports. LabLynx OAP never reads a record's content and never a license:
it keeps the bytes and their fingerprint, and accepting a record changes no customer record and gives no package any
permission. Every act is one audit entry naming the record's kind and fingerprint, who did it and the result. A row is
never removed.

These routes work while the installation write lock is on (R115 (3), marked 'open') and while read_only is on (R44
names the two sealed records among the routes it allows). Each keeps its own permission and approval.
"""
import base64
import binascii
import hashlib
import json
import re

from .. import errors
from ..audit import writer as audit

KINDS = ("oap", "stack")
MAX_RECORD = 4 * 1024 * 1024
_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
OWN_SESSION = "A sealed record is handed in and approved only by a site administrator in their own signed-in session."
STATES = ("handed_in", "approved", "accepted", "refused")


def signed_in_site_administrator(p):
    """R115 (3): the site administrator right, in the person's own signed-in session; no key of any kind, no application
    acting for the person, no application session, no grant's key."""
    if p.via != "session" or p.api_key_id or p.limit or p.acting or p.app_session or p.grant is not None or p.job:
        raise errors.forbidden(OWN_SESSION)
    if not p.is_sysadmin:
        raise errors.forbidden(OWN_SESSION)


def fingerprint_of(data):
    return hashlib.sha256(data).hexdigest()


def _state(row):
    if row["host_result"] == "checked":
        return "accepted"
    if row["host_result"] == "refused":
        return "refused"
    return "approved" if row["approved_by"] is not None else "handed_in"


def _out(row, with_body=False):
    out = {"id": row["id"], "kind": row["kind"], "fingerprint": row["fingerprint"], "state": _state(row),
           "handed_in_by": row["handed_in_by"], "handed_in_at": row["handed_in_at"].isoformat(),
           "approved_by": row["approved_by"],
           "approved_at": row["approved_at"].isoformat() if row["approved_at"] else None,
           "host_result": row["host_result"], "host_reason": row["host_reason"],
           "host_checked_at": row["host_checked_at"].isoformat() if row["host_checked_at"] else None}
    if with_body:
        out["record"] = base64.b64encode(bytes(row["body"])).decode("ascii")
    return out


_COLS = ("id, kind, fingerprint, body, handed_in_by, handed_in_at, approved_by, approved_at, host_result, host_reason, "
         "host_checked_at")


def _row(tx, record_id, lock=False):
    row = tx.one("SELECT " + _COLS + " FROM oap.sealed_records WHERE id = :i" + (" FOR UPDATE" if lock else ""),
                 i=record_id)
    if row is None:
        raise errors.not_found("No sealed record has this id.")
    return row


def hand_in(tx, actor, principal, body):
    """Step 1. body: {kind: 'oap' | 'stack', record: the record's exact bytes in base64}. Nothing else is taken."""
    signed_in_site_administrator(principal)
    if not isinstance(body, dict) or set(body) != {"kind", "record"}:
        raise errors.bad("The body is {kind, record}: kind is 'oap' or 'stack', record is the record's exact bytes in "
                         "base64. Nothing else is taken.")
    kind, text = body["kind"], body["record"]
    if kind not in KINDS:
        raise errors.bad("This route takes only a LabLynx OAP release record ('oap') or a 3 stack record ('stack').")
    if not isinstance(text, str) or not text or len(text) > MAX_RECORD * 4 // 3 + 4:
        raise errors.bad("record is the record's exact bytes in base64, at most %d bytes." % MAX_RECORD)
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise errors.bad("record is not base64.")
    if not data or len(data) > MAX_RECORD:
        raise errors.bad("record is empty or larger than %d bytes." % MAX_RECORD)
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise errors.bad("A sealed record is one JSON object.")
    if not isinstance(parsed, dict):
        raise errors.bad("A sealed record is one JSON object.")
    fp = fingerprint_of(data)
    if tx.val("SELECT 1 FROM oap.sealed_records WHERE fingerprint = :f", f=fp):
        raise errors.conflict("A record with this fingerprint was handed in before.")
    rid = tx.val("INSERT INTO oap.sealed_records (kind, fingerprint, body, handed_in_by) VALUES (:k, :f, :b, :u) "
                 "RETURNING id", k=kind, f=fp, b=data, u=principal.user_id)
    audit.write(tx, actor, "sealed_record.handed_in", target="sealed_record", new=rid,
                detail={"kind": kind, "fingerprint": fp, "handed_in_by": principal.user_id})
    return _out(_row(tx, rid))


def approve(tx, actor, principal, record_id, body):
    """Step 2. body: {fingerprint}, the exact fingerprint the approver compared. A different site administrator."""
    signed_in_site_administrator(principal)
    if not isinstance(body, dict) or set(body) != {"fingerprint"}:
        raise errors.bad("The body is {fingerprint}: the record's exact fingerprint. Nothing else is taken.")
    row = _row(tx, record_id, lock=True)
    if row["approved_by"] is not None:
        raise errors.conflict("This record was approved before.")
    if row["handed_in_by"] == principal.user_id:
        raise errors.forbidden("The site administrator who handed the record in can't approve it; a different site "
                               "administrator does.")
    fp = body["fingerprint"]
    if not isinstance(fp, str) or not _HEX64.match(fp) or fp != row["fingerprint"]:
        raise errors.OAPError(422, "The fingerprint isn't this record's exact fingerprint. Nothing was approved.")
    tx.run("UPDATE oap.sealed_records SET approved_by = :u, approved_at = clock_timestamp() WHERE id = :i",
           u=principal.user_id, i=record_id)
    audit.write(tx, actor, "sealed_record.approved", target="sealed_record", new=record_id,
                detail={"kind": row["kind"], "fingerprint": row["fingerprint"], "handed_in_by": row["handed_in_by"],
                        "approved_by": principal.user_id})
    return _out(_row(tx, record_id))


def host_check(tx, actor, principal, record_id, body):
    """Step 3, the Host's key only. body: {fingerprint, result: 'checked' | 'refused', reason?}. 'checked' says the Host
    checked the record's seal, its approval and its matching fingerprint; only an approved record can be checked, and a
    report that names another fingerprint is refused and changes nothing."""
    if not (principal.limit and principal.limit.get("role") == "host"):
        raise errors.forbidden("Only LabLynx OAP Host reports what it found in a sealed record.")
    if not isinstance(body, dict) or not {"fingerprint", "result"} <= set(body) <= {"fingerprint", "result", "reason"}:
        raise errors.bad("The body is {fingerprint, result, reason?}: result is 'checked' or 'refused'.")
    result, reason = body["result"], body.get("reason")
    if result not in ("checked", "refused"):
        raise errors.bad("result is 'checked' or 'refused'.")
    if reason is not None and (not isinstance(reason, str) or len(reason) > 500):
        raise errors.bad("reason is text of at most 500 characters.")
    if result == "refused" and not (reason or "").strip():
        raise errors.bad("A refused record needs its reason.")
    row = _row(tx, record_id, lock=True)
    if row["approved_by"] is None:
        raise errors.conflict("This record isn't approved yet, so the Host can't have checked its approval.")
    if row["host_result"] is not None:
        raise errors.conflict("The Host reported on this record before.")
    if body["fingerprint"] != row["fingerprint"]:
        raise errors.OAPError(422, "The Host's report names another fingerprint. Nothing was changed.")
    tx.run("UPDATE oap.sealed_records SET host_result = :r, host_reason = :w, host_checked_at = clock_timestamp() "
           "WHERE id = :i", r=result, w=reason, i=record_id)
    audit.write(tx, actor, "sealed_record.accepted" if result == "checked" else "sealed_record.refused",
                target="sealed_record", new=record_id,
                detail={"kind": row["kind"], "fingerprint": row["fingerprint"], "handed_in_by": row["handed_in_by"],
                        "approved_by": row["approved_by"], "result": result, "reason": reason})
    return _out(_row(tx, record_id))


def read_all(tx):
    """Every record handed in, newest first, with its bytes (the Host checks them; a site administrator compares them)."""
    return [_out(r, with_body=True) for r in tx.all("SELECT " + _COLS + " FROM oap.sealed_records ORDER BY id DESC")]
