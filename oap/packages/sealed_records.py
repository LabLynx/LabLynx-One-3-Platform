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
MAX_SEAL = 64 * 1024                  # the Host reads at most this much of a seal (oap_host/sealed_list.py)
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
        out["seal"] = base64.b64encode(bytes(row["seal"])).decode("ascii") if row["seal"] is not None else None
    return out


_COLS = ("id, kind, fingerprint, body, seal, handed_in_by, handed_in_at, approved_by, approved_at, host_result, host_reason, "
         "host_checked_at")


def _row(tx, record_id, lock=False):
    row = tx.one("SELECT " + _COLS + " FROM oap.sealed_records WHERE id = :i" + (" FOR UPDATE" if lock else ""),
                 i=record_id)
    if row is None:
        raise errors.not_found("No sealed record has this id.")
    return row


def _seal_bytes(text):
    """The seal's exact bytes from base64: one JSON object of at most MAX_SEAL bytes. The Host checks what it says."""
    if not isinstance(text, str) or not text or len(text) > MAX_SEAL * 4 // 3 + 4:
        raise errors.bad("seal is the seal's exact bytes in base64, at most %d bytes." % MAX_SEAL)
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise errors.bad("seal is not base64.")
    if not data or len(data) > MAX_SEAL:
        raise errors.bad("seal is empty or larger than %d bytes." % MAX_SEAL)
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        parsed = None
    if not isinstance(parsed, dict):
        raise errors.bad("A record's seal is one JSON object.")
    return data


def hand_in(tx, actor, principal, body):
    """Step 1. body: {kind: 'oap' | 'stack', record: the record's exact bytes in base64, seal: its seal's exact bytes in
    base64}. Nothing else is taken. The Host checks the seal (work list D.4151); LabLynx OAP only keeps it."""
    signed_in_site_administrator(principal)
    if not isinstance(body, dict) or set(body) != {"kind", "record", "seal"}:
        raise errors.bad("The body is {kind, record, seal}: kind is 'oap' or 'stack', record is the record's exact bytes "
                         "in base64 and seal is its seal's exact bytes in base64. Nothing else is taken.")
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
    seal = _seal_bytes(body["seal"])
    fp = fingerprint_of(data)
    if tx.val("SELECT 1 FROM oap.sealed_records WHERE fingerprint = :f", f=fp):
        raise errors.conflict("A record with this fingerprint was handed in before.")
    rid = tx.val("INSERT INTO oap.sealed_records (kind, fingerprint, body, seal, handed_in_by) VALUES (:k, :f, :b, :s, :u) "
                 "RETURNING id", k=kind, f=fp, b=data, s=seal, u=principal.user_id)
    audit.write(tx, actor, "sealed_record.handed_in", target="sealed_record", new=rid,
                detail={"kind": kind, "fingerprint": fp, "seal_fingerprint": fingerprint_of(seal),
                        "handed_in_by": principal.user_id})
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


# ---------------------------------------------------------------------------- the Host's checked list of the records
# #111 R4, R67 (1) (c), R73 (4); #103 R115 (3): the Host checks each of the installation's two sealed records (LabLynx OAP's
# release record and 3's stack record) and reports their fingerprints and the exact list of the active state they give:
# each sealed Core and Entries package by name, version, manifest fingerprint and the permissions 3's stack record allows
# it, and LabLynx OAP by its version. LabLynx OAP uses only that list (record.sealed_listed, record.package_listed) and
# never a license answer. A report is taken only from the Host's key, and only when both fingerprints are approved here:
# the first records by the person who checked the setup record (#103 R93 (12), kept as its one audit entry), a later
# record by this route's two site administrators and the Host's own check ('accepted' above). The list is kept as one
# value of oap.site_config, which no site setting route reads or changes (people/config.py); each report replaces it and
# is one audit entry naming both fingerprints and the list.
LIST_SETTING = "sealed_checked_list"
LIST_MOST = 8
LIST_KEYS = {"records", "list"}
ENTRY_KEYS = {"app", "version", "manifest_fingerprint", "permissions"}
_NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\Z")                    # oap_host/package.py NAME
_VERSION = re.compile(r"^\d{1,6}(\.\d{1,6}){0,3}\Z", re.ASCII)       # oap_host/package.py VERSION
_PERMISSION = re.compile(r"^api:[a-z][a-z0-9_]*\.(read|write)\Z")  # oap_host/package.py PERMISSION
FIRST_RECORDS_AUDIT = "setup.first_records_approved"


def approved_fingerprints(tx, kind):
    """The fingerprints of kind's records ('oap' or 'stack') approved on this installation: the first record, approved by
    the person who checked the setup record (#103 R93 (12)), and each later record the route above accepted."""
    fps = {r["fingerprint"] for r in tx.all("SELECT fingerprint FROM oap.sealed_records WHERE kind = :k "
                                            "AND host_result = 'checked'", k=kind)}
    for r in tx.all("SELECT detail->>:f AS fp FROM oap.audit_events WHERE category = :c",
                    f=kind + "_fingerprint", c=FIRST_RECORDS_AUDIT):
        if r["fp"]:
            fps.add(r["fp"])
    return fps


def _bad_list(why):
    return errors.bad("The body is {records: {oap, stack}, list: [{app, version, manifest_fingerprint, permissions}]}: %s. "
                      "Nothing was changed." % why)


def _entry(e):
    from .manifest import PLATFORM
    if not isinstance(e, dict) or set(e) != ENTRY_KEYS:
        raise _bad_list("each entry names exactly app, version, manifest_fingerprint and permissions")
    app, version, fp, perms = e["app"], e["version"], e["manifest_fingerprint"], e["permissions"]
    if not isinstance(app, str) or not _NAME.match(app) or len(app) > 64:
        raise _bad_list("app is a package name")
    if not isinstance(version, str) or not _VERSION.match(version):
        raise _bad_list("version is an exact version")
    if not isinstance(perms, list) or not all(isinstance(x, str) and _PERMISSION.match(x) for x in perms) \
            or perms != sorted(set(perms)):
        raise _bad_list("permissions is a sorted list of names such as api:entries.write, each once")
    if app == PLATFORM:
        if fp is not None or perms:
            raise _bad_list("LabLynx OAP is listed by its version alone: no manifest fingerprint, no permissions")
    elif not isinstance(fp, str) or not _HEX64.match(fp):
        raise _bad_list("a Core or Entries package is listed with its manifest fingerprint, 64 lowercase hex digits")
    return {"app": app, "version": version, "manifest_fingerprint": fp, "permissions": perms}


def report_list(tx, actor, principal, body):
    """The Host's key only. body: {records: {oap: fingerprint, stack: fingerprint}, list: [entry, ...]}, the checked
    list of the active state (#111 R73 (4)). Replaces the list kept before."""
    from .manifest import PLATFORM
    if not (principal.limit and principal.limit.get("role") == "host"):
        raise errors.forbidden("Only LabLynx OAP Host reports the checked list of the sealed records.")
    if not isinstance(body, dict) or set(body) != LIST_KEYS:
        raise _bad_list("records and list, and nothing else")
    recs, rows = body["records"], body["list"]
    if not isinstance(recs, dict) or set(recs) != set(KINDS) or not all(isinstance(recs[k], str) and _HEX64.match(recs[k])
                                                                         for k in KINDS):
        raise _bad_list("records names the fingerprint of each of the two records, 64 lowercase hex digits")
    if recs["oap"] == recs["stack"]:
        raise _bad_list("the two records can't have the same fingerprint")
    if not isinstance(rows, list) or not rows or len(rows) > LIST_MOST:
        raise _bad_list("list holds 1 to %d entries" % LIST_MOST)
    listed = [_entry(e) for e in rows]
    if len({e["app"] for e in listed}) != len(listed):
        raise _bad_list("the active state lists each package once")
    if PLATFORM not in {e["app"] for e in listed}:
        raise _bad_list("the active state lists LabLynx OAP's version")
    for kind in KINDS:
        if recs[kind] not in approved_fingerprints(tx, kind):
            raise errors.conflict("The %s record %s isn't approved on this installation (#103 R93 (12), R115 (3)). Nothing "
                                  "was changed." % (kind, recs[kind]))
    kept = {"records": {k: recs[k] for k in KINDS}, "list": sorted(listed, key=lambda e: e["app"])}
    text = json.dumps(kept, sort_keys=True, separators=(",", ":"))
    was = checked_list(tx)
    tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, "
           "is_secret = false, value_enc = NULL, updated_at = now()", n=LIST_SETTING, v=text)
    audit.write(tx, actor, "sealed_record.checked_list", target="sealed_record", new=kept["records"]["stack"],
                detail={**kept, "previous": was["records"] if was else None})
    return kept


def checked_list(tx):
    """The Host's latest checked list, or None when it has reported none."""
    raw = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=LIST_SETTING)
    if not raw:
        return None
    try:
        kept = json.loads(raw)
    except ValueError:
        return None
    return kept if isinstance(kept, dict) and set(kept) == LIST_KEYS else None


def allowed_permissions(tx, app):
    """#103 R115 (3), #111 R67 (1) (c): the permissions 3's stack record allows app, when the Host's checked list (with
    both records still approved here) names app at any version; else None (app isn't a sealed Core or Entries package of
    this installation, or no list has been reported). Lock on or off, no such package has a permission its record
    doesn't list (work list D.4153)."""
    kept = checked_list(tx)
    if kept is None or any(kept["records"].get(k) not in approved_fingerprints(tx, k) for k in KINDS):
        return None
    found = [e for e in kept["list"] if e.get("app") == app]
    if not found:
        return None
    return sorted(set().union(*(set(e.get("permissions") or ()) for e in found)))


def listed(tx, app, version):
    """The entry of the Host's checked list for exactly this package and version, or None. A list whose records are no
    longer both approved here lists nothing."""
    kept = checked_list(tx)
    if kept is None:
        return None
    if any(kept["records"].get(k) not in approved_fingerprints(tx, k) for k in KINDS):
        return None
    for e in kept["list"]:
        if e.get("app") == app and e.get("version") == version:
            return e
    return None
