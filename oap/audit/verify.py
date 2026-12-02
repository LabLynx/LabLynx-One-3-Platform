# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The audit chain verifier, behind the verify endpoint and the nightly checkpoint.

It recomputes every row's hash from the STORED columns, in Python, independently of the
database's own oap.audit_canonical, and checks the links:

    hash(row) = sha256(prev_hash || canonical(row))       the canonical form below
    prev_hash(row) = hash(the row before it, by id)        zero bytes for the first row

canonical(row) is the jsonb text of {v: 1, every stored column except prev_hash, hash and application},
with times as UTC 'YYYY-MM-DDTHH:MM:SS.ffffffZ'. A row with an application uses form 2, which is {v: 2,
those columns and application}; a row without one keeps form 1, so rows already chained verify unchanged.
jsonb writes object keys ordered by byte length, then
bytes, separated by ', ' and ': '; strings escape ", \\, \\b \\f \\n \\r \\t and other characters
below 0x20 as \\u00xx, and keep everything else as UTF-8. 'detail' is embedded as the database's
own jsonb text of the stored value (detail::text), which no session setting changes.

The hashes are unkeyed, so whoever owns the database could cut the newest rows or recompute the chain from any row, and
the chain alone would still hold. A checkpoint's timestamp token is what they cannot make: the authority signed it. So a
whole-chain walk also compares with the newest passing checkpoint that carries a token: the chain must still hold that
row with that hash, and the token must be over that hash and verify against the site's ts_cert. The answer says how far
that reaches. Rows newer than it have only the chain behind them, and that limit is accepted for now, as is that a
database owner can remove the newest checkpoint. A partial walk compares nothing. A site that changes its authority keeps
its older checkpoints: their tokens verify under a certificate it retired through the settings route, and they are reported
apart from the comparison. So does someone who owns the database and can append a row saying so, which the same limit covers.
"""
import datetime as dt
import hashlib

from ..db import sql_fragment

ZERO = b"\x00" * 32
FORM = 1
FORM_WITH_APPLICATION = 2
_ESC = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _str(s):
    out = []
    for ch in s:
        e = _ESC.get(ch)
        if e is not None:
            out.append(e)
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _utc(t):
    if t is None:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _val(v):
    """A value already in canonical text (RawJSON) or a Python scalar."""
    if v is None:
        return "null"
    if isinstance(v, RawJSON):
        return v.text
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    return _str(str(v))


class RawJSON:
    def __init__(self, text):
        self.text = text


def canonical(row):
    """The canonical text of one stored row (a dict with the column values; detail_text is
    detail::text as the database renders it, or None)."""
    application = row.get("application")
    obj = {
        "v": FORM if application is None else FORM_WITH_APPLICATION, "id": int(row["id"]), "at": _utc(row["at"]), "actor_kind": row["actor_kind"],
        "actor_user_id": row["actor_user_id"], "api_key_id": row["api_key_id"], "team_id": row["team_id"],
        "category": row["category"], "kind_id": row["kind_id"], "record_id": row["record_id"], "rid": row["rid"],
        "target": row["target"], "old_value": row["old_value"], "new_value": row["new_value"],
        "detail": RawJSON(row["detail_text"]) if row.get("detail_text") is not None else None,
        "request_id": str(row["request_id"]) if row["request_id"] is not None else None,
        "origin": row["origin"], "orig_at": _utc(row["orig_at"]),
    }
    if application is not None:
        obj["application"] = application
    keys = sorted(obj, key=lambda k: (len(k.encode("utf-8")), k.encode("utf-8")))
    return "{" + ", ".join("%s: %s" % (_str(k), _val(obj[k])) for k in keys) + "}"


def row_hash(prev_hash, row):
    return hashlib.sha256(bytes(prev_hash) + canonical(row).encode("utf-8")).digest()


_COLS_BEFORE_APPLICATION = ("id, at, actor_kind, actor_user_id, api_key_id, team_id, category, kind_id, record_id, rid, "
                            "target, old_value, new_value, detail::text AS detail_text, request_id::text AS request_id, "
                            "origin, orig_at, prev_hash, hash")
_COLS = _COLS_BEFORE_APPLICATION + ", application"


@sql_fragment
def _columns(tx):
    """What to read: _COLS, less application on a database or restored copy from before that column existed.
    Every row there is form 1, so the verifier reaches the same answer on either side of the migration."""
    has = tx.val("SELECT 1 FROM information_schema.columns WHERE table_schema = 'oap' AND table_name = 'audit_events' "
                 "AND column_name = 'application'")
    return _COLS if has else _COLS_BEFORE_APPLICATION


def verify(tx, from_id=None, to_id=None, batch=2000):
    """Walk the chain in id order. Returns {ok, checked, first_bad_id, reason, last_id, last_hash, anchored_upto_id,
    retired_upto_ids}.

    from_id starts the walk at that row and trusts the stored hash of the row before it (a
    partial check); the nightly job and the verify endpoint without parameters walk the whole chain.
    anchored_upto_id is the id the timestamped checkpoint reaches, or None when nothing anchors the chain, and
    retired_upto_ids is what checkpoints under a certificate the site has since retired reach."""
    after = 0
    prev = ZERO
    if from_id is not None:
        before = tx.one("SELECT id, hash FROM oap.audit_events WHERE id < :f ORDER BY id DESC LIMIT 1", f=int(from_id))
        if before is not None:
            after, prev = before["id"], bytes(before["hash"])
    checked, last_id = 0, None
    while True:
        params = {"a": after, "n": int(batch)}
        cond = "id > :a"
        if to_id is not None:
            cond += " AND id <= :t"
            params["t"] = int(to_id)
        rows = tx.all("SELECT " + _columns(tx) + " FROM oap.audit_events WHERE " + cond + " ORDER BY id LIMIT :n", **params)
        if not rows:
            break
        for r in rows:
            if bytes(r["prev_hash"]) != prev:
                return _bad(checked, r["id"], "prev_hash does not match the hash of the row before it", last_id, prev)
            if row_hash(prev, r) != bytes(r["hash"]):
                return _bad(checked, r["id"], "stored hash does not match the stored row", last_id, prev)
            prev = bytes(r["hash"])
            last_id = r["id"]
            checked += 1
        after = rows[-1]["id"]
    anchored, retired = None, []
    if from_id is None and to_id is None:
        bad_id, problem, anchored, retired = _compare(tx)
        if problem:
            return _bad(checked, bad_id, problem, last_id, prev)
    return {"ok": True, "checked": checked, "first_bad_id": None, "reason": None, "last_id": last_id,
            "last_hash": prev.hex() if last_id is not None else None, "anchored_upto_id": anchored, "retired_upto_ids": retired}


def _bad(checked, bad_id, reason, last_id, prev):
    return {"ok": False, "checked": checked, "first_bad_id": bad_id, "reason": reason, "last_id": last_id,
            "last_hash": prev.hex() if last_id is not None else None, "anchored_upto_id": None, "retired_upto_ids": []}


def _retired_certificates(tx, current):
    """Certificates the site once held and changed through the settings route. The change is a row in this chain, so what
    a forger put straight into the settings is not among them."""
    rows = tx.all("SELECT old_value FROM oap.audit_events WHERE category = 'config.update' AND target = 'ts_cert' AND old_value IS NOT NULL")
    return sorted({r["old_value"].strip() for r in rows if r["old_value"].strip()} - {current})


def _signed_under(token, digest, certificate):
    """Whether a token is over this hash and verifies against this certificate. One that cannot even be read does not."""
    from ..signing import tsa
    try:
        tsa.check(token, digest, ca_pem=certificate)
    except Exception:                       # noqa: BLE001
        return False
    return True


def _compare(tx):
    """(the bad id, what is wrong, the id the chain is anchored to, the ids of retired checkpoints). The checkpoints a passing
    run left with a token, newest first. Only a passing run counts, so what a failed run recorded is never compared against,
    and a token counts only while the site holds ts_cert: without it a token proves only that somebody signed it.

    Each must still match the chain. The newest whose token verifies under the current certificate anchors it. One that
    verifies under a retired certificate is reported apart, because a site changing its authority is no fault and the new
    authority has signed nothing yet. Any other token is a fault. With nothing retired, the newest alone is read."""
    from ..people import config as C
    current = (C.value(tx, "ts_cert") or "").strip()
    if not current:
        return None, None, None, []
    retired_certs = _retired_certificates(tx, current)
    marks = tx.all("SELECT upto_id, upto_hash, tsa_token FROM oap.audit_checkpoints WHERE verified_ok AND tsa_token IS NOT NULL "
                   "ORDER BY id DESC" + ("" if retired_certs else " LIMIT 1"))
    anchored, retired = None, []
    for mark in marks:
        token, digest = bytes(mark["tsa_token"]), bytes(mark["upto_hash"])
        held = tx.val("SELECT hash FROM oap.audit_events WHERE id = :i", i=mark["upto_id"])
        if held is None:
            return mark["upto_id"], "the chain no longer holds the row a timestamped checkpoint names", None, []
        if bytes(held) != digest:
            return mark["upto_id"], "the row a timestamped checkpoint names no longer has that hash", None, []
        if _signed_under(token, digest, current):
            anchored = mark["upto_id"] if anchored is None else anchored
        elif any(_signed_under(token, digest, c) for c in retired_certs):
            retired.append(mark["upto_id"])
        else:
            return mark["upto_id"], "a checkpoint's timestamp token is not good for its hash under the site's ts_cert", None, []
    return None, None, anchored, sorted(retired)


def last_checkpoint(tx):
    r = tx.one("SELECT id, upto_id, upto_hash, created_at, verified_ok, verify_note FROM oap.audit_checkpoints "
               "ORDER BY id DESC LIMIT 1")
    if r is None:
        return None
    from .. import timefmt
    return {"id": r["id"], "upto_id": r["upto_id"], "upto_hash": bytes(r["upto_hash"]).hex(),
            "created_at": timefmt.out(r["created_at"]), "verified_ok": 1 if r["verified_ok"] else 0,
            "note": r["verify_note"]}


NO_TSA_NOTE = "no timestamp authority configured: tsa_token not set"


def checkpoint(tx, result, note_suffix=NO_TSA_NOTE, tsa_token=None, extra_note=None):
    """Record a whole-chain verification (the nightly job, `oap audit-verify --checkpoint`).
    A passing run records the last row's id and hash. A failing one records the first bad id as a
    NEGATIVE upto_id: upto_id is unique, and a row that verified once and is
    altered later would otherwise collide with the passing checkpoint already kept for that id,
    so the failure would go unrecorded. A failure at the same id is recorded once.
    tsa_token is the RFC 3161 response over upto_hash (signing.service.checkpoint_token, asked for
    outside the transaction); without one the note says why, so a missing timestamp is never silent."""
    if result["ok"]:
        if result["last_id"] is None:
            return None
        upto, h, note = result["last_id"], bytes.fromhex(result["last_hash"]), "verified %d rows" % result["checked"]
    else:
        upto = -int(result["first_bad_id"])
        h = bytes.fromhex(result["last_hash"]) if result["last_hash"] else ZERO
        note = "FAILED at id %d: %s" % (result["first_bad_id"], result["reason"])
    if tsa_token:
        note += "; timestamped (RFC 3161)"
    elif note_suffix:
        note += "; " + note_suffix
    if extra_note:
        note += "; " + extra_note           # #103 R89 (6): the outside comparison wasn't complete
    return tx.val("INSERT INTO oap.audit_checkpoints (upto_id, upto_hash, verified_ok, verify_note, tsa_token) "
                  "VALUES (:u, :h, :ok, :n, :t) ON CONFLICT (upto_id) DO NOTHING RETURNING id",
                  u=upto, h=h, ok=bool(result["ok"]), n=note, t=tsa_token)


def head_hash(result):
    """The hash a checkpoint of this result records (for asking the authority before writing it)."""
    if result["ok"]:
        return bytes.fromhex(result["last_hash"]) if result["last_id"] is not None else None
    return bytes.fromhex(result["last_hash"]) if result["last_hash"] else ZERO
