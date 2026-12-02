# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Copying checkpoints to the outside copy (#103 R88 (1) to (4)).

The worker copies a checkpoint as soon as its row is saved, and the audit-copy job every 15 minutes copies any that have
none. Which ones have none is found by comparing the place's list with oap.audit_checkpoints, never from a stored mark:
a mark would sit in the database, where its owner could change it. Every checkpoint is copied, passing or failed, oldest
first, exactly as it is (existing checkpoints too, on first setup).

Each copy is safe to repeat: the name is looked for first, the object is added only if absent (the storage refuses a
second object under a used name anyway), and it is read back with the verification key. It counts as stored only when
its bytes, name and lock are right. A run that stops part way is finished by the next one, with no lost or second copy.

When the storage can't be reached, refuses a key or isn't set up, nothing here raises: the run ends with a result that
says what happened, so the job finishes and the next try still runs. The checkpoint waits in the database meanwhile,
and nothing counts it as protected.
"""
import datetime as dt

from . import outside as O


def _rows(pool):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT id, upto_id, upto_hash, verified_ok, tsa_token FROM oap.audit_checkpoints ORDER BY id")


def copy_pending(pool, place, now=None):
    """Copy every checkpoint that has no copy. Returns {worked, reason, copied, pending, problems, newest_copy_at,
    first_copy_at}; worked is false when any copy that should exist is not stored now."""
    now = now or dt.datetime.now(dt.timezone.utc)
    if place is None:
        return {"worked": False, "reason": "the outside copy is not set up", "copied": 0, "pending": None, "problems": [],
                "newest_copy_at": None, "first_copy_at": None}
    try:
        listing = place.verifier.listing()
    except O.CopyError as ex:
        return {"worked": False, "reason": str(ex), "copied": 0, "pending": None, "problems": [],
                "newest_copy_at": None, "first_copy_at": None}
    by_id = {}
    for name in listing:
        p = O.parse_name(name)
        if p and p[0] == O.CHECKPOINT:
            by_id.setdefault(p[1], []).append(name)
    copied, pending, problems = 0, [], []
    for row in _rows(pool):
        data = O.copy_bytes(place.identity, row)
        name = O.checkpoint_name(row["id"], data)
        if name in listing:
            continue
        others = by_id.get(int(row["id"]))
        if others:
            # A copy of this checkpoint holds other bytes: the row changed after it was copied. That is for
            # verification to report as FAIL; adding a second copy would hide nothing and prove nothing.
            problems.append({"checkpoint_id": row["id"], "problem": "its copy holds other bytes than the row"})
            continue
        try:
            place.adder.add(name, data, now=now)
            back = place.verifier.read(name)
            lock = place.verifier.lock(name)
        except O.CopyError as ex:
            pending.append(row["id"])
            problems.append({"checkpoint_id": row["id"], "problem": str(ex)})
            continue
        if back != data:
            pending.append(row["id"])
            problems.append({"checkpoint_id": row["id"], "problem": "its copy reads back with other bytes"})
            continue
        if not lock.holds(now, now=now):
            pending.append(row["id"])
            problems.append({"checkpoint_id": row["id"], "problem": "its copy is not locked for ten years"})
            continue
        copied += 1
    times = [e.received_at for e in listing.values() if e.received_at is not None
             and (O.parse_name(e.name) or ("",))[0] == O.CHECKPOINT]
    newest = now if copied else (max(times) if times else None)
    first = min(times) if times else (now if copied else None)
    return {"worked": not pending and not problems, "reason": None if not pending and not problems else
            "%d checkpoint(s) have no stored copy" % len(set(pending)) if pending else "a copy does not match its row",
            "copied": copied, "pending": pending, "problems": problems,
            "newest_copy_at": newest.isoformat() if newest else None, "first_copy_at": first.isoformat() if first else None}


_RESULT_CODE = {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}


def metrics_text(tx):
    """The outside copy's lines for /metrics (#103 R88 (6)), from the worker's own finished jobs: the last whole-chain
    result (0 PASS, 1 FAIL, 2 INCOMPLETE) and when it ended, the checkpoints with no copy, the time of the newest copy,
    and whether the last try worked. A value with nothing behind it is left out, so monitoring sees it missing. They
    show problems; they never prove the history."""
    out = []
    v = tx.one("SELECT payload->'result'->>'result' AS r, extract(epoch FROM finished_at) AS t FROM oap.jobs "
               "WHERE kind = 'audit-verify' AND state = 'done' AND payload->'result' ? 'result' "
               "ORDER BY finished_at DESC, id DESC LIMIT 1")
    if v is not None and v["r"] in _RESULT_CODE:
        out.append("# TYPE oap_audit_whole_chain_result gauge\noap_audit_whole_chain_result %d\n" % _RESULT_CODE[v["r"]])
        out.append("# TYPE oap_audit_whole_chain_finished_seconds gauge\noap_audit_whole_chain_finished_seconds %d\n"
                   % int(float(v["t"])))
    # The last copy try: the audit-copy job's result, or the copy part of the nightly job's.
    c = tx.one("SELECT CASE WHEN kind = 'audit-copy' THEN payload->'result' ELSE payload->'result'->'copy' END AS c, "
               "finished_at FROM oap.jobs WHERE state = 'done' AND ((kind = 'audit-copy' AND payload ? 'result') OR "
               "(kind = 'audit-verify' AND jsonb_typeof(payload->'result'->'copy') = 'object')) "
               "ORDER BY finished_at DESC, id DESC LIMIT 1")
    total = int(tx.val("SELECT count(*) FROM oap.audit_checkpoints") or 0)
    waiting = None
    if c is None or c["c"] is None:
        uncopied = total
    else:
        res = c["c"]
        if res.get("worked"):
            waiting = 0
        elif isinstance(res.get("pending"), list):
            waiting = len(res["pending"])
        else:
            waiting = None
        newer = int(tx.val("SELECT count(*) FROM oap.audit_checkpoints WHERE created_at > :t", t=c["finished_at"]) or 0)
        uncopied = total if waiting is None else waiting + newer
        out.append("# TYPE oap_audit_copy_last_try_ok gauge\noap_audit_copy_last_try_ok %d\n" % (1 if res.get("worked") else 0))
        newest = res.get("newest_copy_at")
        if newest:
            t = dt.datetime.fromisoformat(newest)
            out.append("# TYPE oap_audit_copy_newest_seconds gauge\noap_audit_copy_newest_seconds %d\n" % int(t.timestamp()))
    oldest_wait = None
    if uncopied:
        if c is None or c["c"] is None or waiting is None:
            oldest_wait = tx.val("SELECT extract(epoch FROM now() - min(created_at)) FROM oap.audit_checkpoints")
        else:
            oldest_wait = tx.val("SELECT extract(epoch FROM now() - min(created_at)) FROM oap.audit_checkpoints "
                                 "WHERE created_at > :t OR id = ANY(CAST(:ids AS bigint[]))", t=c["finished_at"],
                                 ids=[int(i) for i in (c["c"].get("pending") or [])])
    held = tx.val("SELECT 1 FROM oap.site_config WHERE name = 'audit_update_hold'")
    out.append("# TYPE oap_audit_update_hold gauge\noap_audit_update_hold %d\n" % (1 if held else 0))   # R90 (e)
    out.append("# TYPE oap_audit_checkpoints_uncopied gauge\noap_audit_checkpoints_uncopied %d\n" % uncopied)
    if oldest_wait is not None:
        out.append("# TYPE oap_audit_checkpoint_oldest_wait_seconds gauge\noap_audit_checkpoint_oldest_wait_seconds %d\n"
                   % int(float(oldest_wait)))
    return "".join(out)


def state(tx):
    """The outside copy's state for X-25 and Overview (#103 R72, R88 (5), R90 (d)), from the worker's own finished
    jobs, never from the storage. It never changes whether the installation is healthy or ready."""
    v = tx.one("SELECT payload->'result' AS r, finished_at FROM oap.jobs WHERE kind = 'audit-verify' AND state = 'done' "
               "AND payload->'result' ? 'result' ORDER BY finished_at DESC, id DESC LIMIT 1")
    lines = metrics_text(tx)
    m = {ln.split()[0]: ln.split()[1] for ln in lines.splitlines() if ln and not ln.startswith("#")}
    r = (v or {}).get("r") or {}
    from .. import timefmt
    newest = m.get("oap_audit_copy_newest_seconds")
    return {"last_result": r.get("result"), "last_result_at": timefmt.out(v["finished_at"]) if v else None,
            "reason": r.get("reason"), "anchor_note": r.get("anchor_note"), "restore_records": r.get("restore_records"),
            "uncopied_checkpoints": int(m["oap_audit_checkpoints_uncopied"]),
            "last_copy_try_ok": None if "oap_audit_copy_last_try_ok" not in m else m["oap_audit_copy_last_try_ok"] == "1",
            "newest_copy_at": dt.datetime.fromtimestamp(int(newest), dt.timezone.utc).isoformat() if newest else None,
            "update_hold": m.get("oap_audit_update_hold") == "1"}
