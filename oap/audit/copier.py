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
