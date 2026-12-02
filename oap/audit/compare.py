# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Whole-chain verification with the outside copy (#103 R72, R89, R90 (d)).

The verify endpoint (X-03), `oap audit-verify` and the nightly job all call whole() and get the same comparison:

1. The place's full list is read FIRST, with the verification key. Then the database is read in one consistent view
   (one REPEATABLE READ snapshot). Then any checkpoint whose copy was not in the list is looked for again, so a
   checkpoint saved and copied during the run is not mistaken for tampering. (The other order would make a checkpoint
   saved and copied in between look like an extra copy.)
2. It checks: (a) the chain holds (R38); (b) every passing checkpoint's row is still in the chain with that hash;
   (c) the timestamp token check of R72; (d) every checkpoint row, its copy's bytes made again now, matches the name of
   a copy, and every copy not set aside by a restore record has its row; (e) no copy has a second version, a deletion
   mark, or a name no copy may have; (f) the newest copy, and the copy of the checkpoint that anchors the chain, read
   back with the right id, hash, result and token and are still locked for ten years.
3. The result is FAIL (anything checked was changed, missing from the database, unexpected or not valid), INCOMPLETE
   (nothing failed, but a needed comparison couldn't be made) or PASS (every comparison made and matched). A partial
   walk is PARTIAL and compares nothing. `ok` is true only for PASS, and only PASS says how far the chain is anchored.
"""
import datetime as dt
import json

from . import outside as O
from . import verify as V

PASS, FAIL, INCOMPLETE, PARTIAL, BACKUP = "PASS", "FAIL", "INCOMPLETE", "PARTIAL", "BACKUP"
CHECKS = ("chain", "checkpoints_in_chain", "timestamp", "copies_match", "copies_clean", "copies_read_back")
BEFORE_NOTE = ("The copies can't show what changed before they were stored, apart from what a checkpoint's own "
               "timestamp proves.")
NOT_ANCHORED = "The history isn't proved to be anchored."
NOTHING_ANCHORS = "Nothing anchors the chain: the site has no timestamp certificate (ts_cert)."


class _Findings:
    def __init__(self):
        self.checks = {k: "pass" for k in CHECKS}
        self.reasons = []

    def fail(self, check, why):
        self.checks[check] = "fail"
        self.reasons.append(why)

    def incomplete(self, check, why):
        if self.checks[check] != "fail":
            self.checks[check] = "incomplete"
        self.reasons.append(why)

    def result(self):
        vals = self.checks.values()
        return FAIL if "fail" in vals else INCOMPLETE if "incomplete" in vals else PASS


def _restore_records(place, listing, f):
    """The restore records in the place, read and checked. Returns ([record answer], {set-aside name}). A record that
    can't be read is INCOMPLETE; one that isn't valid fails verification and sets nothing aside."""
    out, aside = [], set()
    for name in sorted(n for n in listing if (O.parse_name(n) or ("",))[0] == O.RESTORE):
        try:
            data = place.verifier.read(name)
        except O.CopyError as ex:
            f.incomplete("copies_clean", "a restore record could not be read: %s" % ex)
            continue
        if data is None or not O.name_matches_bytes(name, data):
            f.fail("copies_clean", "a restore record does not match its name: %s" % name)
            continue
        try:
            rec = json.loads(data)
        except ValueError:
            f.fail("copies_clean", "a restore record is not valid: %s" % name)
            continue
        kept = rec.get("kept_checkpoint_id")
        names = rec.get("set_aside") or []
        ok = rec.get("copy_identity") == place.identity and rec.get("restore") is True and isinstance(names, list)
        for n in names if ok else []:
            p = O.parse_name(n) if isinstance(n, str) else None
            if p is None or p[0] != O.CHECKPOINT or (kept is not None and p[1] <= int(kept)) or n not in listing:
                ok = False
        if not ok:
            f.fail("copies_clean", "a restore record names a copy it may not set aside: %s" % name)
            continue
        aside.update(names)
        out.append({"name": name, "at": rec.get("at"), "reason": rec.get("reason"), "approved_by": rec.get("approved_by"),
                    "done_by": rec.get("done_by"), "kept_checkpoint_id": kept, "set_aside": len(names)})
    return out, aside


def _list(place):
    try:
        return place.verifier.listing(), None
    except O.CopyError as ex:
        return None, str(ex)


def whole(pool, place, from_id=None, to_id=None, backup=False, now=None, with_db=False):
    """The one comparison. Returns X-03's answer: every field it had, and result, checks and outside_copy. with_db: also
    the database walk's own result (for the checkpoint), as (answer, walk)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    partial = from_id is not None or to_id is not None
    listing, list_problem = (None, "the outside copy is not set up") if place is None else (
        (None, None) if partial else _list(place))
    with pool.tx(readonly=True, repeatable=True) as tx:
        res = V.verify(tx, from_id=from_id, to_id=to_id)
        rows = [] if partial else tx.all("SELECT id, upto_id, upto_hash, verified_ok, tsa_token, created_at "
                                         "FROM oap.audit_checkpoints ORDER BY id")
        moved = [] if partial else tx.all(
            "SELECT c.id, c.upto_id FROM oap.audit_checkpoints c LEFT JOIN oap.audit_events e ON e.id = c.upto_id "
            "WHERE c.verified_ok AND c.upto_id > 0 AND (e.id IS NULL OR e.hash <> c.upto_hash) ORDER BY c.id")
        last_cp = V.last_checkpoint(tx)
        has_cert = bool(_ts_cert(tx))
    base = {"ok": False, "checked": res["checked"], "first_bad_id": res["first_bad_id"], "reason": res["reason"],
            "last_id": res["last_id"], "anchored_upto_id": None, "retired_upto_ids": res["retired_upto_ids"],
            "last_checkpoint": last_cp}
    if partial:
        base.update(result=PARTIAL, checks={k: "not_checked" for k in CHECKS}, outside_copy=None,
                    anchor_note="A partial walk compares nothing and never says the chain is anchored.")
        base["checks"]["chain"] = "pass" if res["ok"] else "fail"
        return (base, res) if with_db else base

    f = _Findings()
    if not res["ok"]:
        f.fail("timestamp" if "checkpoint" in (res["reason"] or "") else "chain", res["reason"])
    for m in moved:
        f.fail("checkpoints_in_chain", "checkpoint %d names a row the chain no longer holds with that hash" % m["id"])

    oc = {"set_up": place is not None, "newest_copy": None, "uncopied_checkpoint_ids": [], "copying_began_at": None,
          "restore_records": [], "note": BEFORE_NOTE}
    by_row = {}
    if listing is None:
        f.incomplete("copies_match", list_problem)
        for k in ("copies_clean", "copies_read_back"):
            f.incomplete(k, list_problem)
        oc["uncopied_checkpoint_ids"] = None
    else:
        records, aside = _restore_records(place, listing, f)
        oc["restore_records"] = records
        copies = {}
        for name, e in listing.items():
            p = O.parse_name(name)
            if p is None:
                f.fail("copies_clean", "the place holds a name no copy may have: %s" % name)
                continue
            if e.versions != 1 or e.delete_marker:
                f.fail("copies_clean", "%s has %s" % (name, "a deletion mark" if e.delete_marker else "a second version"))
            if p[0] == O.CHECKPOINT:
                copies.setdefault(p[1], []).append(name)
        uncopied = []
        for r in rows:
            data = O.copy_bytes(place.identity, r)
            name = O.checkpoint_name(r["id"], data)
            by_row[r["id"]] = (r, data, name)
            if name in listing:
                continue
            if copies.get(int(r["id"])):
                f.fail("copies_match", "checkpoint %d differs from its outside copy" % r["id"])
            else:
                uncopied.append(r["id"])
        if uncopied:                       # copied during this run? look again before calling it missing
            again, problem = _list(place)
            if again is None:
                f.incomplete("copies_match", problem)
            else:
                still = []
                for cid in uncopied:
                    name = by_row[cid][2]
                    if name in again:
                        listing[name] = again[name]
                    elif any((O.parse_name(n) or ("", 0))[1] == cid for n in again if n.startswith(O.CHECKPOINT + "/")):
                        f.fail("copies_match", "checkpoint %d differs from its outside copy" % cid)
                    else:
                        still.append(cid)
                uncopied = still
            if uncopied:
                f.incomplete("copies_match", "%d checkpoint(s) have no outside copy yet" % len(uncopied))
        oc["uncopied_checkpoint_ids"] = uncopied
        newer = []
        for cid, names in sorted(copies.items()):
            for name in names:
                if cid in by_row or name in aside:
                    continue
                if backup and _older_than_backup(cid, by_row):
                    newer.append(cid)                 # made after this backup: listed, never failed (R90 (c))
                elif backup:
                    f.fail("copies_match", "the backup no longer holds checkpoint %d, which has an outside copy" % cid)
                else:
                    f.fail("copies_match", "the database no longer holds checkpoint %d, which has an outside copy" % cid)
        if backup:
            oc["newer_copies"] = sorted(set(newer))
        cp_times = [listing[n].received_at for n in listing if (O.parse_name(n) or ("",))[0] == O.CHECKPOINT
                    and listing[n].received_at is not None]
        oc["copying_began_at"] = min(cp_times).isoformat() if cp_times else None
        _read_back(place, listing, by_row, res, f, oc, now, upto=max(by_row) if backup and by_row else None)

    result = f.result()
    base["result"] = BACKUP if backup else result
    if backup:
        # The checks' outcome on the backup, in words that can't be read as the running installation's PASS.
        base["backup_result"] = {PASS: "MATCH", FAIL: "FAIL", INCOMPLETE: "INCOMPLETE"}[result]
    base["checks"] = f.checks
    base["outside_copy"] = oc
    base["ok"] = result == PASS and not backup
    if f.reasons and not base["reason"]:
        base["reason"] = "; ".join(f.reasons[:5])
    if result == PASS and not backup:
        base["anchored_upto_id"] = res["anchored_upto_id"]
        base["anchor_note"] = (NOTHING_ANCHORS if not has_cert else
                               "The chain is anchored up to %s." % res["anchored_upto_id"] if res["anchored_upto_id"]
                               else NOT_ANCHORED)
    else:
        base["anchor_note"] = NOT_ANCHORED if has_cert else NOTHING_ANCHORS
    if backup:
        base["backup_note"] = "BACKUP: this checks a restored copy, not the running installation. It writes nothing."
    base["covered_upto_id"] = _covered(by_row, listing, res) if result == PASS else None
    return (base, res) if with_db else base


def _older_than_backup(cid, by_row):
    """A copy newer than the newest checkpoint in a backup is listed, not failed (R90 (c))."""
    return not by_row or cid > max(by_row)


def _covered(by_row, listing, res):
    """The upto_id of the newest passing checkpoint whose copy is stored: rows newer have only the chain behind them."""
    best = None
    for cid, (r, _data, name) in by_row.items():
        if r["verified_ok"] and r["upto_id"] > 0 and listing is not None and name in listing:
            best = max(best or 0, r["upto_id"])
    return best


def _read_back(place, listing, by_row, res, f, oc, now, upto=None):
    """(f): the newest copy and the anchoring checkpoint's copy read back right and are still locked. upto: a backup's
    newest checkpoint; copies newer than it are not this check's."""
    cps = sorted((O.parse_name(n)[1], n) for n in listing if (O.parse_name(n) or ("",))[0] == O.CHECKPOINT
                 and (upto is None or O.parse_name(n)[1] <= upto))
    targets = []
    if cps:
        targets.append(cps[-1])
        e = listing[cps[-1][1]]
        oc["newest_copy"] = {"checkpoint_id": cps[-1][0],
                             "received_at": e.received_at.isoformat() if e.received_at else None}
    anchor = res.get("anchored_upto_id")
    if anchor:
        for cid, (r, _d, name) in by_row.items():
            if r["upto_id"] == anchor and r["verified_ok"] and r["tsa_token"]:
                if name in listing and (cid, name) not in targets:
                    targets.append((cid, name))
    for cid, name in targets:
        try:
            data = place.verifier.read(name)
            lock = place.verifier.lock(name)
        except O.CopyError as ex:
            f.incomplete("copies_read_back", "a copy could not be read back: %s" % ex)
            continue
        if data is None or not O.name_matches_bytes(name, data):
            f.fail("copies_read_back", "copy %s does not read back with the bytes its name holds" % name)
            continue
        row = by_row.get(cid)
        if row is not None and data != row[1]:
            f.fail("copies_read_back", "copy %s does not match checkpoint %d" % (name, cid))
            continue
        try:
            obj = json.loads(data)
        except ValueError:
            f.fail("copies_read_back", "copy %s is not valid" % name)
            continue
        if obj.get("checkpoint_id") != cid or obj.get("copy_identity") != place.identity:
            f.fail("copies_read_back", "copy %s names another checkpoint or installation" % name)
            continue
        if lock.mode is None and lock.until is None:
            f.incomplete("copies_read_back", "the lock of copy %s can't be confirmed" % name)
        elif not lock.holds(listing[name].received_at, now=now):
            f.fail("copies_read_back", "copy %s is not locked for ten years" % name)


def _ts_cert(tx):
    from ..people import config as C
    return (C.value(tx, "ts_cert") or "").strip()


def exit_code(answer):
    """`oap audit-verify`'s exit: 0 PASS, 1 FAIL, 2 INCOMPLETE (and BACKUP, PARTIAL: 0 when nothing failed)."""
    r = answer.get("result")
    if r == BACKUP:
        r = {"MATCH": PASS}.get(answer.get("backup_result"), answer.get("backup_result"))
    if r == PASS:
        return 0
    if r == FAIL:
        return 1
    if r == INCOMPLETE:
        return 2
    return 0 if answer.get("checks", {}).get("chain") != "fail" else 1


def checkpoint_result(answer, res_db):
    """What the nightly checkpoint records (R89 (6)). A FAIL is a failed run, whatever made it fail. After INCOMPLETE,
    a run whose chain and database checkpoints passed is saved as passing, with a note that the outside comparison
    wasn't complete; verified_ok then covers only those database checks."""
    out = dict(res_db)
    note = None
    if answer["result"] == FAIL and res_db["ok"]:
        out["ok"] = False
        out["first_bad_id"] = res_db["last_id"] or 1
        out["reason"] = answer["reason"] or "the outside comparison failed"
    elif answer["result"] == INCOMPLETE and res_db["ok"]:
        note = "the outside comparison was not complete; verified_ok covers only the chain and the database's checkpoints"
    return out, note


def open_place_safely(settings):
    """(place or None, why there is none). Settings that can't be opened count as no place: INCOMPLETE, never PASS."""
    try:
        place = O.open_place(settings)
    except ValueError as ex:
        return None, "the outside copy's settings can't be used: %s" % ex
    return place, None if place is not None else "the outside copy is not set up"


def run_and_checkpoint(pool, settings, write_checkpoint, copy_now):
    """The nightly job's and `oap audit-verify [--checkpoint]`'s work: the comparison, then (with write_checkpoint) the
    checkpoint row with the authority's token, then (with copy_now) the copy of every checkpoint that has none."""
    from ..signing import service as SG
    from . import copier
    place, _why = open_place_safely(settings)
    answer, res = whole(pool, place, with_db=True)
    if write_checkpoint:
        from .. import platform_step
        with pool.tx(readonly=True) as tx:
            held = platform_step.update_hold(tx)
        if held:                                   # R90 (e): an update is in progress; nothing is saved or copied
            answer["checkpoint_id"], answer["held_since"] = None, held
            return answer
        res_cp, extra = checkpoint_result(answer, res)
        h = V.head_hash(res_cp)
        token, why = None, None
        if h is not None:
            with pool.tx(readonly=True) as tx:
                auth = SG.authority_or_none(tx, settings)
            token, why = SG.checkpoint_token(auth, h)
        with pool.tx() as tx:
            answer["checkpoint_id"] = V.checkpoint(tx, res_cp, note_suffix=why, tsa_token=token, extra_note=extra)
        answer["timestamped"] = bool(token)
        if copy_now:
            answer["copy"] = copier.copy_pending(pool, place)
    return answer
