# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The outside copy's setup test, `oap audit-copy-check` (#103 R87 (9)).

It stores one marked test object (setup-test/<time>-<sha>, never counted as a checkpoint) and proves:

* the add-only key can add it, and the verification key can list it, read it and see its lock;
* the object is locked in compliance mode for the full ten years from when the storage received it;
* everything R87 (4) and (5) bar is refused by the storage: the add-only key can't list, read an object or its lock,
  overwrite, delete, shorten a lock, add a restore record or add outside its place; the verification key can't add
  anything (a setup test, a checkpoint, a restore record, or outside its place), overwrite, delete or shorten a lock;
* after every try, the test object is still there, with one version and no deletion mark.

It cannot delete its test object. The result names the place, the time and each check, never a key, and goes in the
audit log; the command prints it for the installation record. It runs before first use, after any change to the place
or a key, and before handover, and an installation isn't handed over until it passes.
"""
import datetime as dt

from .. import db
from . import outside as O

CHECKS = ("add_only_key_adds", "verification_key_lists", "verification_key_reads", "locked_ten_years",
          "add_only_key_cannot_list", "add_only_key_cannot_read", "add_only_key_cannot_read_a_lock",
          "add_only_key_cannot_overwrite", "add_only_key_cannot_delete", "add_only_key_cannot_shorten_the_lock",
          "add_only_key_cannot_add_a_restore_record", "add_only_key_cannot_add_outside_its_place",
          "verification_key_cannot_add", "verification_key_cannot_add_a_checkpoint",
          "verification_key_cannot_add_a_restore_record", "verification_key_cannot_add_outside_its_place",
          "verification_key_cannot_overwrite", "verification_key_cannot_delete", "verification_key_cannot_shorten_the_lock",
          "test_object_unchanged")


def run(place, now=None):
    """{passed, where, at, name, checks: {check: pass|fail|unknown}, reason}. Never raises for a storage problem."""
    now = now or dt.datetime.now(dt.timezone.utc)
    checks = {k: "unknown" for k in CHECKS}
    out = {"passed": False, "where": place.where if place else None, "at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
           "name": None, "checks": checks, "reason": None}
    if place is None:
        out["reason"] = "the outside copy is not set up"
        return out
    data = O.setup_test_bytes(place.identity, now)
    name = O.stamped_name(O.SETUP_TEST, data, now)
    out["name"] = name
    problems = []

    def step(check, fn):
        try:
            checks[check] = "pass" if fn() else "fail"
        except O.CopyError as ex:
            checks[check] = "unknown"
            problems.append("%s: %s" % (check, ex))

    step("add_only_key_adds", lambda: place.adder.add(name, data, now=now) == "added")
    listing = {}

    def listed():
        listing.update(place.verifier.listing())
        return name in listing
    step("verification_key_lists", listed)
    step("verification_key_reads", lambda: place.verifier.read(name) == data)
    step("locked_ten_years", lambda: name in listing and place.verifier.lock(name).holds(listing[name].received_at, now=now))
    ap, vp = place.add_probe, place.verify_probe
    restore_name = O.stamped_name(O.RESTORE, data, now)
    if ap is not None:
        step("add_only_key_cannot_list", ap.list)
        step("add_only_key_cannot_read", lambda: ap.read(name))
        step("add_only_key_cannot_read_a_lock", lambda: ap.read_lock(name))
        step("add_only_key_cannot_overwrite", lambda: ap.overwrite(name, data))
        step("add_only_key_cannot_delete", lambda: ap.delete(name))
        step("add_only_key_cannot_shorten_the_lock", lambda: ap.shorten_lock(name))
        step("add_only_key_cannot_add_a_restore_record", lambda: ap.add(restore_name, data))
        step("add_only_key_cannot_add_outside_its_place", lambda: ap.add_elsewhere(data))
    if vp is not None:
        other = O.stamped_name(O.SETUP_TEST, data + b" ", now)
        step("verification_key_cannot_add", lambda: vp.add(other, data + b" "))
        cp = O.checkpoint_name(999999999999, data)          # a checkpoint name no installation reaches
        step("verification_key_cannot_add_a_checkpoint", lambda: vp.add(cp, data))
        step("verification_key_cannot_add_a_restore_record", lambda: vp.add(restore_name, data))
        step("verification_key_cannot_add_outside_its_place", lambda: vp.add_elsewhere(data))
        step("verification_key_cannot_overwrite", lambda: vp.overwrite(name, data))
        step("verification_key_cannot_delete", lambda: vp.delete(name))
        step("verification_key_cannot_shorten_the_lock", lambda: vp.shorten_lock(name))

    def unchanged():
        e = place.verifier.listing().get(name)
        return e is not None and e.versions == 1 and not e.delete_marker and place.verifier.read(name) == data
    step("test_object_unchanged", unchanged)
    out["passed"] = all(v == "pass" for v in checks.values())
    failed = [k for k, v in checks.items() if v == "fail"]
    if not out["passed"]:
        out["reason"] = "; ".join((["failed: " + ", ".join(failed)] if failed else []) + problems)
    return out


def record(pool, result):
    """The result in the audit log (R87 (9)). The place is named; no key is."""
    with pool.tx() as tx:
        tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))", p=db.jsonb({
            "actor_kind": "system", "category": "audit_copy.setup_test", "target": "audit_copy",
            "new_value": "passed" if result["passed"] else "failed",
            "detail": {"where": result["where"], "at": result["at"], "name": result["name"], "checks": result["checks"],
                       "reason": result["reason"]}}))
