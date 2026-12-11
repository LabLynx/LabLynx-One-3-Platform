# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Putting an older database back on record: `oap audit-restore-record` (#103 R90 (d)).

An older database looks the same as tampering: the place still holds copies of the checkpoints that were lost, so a
whole-chain verification fails. The loss stays a failure until it's on record. After people approve the restore as a
controlled change, the person who holds the restore key adds one restore record. It names the copy identity, the time,
the reason, who approved it and who did it, the newest checkpoint kept (or that there was none), and every copy set
aside, by its exact name. It can set aside only copies of checkpoints newer than the one kept.

The restore key is given for this one use and never kept: it is read from the file named on the command line, used for
one add, and never written to a setting, the database, a log or an answer. No API route and no add-only key can add a
restore record. The act is also written to the audit log. From then on every answer shows each restore record and how
many copies it set aside, so the history never looks unbroken.
"""
import datetime as dt

from .. import db
from . import outside as O


def prepare(pool, place, reason, approved_by, done_by, now=None):
    """(name, bytes, record) for the database as it is now. Raises CopyError when the place can't be listed."""
    for what, v in (("reason", reason), ("approved_by", approved_by), ("done_by", done_by)):
        if not (v or "").strip():
            raise ValueError("a restore record needs %s" % what)
    if approved_by.strip().lower() == done_by.strip().lower():
        raise ValueError("the person who approved the restore and the person who did it must be named apart")
    now = now or dt.datetime.now(dt.timezone.utc)
    listing = place.verifier.listing()
    with pool.tx(readonly=True) as tx:
        kept = tx.val("SELECT max(id) FROM oap.audit_checkpoints")
    aside = sorted(n for n in listing if (O.parse_name(n) or ("",))[0] == O.CHECKPOINT
                   and (kept is None or O.parse_name(n)[1] > int(kept)))
    data = O.restore_record_bytes(place.identity, now, reason.strip(), approved_by.strip(), done_by.strip(),
                                  int(kept) if kept is not None else None, aside)
    name = O.stamped_name(O.RESTORE, data, now)
    return name, data, {"name": name, "kept_checkpoint_id": kept, "set_aside": aside, "at": now.isoformat()}


def add(pool, restore_adder, name, data, record):
    """Add the record with the restore key, then put the act in the audit log."""
    outcome = restore_adder.add(name, data)
    with pool.tx() as tx:
        tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))", p=db.jsonb({
            "actor_kind": "system", "category": "audit_copy.restore_record", "target": "audit_copy",
            "new_value": name, "detail": {"kept_checkpoint_id": record["kept_checkpoint_id"],
                                          "set_aside": len(record["set_aside"]), "outcome": outcome}}))
    return outcome


def adder_from_key_file(cfg, key_file):
    """The restore key's side, for this one use. The key file's path is given on the command line, never a setting."""
    s = O.settings_from(cfg)
    if s is None:
        raise ValueError("the outside copy is not set up")
    if key_file in (s.add_key_file, s.verify_key_file):
        raise ValueError("the restore key is never one of the installation's own keys")
    if isinstance(s, O.ServiceSettings):
        # The hosted route (#103 v43 R87 (6)): a third lablynxone-api key, kind restore, for this one use.
        key = O.read_service_key(key_file)
        if key in (O.read_service_key(s.add_key_file), O.read_service_key(s.verify_key_file)):
            raise ValueError("the restore key is never one of the installation's own keys")
        verifier = O.ServiceVerifier(O.ServiceLink(s.service, O.read_service_key(s.verify_key_file)), s.identity)
        return O.ServiceRestoreAdder(O.ServiceLink(s.service, key), confirm=verifier.confirm)
    if key_file in (s.add_key_file, s.verify_key_file):
        raise ValueError("the restore key is never one of the installation's own keys")
    ak, sk = O.read_key(key_file)
    if ak in (O.read_key(s.add_key_file)[0], O.read_key(s.verify_key_file)[0]):
        raise ValueError("the restore key is never one of the installation's own keys")
    return O.RestoreAdder(O._Link(s.endpoint, s.bucket, s.region, O.base_of(s), ak, sk))
