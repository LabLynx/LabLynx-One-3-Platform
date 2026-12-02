# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Telling site administrators about the outside copy (#103 R88 (5)).

Every active site administrator is emailed when a copy can't be made or a whole-chain verification fails or is
incomplete: at the first finding, daily until it's fixed, and once when it's fixed. If email doesn't work, the same
state is still in the log, /metrics, the health answer and Overview. None of this ever makes the site unready or stops
anyone from signing in.

What was last sent is an audit log row (category audit_copy.alert, 'problem' or 'fixed'), so a restart neither repeats
nor forgets it. It decides only when to email; it proves nothing about the history.
"""
import datetime as dt

from .. import db, mail

DAILY = dt.timedelta(hours=24)
SUBJECT_PROBLEM = "LabLynx OAP: the audit log's outside copy needs attention"
SUBJECT_FIXED = "LabLynx OAP: the audit log's outside copy is working again"


def _latest(tx, kind, path):
    return tx.val("SELECT payload->'result'" + path + " FROM oap.jobs WHERE kind = :k AND state = 'done' "
                  "AND payload ? 'result' ORDER BY finished_at DESC, id DESC LIMIT 1", k=kind)


def problem_now(tx, verify_result=None, copy_result=None):
    """The problem in words, or None. A result passed in is the job's own, not yet saved; anything else is the last
    finished job's."""
    if verify_result is None:
        verify_result = _latest(tx, "audit-verify", "")
    if copy_result is None:
        a = tx.one("SELECT kind, payload->'result' AS r, finished_at FROM oap.jobs WHERE state = 'done' AND "
                   "((kind = 'audit-copy' AND payload ? 'result') OR (kind = 'audit-verify' AND "
                   "jsonb_typeof(payload->'result'->'copy') = 'object')) ORDER BY finished_at DESC, id DESC LIMIT 1")
        if a is not None:
            copy_result = a["r"] if a["kind"] == "audit-copy" else a["r"]["copy"]
    words = []
    if verify_result and verify_result.get("result") in ("FAIL", "INCOMPLETE"):
        words.append("the last whole-chain verification was %s: %s" % (verify_result["result"],
                                                                         verify_result.get("reason") or "no reason given"))
    if copy_result and not copy_result.get("worked"):
        words.append("a checkpoint copy couldn't be made: %s" % (copy_result.get("reason") or "no reason given"))
    return "; ".join(words) or None


def _admins(tx):
    return [r["email"] for r in tx.all(
        "SELECT email FROM oap.users WHERE is_sysadmin AND validated AND archived_at IS NULL AND deleted_at IS NULL "
        "AND (valid_until IS NULL OR valid_until >= current_date) ORDER BY id")]


def check(pool, log, verify_result=None, copy_result=None, now=None):
    """Send what is due. Returns 'problem', 'fixed' or None (nothing sent)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    with pool.tx() as tx:
        problem = problem_now(tx, verify_result, copy_result)
        last = tx.one("SELECT new_value, at FROM oap.audit_events WHERE category = 'audit_copy.alert' "
                      "ORDER BY id DESC LIMIT 1")
        if problem:
            log.error("audit copy problem", extra={"oap": {"event": "audit copy problem", "detail": {"problem": problem}}})
            due = last is None or last["new_value"] == "fixed" or now - last["at"] >= DAILY
            if not due:
                return None
            sent, subject = "problem", SUBJECT_PROBLEM
            text = ("The protection of this installation's audit log needs attention.\n\n%s\n\nUntil it's fixed, "
                    "checkpoints that have no outside copy are not protected against change by the database's owner. "
                    "People can keep working. See LabLynx OAP Admin's Overview, or run 'oap audit-verify'.\n"
                    "This message is repeated daily until it's fixed." % problem)
        else:
            if last is None or last["new_value"] != "problem":
                return None
            sent, subject = "fixed", SUBJECT_FIXED
            text = "The audit log's outside copy is working again, and the last whole-chain verification passed."
        admins = _admins(tx)
        for to in admins:
            mail.queue(tx, to, subject, text)
        tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))", p=db.jsonb({
            "actor_kind": "system", "category": "audit_copy.alert", "target": "audit_copy", "new_value": sent,
            "detail": {"to": len(admins), "problem": problem}}))
    return sent
