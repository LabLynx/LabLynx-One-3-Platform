# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The last-administrator rule (#103 R92 (2)): before anyone is locked out.

THE RULE. At least one site administrator who is active and has no end date always remains, and at least two should
be active. The platform refuses any change that would leave none: removing the right, archiving or deleting the account,
removing or archiving its last active membership, setting or changing an end date, or changing an approval. It checks in
the SAME transaction as the change, by any route and for any person.

ACTIVE, for this rule: the account isn't archived or deleted, is approved (oap.users.validated), isn't past its end date
(R113: the end of that day in the installation's zone) and has at least one membership that isn't archived. An
administrator with an end date counts as active until it passes, and never as the one that must remain.

TWO AT ONCE. check_after() takes one advisory lock for the rest of the transaction BEFORE it counts. A second change
that touches an administrator waits at that lock; when the first commits, the second counts again (READ COMMITTED reads
a new view for each statement) and sees both changes, so the two can't both pass.

A change calls was_admin() before it changes anything, then check_after() once it has; check_after() raises the refusal and
the transaction, rolled back, leaves nothing changed.
"""
from .. import errors, timefmt

LOCK = 0x6F617031          # 'oap1'; one id for the last-administrator rule
WORDS = ("This would leave the site with no active site administrator who has no end date. Make another person an "
         "active site administrator without an end date first.")

_ACTIVE = ("u.is_sysadmin AND u.archived_at IS NULL AND u.deleted_at IS NULL AND u.validated "
           "AND (u.valid_until IS NULL OR u.valid_until >= :today) "
           "AND EXISTS (SELECT 1 FROM oap.memberships m WHERE m.user_id = u.id AND NOT m.is_archived)")


def counts(tx):
    """(active administrators, those of them with no end date)."""
    r = tx.one("SELECT count(*) AS active, count(*) FILTER (WHERE u.valid_until IS NULL) AS permanent "
               "FROM oap.users u WHERE " + _ACTIVE, today=timefmt.today())
    return int(r["active"]), int(r["permanent"])


def state(tx):
    """What Overview shows (X-25): the counts and whether the rule is met. Reads only."""
    active, permanent = counts(tx)
    return {"active": active, "without_end_date": permanent, "ok": active >= 2 and permanent >= 1,
            "words": None if active >= 2 and permanent >= 1 else
            "Fewer than two site administrators are active, or none of them is without an end date. Add another "
            "site administrator."}


def was_admin(tx, *user_ids):
    """Whether any of these accounts is a site administrator now (before the change)."""
    ids = sorted({int(u) for u in user_ids if u is not None})
    return bool(ids) and bool(tx.val("SELECT 1 FROM oap.users WHERE id = ANY(CAST(:i AS integer[])) AND is_sysadmin LIMIT 1", i=ids))


def check_after(tx, touched=True):
    """Call once the change is made, in the same transaction. touched: the change involved a site administrator (before
    or after). Waits for any other such change to finish, then refuses (403) if none would remain."""
    if not touched:
        return
    tx.val("SELECT pg_advisory_xact_lock(:k)", k=LOCK)
    if counts(tx)[1] < 1:
        raise errors.forbidden(WORDS)


def record_check(tx, actor):
    """A change to the sign-in settings checks that at least two administrators are still active and one has no end date,
    and writes the result to the audit log (R92 (2)). It never refuses the change: a lockout is mended by changing these
    settings, so Overview says so (state()) and the change goes on. Returns state()."""
    from ..audit import writer as audit
    st = state(tx)
    audit.write(tx, actor, "admin.rule_check", target="site_administrators", new="ok" if st["ok"] else "fewer",
                detail={"active": st["active"], "without_end_date": st["without_end_date"]})
    return st
