# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Whether an account may be used now: approval and end dates (#103 R93 (4a), R113).

AT EVERY SIGN-IN AND ON EVERY REQUEST that uses a session, an API key or an application ticket, the person's state is read
from the database (auth/principal.load), never from a stored copy or the once-a-minute idle update, and the person must be
approved (oap.users.validated) and not past an end date (oap.users.valid_until). A person who fails is refused at that
request, and an open session ends at it (auth/sessions.resolve).

AN END DATE (R113 (3)) means the end of that day in the installation's time zone (timefmt.zone(), the site time zone of
R33 and R47): the account works through that day and is refused from the first moment of the next.

ONE MESSAGE (R113 (2)). A person whose account is waiting for approval or past its end date is told only that they can't
sign in, never which reason.

NEW ACCOUNTS WAIT while admin_validate is on (R113 (8), R93 (4a)): however an account for a person is made (a sign-in,
a site administrator), it starts waiting until a site administrator approves it. Only the server decides; nothing a
client or provider sends changes it. Turning the setting off approves nobody, and turning it on makes no existing account
wait. The two exceptions of R93 (4a) (the checked first administrator, made by start.py from the setup record, and the
exact replacement account an approved grant makes) are approved where they are made.
"""
from .. import timefmt

CANT_SIGN_IN = "You can't sign in to this site. Ask your site administrator."
SETTING = "admin_validate"


def in_standing(validated, valid_until, today=None):
    """True when an account is approved and its end date, if any, is today or later in the installation's time zone."""
    if not validated:
        return False
    if valid_until is None:
        return True
    return valid_until >= (today or timefmt.today())


def new_accounts_wait(tx):
    """Whether an account made now starts waiting for approval: admin_validate is on (stored '1')."""
    v = tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=SETTING)
    return str(v or "").strip() in ("1", "true", "on")
