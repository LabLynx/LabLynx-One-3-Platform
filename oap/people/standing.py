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


# THE INSTALLATION'S TIME ZONE AND ITS CHANGES (R113 (3)). The zone is OAP_TIMEZONE; unset, it is UTC, and every message
# that shows an end date says which zone it means (zone_label). A change moves no stored end date. The zone seen at the
# last start is kept in site_config; each start that finds a different one writes the change to the audit log, with the
# old and the new zone, and keeps the new one.
ZONE_SEEN = "installation_timezone_seen"


def zone_label():
    """The zone name every screen and message that shows an end date carries: 'UTC' when none is set."""
    return timefmt.zone().key


def end_date_text(valid_until):
    """An end date as a person is told it: the date and the zone it ends in ('2027-01-31 (UTC)')."""
    return "%s (%s)" % (valid_until.isoformat(), zone_label())


def note_zone(pool, zone_name):
    """At start: write a change of the installation's time zone to the audit log. Returns (old, new) when it changed,
    otherwise None. The first start records the zone: a first zone that is not UTC is a change from the UTC an unset zone
    means."""
    from ..audit import writer as audit
    with pool.tx() as tx:
        tx.run("SELECT pg_advisory_xact_lock(hashtext('installation_timezone'))")
        old = tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=ZONE_SEEN) or "UTC"
        known = tx.val("SELECT 1 FROM oap.site_config WHERE name = :n", n=ZONE_SEEN)
        if known and old == zone_name:
            return None
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v) ON CONFLICT (name) DO UPDATE SET value = :v",
               n=ZONE_SEEN, v=zone_name)
        if old == zone_name:
            return None
        audit.write(tx, audit.Actor(kind="system"), "config.update", target="installation_timezone", old=old,
                    new=zone_name, detail={"by": "start", "end_dates_moved": False})
        return old, zone_name


# WARNINGS BEFORE AN END DATE (R113 (4), (5)). Made from the stored dates by the first request on or after their day, read in
# the installation's time zone, so no job and no mail server has to work. An account whose end date is 7 days or less away
# gets the 7-day warning, any other within 30 days the 30-day one; each, for one end date, once (oap.end_date_warnings,
# migration 0034). Each warning is one audit row (the system, the account, the end date and the distance). The person's
# notice is shown at their next sign-in (notices, then notices_seen); the site administrators see the account in ending().
WARN_DAYS = (30, 7)
WARN_EVERY = 60            # seconds between the sweeps a request starts; a route that shows warnings makes its own


def warn_due(tx, today=None):
    """Make the warnings that are due. Returns the (user, end date, days) made now."""
    from ..audit import writer as audit
    today = today or timefmt.today()
    made = tx.rows(
        "INSERT INTO oap.end_date_warnings (user_id, valid_until, days) "
        "SELECT u.id, u.valid_until, CASE WHEN u.valid_until - CAST(:t AS date) <= 7 THEN 7 ELSE 30 END "
        "FROM oap.users u WHERE u.valid_until BETWEEN CAST(:t AS date) AND CAST(:t AS date) + 30 AND u.validated "
        "AND u.deleted_at IS NULL AND u.archived_at IS NULL "
        "ON CONFLICT ON CONSTRAINT end_date_warnings_once DO NOTHING RETURNING user_id, valid_until, days", t=today)
    for uid, until, days in made:
        audit.write(tx, audit.Actor(kind="system"), "user.end_date_warning", target="valid_until", new=until.isoformat(),
                    detail={"userid": uid, "days": days, "zone": zone_label()})
    return [tuple(r) for r in made]


def sweep_due(pool, now=None):
    """Whether a request should make the sweep now: not yet this minute, or the date (in the installation's zone) changed."""
    import time
    last = getattr(pool, "_warned", None)
    now = time.monotonic() if now is None else now
    return last is None or last[1] != timefmt.today() or now - last[0] >= WARN_EVERY


def maybe_warn(pool, now=None):
    """What a request starts, before it is answered: the sweep, at most once a minute for this pool and again whenever the
    date changes. Never raises: a request does not fail because a warning could not be made; the next one makes it."""
    import time
    if not sweep_due(pool, now):
        return False
    today = timefmt.today()
    now = time.monotonic() if now is None else now
    pool._warned = (now, today)
    try:
        with pool.tx() as tx:
            warn_due(tx, today)
    except Exception:  # noqa: BLE001
        pool._warned = None
        return False
    return True


def _notice(r, today):
    left = (r["valid_until"] - today).days
    return {"id": r["id"], "kind": "end_date", "days": r["days"], "valid_until": r["valid_until"].isoformat(),
            "zone": zone_label(), "days_left": left,
            "message": "Your account ends on %s. After that you can't sign in. Ask your site administrator if you need "
                       "more time." % end_date_text(r["valid_until"])}


def notices(tx, user_id, today=None):
    """The person's notices not yet shown (a read: the request that arrived made the warnings that were due)."""
    today = today or timefmt.today()
    return [_notice(r, today) for r in tx.all(
        "SELECT w.id, w.valid_until, w.days FROM oap.end_date_warnings w JOIN oap.users u ON u.id = w.user_id "
        "WHERE w.user_id = :u AND w.notice_shown_at IS NULL AND u.valid_until = w.valid_until ORDER BY w.id", u=user_id)]


def notices_seen(tx, user_id, ids):
    """The person has seen these notices; each is shown once. Returns how many were marked."""
    return tx.run("UPDATE oap.end_date_warnings SET notice_shown_at = now() WHERE user_id = :u AND notice_shown_at IS NULL "
                  "AND id = ANY(CAST(:i AS bigint[]))", u=user_id, i=[int(i) for i in ids])


def ending(tx, today=None):
    """For the site administrators' Overview: every account warned whose end date has not passed, soonest first."""
    today = today or timefmt.today()
    return [{"userid": r["id"], "email": r["email"], "valid_until": r["valid_until"].isoformat(), "zone": zone_label(),
             "days_left": (r["valid_until"] - today).days, "warned_days": r["days"]}
            for r in tx.all("SELECT u.id, u.email, u.valid_until, min(w.days) AS days FROM oap.users u "
                            "JOIN oap.end_date_warnings w ON w.user_id = u.id AND w.valid_until = u.valid_until "
                            "WHERE u.valid_until >= CAST(:t AS date) AND u.deleted_at IS NULL AND u.archived_at IS NULL "
                            "GROUP BY u.id, u.email, u.valid_until ORDER BY u.valid_until, u.id", t=today)]
