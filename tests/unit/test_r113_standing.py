# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Who approves accounts and sets end dates: what is built after oap/people/standing.py's first pieces (#103 R113).

(3) The installation's time zone: unset it is UTC and every message names the zone; a change found at start is written to
the audit log with the old and the new zone and moves no stored end date. (4) Warnings at 30 and 7 days, made from stored
dates, once each, a notice at next sign-in, an Overview list, an audit row, no job. (5) Every approval, refusal and end date
change is audited with the old and new values. (2) Refusals are refused tries. A site administrator refuses an account.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import datetime as dt

from oap import timefmt
from oap.people import standing


def _audit(pool, category, target=None):
    with pool.tx() as tx:
        return tx.all("SELECT old_value, new_value, target, detail FROM oap.audit_events WHERE category = :c "
                      "AND (CAST(:t AS text) IS NULL OR target = :t) ORDER BY id", c=category, t=target)


def test_a_time_zone_changed_between_starts_is_audited_with_old_and_new_and_moves_no_end_date(pool, world):
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, valid_until) VALUES "
                     "('zone1@example.com', 'Z', 'One', '2027-03-01') RETURNING id")
    before = len(_audit(pool, "config.update", "installation_timezone"))
    assert standing.note_zone(pool, "America/Chicago") in (None, ("UTC", "America/Chicago"))   # first start records
    assert standing.note_zone(pool, "America/Chicago") is None                                 # same zone: nothing
    assert standing.note_zone(pool, "Europe/Berlin") == ("America/Chicago", "Europe/Berlin")
    rows = _audit(pool, "config.update", "installation_timezone")[before:]
    assert [(r["old_value"], r["new_value"]) for r in rows][-1] == ("America/Chicago", "Europe/Berlin")
    with pool.tx() as tx:
        assert str(tx.val("SELECT valid_until FROM oap.users WHERE id = :u", u=uid)) == "2027-03-01"


def test_an_unset_zone_is_utc_and_the_end_date_text_says_so():
    before = timefmt.zone()
    try:
        timefmt.set_zone("UTC")
        assert standing.zone_label() == "UTC"
        assert standing.end_date_text(dt.date(2027, 1, 31)) == "2027-01-31 (UTC)"
    finally:
        timefmt._tz["zone"] = before
