# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A notification email shows its times in the recipient's own time zone, named (work list D.5232; #103 v45 R126, the
person's time zone; John Jones, Home 1380 q743). The notification's own time and every time in it (a step's deadline, a
cancelled booking's start) are written in the zone the person chose, else the installation's, with the zone named, as
LabLynx.One's screens show them. What is stored does not change. Scratch databases only (conftest)."""
import datetime as dt
import logging

import pytest

from oap import timefmt
from oap.files import store as store_mod
from oap.worker import handlers, runner


@pytest.fixture(scope="module")
def wctx(cfg, pool):
    old = timefmt.zone().key
    timefmt.set_zone(cfg.timezone)            # as the worker sets it when it starts (runner.py): America/Chicago here
    yield runner.WorkerCtx(pool=pool, settings=cfg, store=store_mod.for_settings(cfg), log=logging.getLogger("oap.worker.test"))
    timefmt.set_zone(old)


def _mail_for(wctx, pool, who, zone, body):
    uid = None
    with pool.tx() as tx:
        uid = tx.val("SELECT id FROM oap.users WHERE email = :e", e=who)
        tx.run("UPDATE oap.users SET prefs = CASE WHEN CAST(:z AS text) IS NULL THEN coalesce(prefs, '{}'::jsonb) - 'time_zone' "
               "ELSE coalesce(prefs, '{}'::jsonb) || jsonb_build_object('time_zone', CAST(:z AS text)) END WHERE id = :u",
               z=zone, u=uid)
        tx.run("UPDATE oap.email_outbox SET attempts = 5 WHERE to_address = :e AND sent_at IS NULL", e=who)
        tx.val("INSERT INTO oap.notifications (user_id, category, body, send_email, created_at) VALUES "
               "(:u, 13, CAST(:b AS jsonb), true, :at) RETURNING id", u=uid, b=body,
               at=dt.datetime(2026, 1, 15, 12, 0, tzinfo=dt.timezone.utc))
    handlers.notify_email(wctx, {})
    with pool.tx() as tx:
        text = tx.val("SELECT body_text FROM oap.email_outbox WHERE to_address = :e AND attempts < 5 ORDER BY id DESC LIMIT 1", e=who)
        tx.run("UPDATE oap.email_outbox SET attempts = 5 WHERE to_address = :e AND sent_at IS NULL", e=who)
        tx.run("UPDATE oap.users SET prefs = coalesce(prefs, '{}'::jsonb) - 'time_zone' WHERE id = :u", u=uid)
    return text or ""


def test_a_person_with_their_own_zone_reads_every_time_in_it(wctx, pool, world):
    text = _mail_for(wctx, pool, "bob@example.com", "Asia/Tokyo",
                     '{"deadline": "2026-01-15 06:00:00", "start": "2026-07-15 06:00:00", "entity_id": 5}')
    assert "of 2026-01-15 21:00 GMT+9" in text, text            # the notification's own time (12:00 UTC)
    assert "deadline: 2026-01-15 21:00 GMT+9" in text, text      # site time (Chicago) in Tokyo, named
    assert "start: 2026-07-15 20:00 GMT+9" in text, text
    assert "entity_id: 5" in text and "UTC" not in text


def test_a_person_with_no_zone_of_their_own_reads_the_installations_named(wctx, pool, world):
    text = _mail_for(wctx, pool, "bob@example.com", None, '{"deadline": "2026-01-15 06:00:00"}')
    assert "of 2026-01-15 06:00 CST" in text, text
    assert "deadline: 2026-01-15 06:00 CST" in text, text


def test_what_is_stored_does_not_change(wctx, pool, world):
    _mail_for(wctx, pool, "bob@example.com", "Asia/Tokyo", '{"deadline": "2026-02-01 06:00:00"}')
    with pool.tx() as tx:
        body = tx.val("SELECT body FROM oap.notifications WHERE body->>'deadline' = '2026-02-01 06:00:00' ORDER BY id DESC LIMIT 1")
    assert body == {"deadline": "2026-02-01 06:00:00"}
