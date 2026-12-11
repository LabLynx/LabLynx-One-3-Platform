# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Work list D.3215, #103 R124 (John Jones, Home 1380 q741, 2026-12-10): a site administrator emails every active person
on the installation, as 2.x's Sysadmin panel does ("Can send a mass email to all users", its 5.6 Sysadmin guide).

POST /api/v2/oap/mail/everyone {subject, text, confirm_recipients}. Only a site administrator; a team administrator, a
member, a site-scope key and an application are refused. The first request (no confirm_recipients, or a number that is
no longer right) sends nothing and answers 409 with the number of people it would reach (X-OAP-Recipients); the same
request with that number queues one message per active person through the site's mail queue (the outbox the worker
sends). Active means not deleted, not archived, approved and not past an end date. One audit entry records who sent it,
the subject and how many people it reached; a refusal records nothing and queues nothing. A repeat under the same
request number sends nothing again. With no mail server set up it is refused. With read_only on it is refused."""
import uuid

import pytest

URL = "/api/v2/oap/mail/everyone"
BODY = {"subject": "Planned downtime Saturday", "text": "The site is down from 8 to 10 AM Saturday."}


@pytest.fixture(scope="module", autouse=True)
def people(world, pool):
    """Beside the world's six active people: one archived, one waiting for approval, one past an end date, one deleted
    and one whose end date is today (still active through today)."""
    with pool.tx() as tx:
        for email, extra in (("archived@example.com", "archived_at = now()"), ("waiting@example.com", "validated = false"),
                             ("expired@example.com", "valid_until = current_date - 2"),
                             ("deleted@example.com", "deleted_at = now()"), ("today@example.com", "valid_until = :today")):
            uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, 'X', 'Y', true) "
                         "RETURNING id", e=email)
            tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=world.teams["C"])
            from oap import timefmt
            tx.run("UPDATE oap.users SET " + extra + " WHERE id = :u", u=uid, today=timefmt.today())
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('smtp_address', 'mail.example.invalid') "
               "ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value")
    yield
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = 'smtp_address'")


ACTIVE = sorted(["sys@example.com", "admin@example.com", "alice@example.com", "bob@example.com", "bea@example.com",
                 "out@example.com", "today@example.com"])


def _outbox(pool, subject=BODY["subject"]):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT to_address, subject, body_text FROM oap.email_outbox WHERE subject = :s ORDER BY to_address",
                      s=subject)


def _audit(pool):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT * FROM oap.audit_events WHERE category = 'mail.everyone' ORDER BY id")


def test_only_a_site_administrator_may_send_it(client, world, pool):
    for who in ("admin", "alice", "sys_site", "alice_ro"):
        r = client.post(URL, json=dict(BODY, confirm_recipients=len(ACTIVE)), headers=world.h(who))
        assert r.status_code == 403, (who, r.text)
    assert _outbox(pool) == [] and _audit(pool) == []


def test_bad_bodies_are_refused(client, world, pool):
    h = world.h("sys")
    for body in ({}, {"subject": "x"}, {"text": "x"}, {"subject": "a\nb", "text": "x"}, {"subject": " ", "text": "x"},
                 {"subject": "x", "text": " "}, {"subject": "x", "text": "y", "confirm_recipients": "seven"}):
        assert client.post(URL, json=body, headers=h).status_code == 400, body
    assert _outbox(pool) == [] and _audit(pool) == []


def test_the_first_request_says_how_many_and_sends_nothing(client, world, pool):
    h = world.h("sys")
    for body in (BODY, dict(BODY, confirm_recipients=len(ACTIVE) + 1)):
        r = client.post(URL, json=body, headers=h)
        assert r.status_code == 409, r.text
        assert r.headers["x-oap-recipients"] == str(len(ACTIVE))
        assert str(len(ACTIVE)) in r.json()["message"]
    assert _outbox(pool) == [] and _audit(pool) == []


def test_read_only_refuses_it(client, world, pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        r = client.post(URL, json=dict(BODY, confirm_recipients=len(ACTIVE)), headers=world.h("sys"))
        assert r.status_code in (403, 503), r.text
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")
    assert _outbox(pool) == [] and _audit(pool) == []


def test_the_write_lock_refuses_it(client, world, pool, cfg):
    from conftest import open_write_lock
    from oap import writelock
    open_write_lock(cfg, "now")
    try:
        r = client.post(URL, json=dict(BODY, confirm_recipients=len(ACTIVE)), headers=world.h("sys"))
        assert r.status_code == 403 and writelock.LOCKED_MESSAGE in r.text, r.text
    finally:
        open_write_lock(cfg)
    assert _outbox(pool) == [] and _audit(pool) == []


def test_no_mail_server_refuses_it(client, world, pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '' WHERE name = 'smtp_address'")
    try:
        r = client.post(URL, json=dict(BODY, confirm_recipients=len(ACTIVE)), headers=world.h("sys"))
        assert r.status_code == 400 and "mail server" in r.json()["message"]
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = 'mail.example.invalid' WHERE name = 'smtp_address'")
    assert _outbox(pool) == [] and _audit(pool) == []


def test_confirmed_it_queues_one_message_per_active_person_and_is_audited_once(client, world, pool):
    number = str(uuid.uuid4())
    h = dict(world.h("sys"), **{"X-OAP-Request-Number": number})
    r = client.post(URL, json=dict(BODY, confirm_recipients=len(ACTIVE)), headers=h)
    assert r.status_code == 202, r.text
    assert r.json()["recipients"] == len(ACTIVE)
    sent = _outbox(pool)
    assert [m["to_address"] for m in sent] == ACTIVE
    assert {(m["subject"], m["body_text"]) for m in sent} == {(BODY["subject"], BODY["text"])}
    rows = _audit(pool)
    assert len(rows) == 1
    assert rows[0]["actor_user_id"] == world.users["sys"]
    assert rows[0]["detail"]["recipients"] == len(ACTIVE) and rows[0]["detail"]["subject"] == BODY["subject"]
    # a repeat under the same request number sends nothing again
    r = client.post(URL, json=dict(BODY, confirm_recipients=len(ACTIVE)), headers=h)
    assert r.status_code == 202 and r.json()["recipients"] == len(ACTIVE)
    assert len(_outbox(pool)) == len(ACTIVE) and len(_audit(pool)) == 1
