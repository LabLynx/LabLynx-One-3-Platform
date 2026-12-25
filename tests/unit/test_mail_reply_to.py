# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Reply-To address on the site's outgoing mail (site setting mail_reply_to; D.5781, asked for by the mail server's
owner so replies to notifications@ go to a no-reply mailbox). Empty as shipped: no Reply-To header. A site
administrator sets one email address; anything else is refused and nothing is stored."""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from oap import mail  # noqa: E402
from oap import errors  # noqa: E402
from oap.people import config  # noqa: E402
from test_signup_switch_db import last_audit_id, move  # noqa: E402,F401
from test_sso import app  # noqa: E402,F401

BASE_CFG = {"mail_from": "notifications@example.test"}


def test_no_reply_to_header_when_none_is_set():
    m = mail.build(dict(BASE_CFG), "someone@example.test", "Hello", "text")
    assert m["Reply-To"] is None and m["From"] == "notifications@example.test"
    m = mail.build(dict(BASE_CFG, reply_to=""), "someone@example.test", "Hello", "text")
    assert m["Reply-To"] is None


def test_the_reply_to_header_carries_the_setting():
    m = mail.build(dict(BASE_CFG, reply_to="no-reply@example.test"), "someone@example.test", "Hello", "text")
    assert m["Reply-To"] == "no-reply@example.test"
    assert m["From"] == "notifications@example.test"


def test_a_bad_stored_value_never_reaches_a_header():
    m = mail.build(dict(BASE_CFG, reply_to="a@b.test\r\nBcc: x@y.test"), "someone@example.test", "Hello", "text")
    assert m["Reply-To"] is None and m["Bcc"] is None


def test_the_setting_takes_one_address_or_empty():
    assert config._reply_to("no-reply@example.test") == "no-reply@example.test"
    assert config._reply_to("  no-reply@example.test ") == "no-reply@example.test"
    assert config._reply_to("") is None and config._reply_to(None) is None
    for bad in ("not an address", "a@b.test, c@d.test", "a@b.test\nBcc: x@y.test", "x" * 250 + "@b.test", "@b.test"):
        try:
            config._reply_to(bad)
        except errors.OAPError as e:
            assert "mail_reply_to" in str(e) + repr(getattr(e, "args", ""))
        else:
            raise AssertionError("accepted %r" % bad)


def test_a_site_administrator_sets_it_and_the_mail_settings_carry_it(client, world, pool):
    since = last_audit_id(pool)
    assert move(client, world, mail_reply_to="no-reply@example.test").status_code == 200
    assert client.get("/api/v2/config", headers=world.h("sys")).json()["mail_reply_to"] == "no-reply@example.test"
    assert move(client, world, mail_reply_to="two@a.test three@b.test").status_code == 400
    with pool.tx(readonly=True) as tx:
        rows = tx.all("SELECT new_value FROM oap.audit_events WHERE id > :s AND category = 'config.update' "
                      "AND target = 'mail_reply_to' ORDER BY id", s=since)
        assert [r["new_value"] for r in rows] == ["no-reply@example.test"]
        assert mail._rows(tx)["mail_reply_to"]["value"] == "no-reply@example.test"
    assert move(client, world, mail_reply_to="").status_code == 200
    assert client.get("/api/v2/config", headers=world.h("sys")).json()["mail_reply_to"] in ("", None)  # cleared: no Reply-To
