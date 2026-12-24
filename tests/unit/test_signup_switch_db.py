# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Free sign-up switch (#152 R13, plan line T4) against the real scratch database, end to end: the switch is moved
through the site settings API as a site administrator (PATCH /api/v2/config), and people sign in through HTTP and the
local test identity provider (tests/saml_idp_local.py). Nothing here reaches a live site.

  * the shipped default reads off (no stored setting: the API, the sign-up code and the admin screen's choice agree);
  * off: a sign-up attempt is refused with the closed message and leaves no account, team, membership, app list or
    audit row;
  * test only: an address on the marked test list signs up and gets a team of their own; one not on it is refused with
    the closed message and leaves nothing;
  * on: a new address not on any list signs up;
  * every position change is a config.update audit row with the old and new position and the site administrator who
    made it; a wrong position or a wrong address is refused and stores and audits nothing; a team administrator and a
    read-only key cannot move the switch.
"""
import itertools
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.auth import signup  # noqa: E402
from test_signup import account, open_site, put, sign_in  # noqa: E402,F401
from test_signup_team_db import NOTHING, rows_for  # noqa: E402
from test_sso import app, cfg, idp  # noqa: E402,F401

FREE_APP = "lab-app"       # an app id the tests' site offers free


@pytest.fixture(autouse=True)
def _free_apps_named(pool):
    """The site names the app a new Free team may use (free_signup_apps): the Platform names no product of its own."""
    put(pool, "free_signup_apps", FREE_APP)
    yield
    put(pool, "free_signup_apps", None)

_n = itertools.count(1)
CLOSED = signup.CLOSED
CLOSED_HINT = signup.CLOSED_HINT


def new_email(tag="new"):
    return "%s%d@signup-switch.test" % (tag, next(_n))


@pytest.fixture
def switch_site(pool, open_site):
    """A site as shipped for Free sign-up: no free_signup setting stored, and the old make-an-account-at-sign-in
    setting off, as on the Teams site."""
    put(pool, "saml_user_default", None)
    put(pool, "free_signup", None)
    put(pool, "free_signup_test_addresses", None)
    yield open_site
    put(pool, "free_signup", None)
    put(pool, "free_signup_test_addresses", None)


def move(client, world, who="sys", **settings):
    return client.patch("/api/v2/config", json=settings, headers=world.h(who))


def switch_audit(pool, since):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT actor_kind, actor_user_id, target, old_value, new_value FROM oap.audit_events "
                      "WHERE id > :s AND category = 'config.update' AND target LIKE 'free\\_signup%' ORDER BY id",
                      s=since)


def last_audit_id(pool):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT coalesce(max(id), 0) FROM oap.audit_events")


def assert_closed(r):
    assert r.status_code == 403, (r.status_code, r.text)
    assert CLOSED in r.text and CLOSED_HINT in r.text, r.text


def assert_own_team(pool, email):
    acct = account(pool, email)
    assert acct is not None and len(acct["teams"]) == 1
    m = acct["teams"][0]
    assert m["is_owner"] and m["is_admin"]
    with pool.tx(readonly=True) as tx:
        assert signup.team_apps(tx, m["team_id"]) == [FREE_APP]
    return m["team_id"]


def test_shipped_default_reads_off(client, world, pool, switch_site):
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.site_config WHERE name = 'free_signup'") == 0
        assert signup.free_mode(tx) == "off"
    c = client.get("/api/v2/config", headers=world.h("sys")).json()
    assert c["free_signup"] == "off" and c["free_signup_test_addresses"] == ""
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                            "admin", "js", "providers.js"), encoding="utf-8").read()
    for position in ("'off'", "'test'", "'on'"):           # the admin screen offers the three positions by these values
        assert "[%s," % position in src


def test_off_refuses_with_the_closed_message_and_creates_nothing(app, idp, client, world, pool, switch_site):
    for email in (new_email("off"), new_email("off")):
        _b, r = sign_in(app, idp, email)
        assert_closed(r)
        assert rows_for(pool, email) == NOTHING
    # off stored explicitly reads and acts the same
    assert move(client, world, free_signup="off").status_code == 200
    email = new_email("off")
    _b, r = sign_in(app, idp, email)
    assert_closed(r)
    assert rows_for(pool, email) == NOTHING


def test_test_only_admits_the_marked_list_and_refuses_everyone_else(app, idp, client, world, pool, switch_site):
    listed, other = new_email("listed"), new_email("other")
    r = move(client, world, free_signup="test only", free_signup_test_addresses="  %s ,\nnot-signing@up.test " % listed.upper())
    assert r.status_code == 200, r.text
    assert r.json()["free_signup"] == "test"
    assert r.json()["free_signup_test_addresses"] == "%s\nnot-signing@up.test" % listed
    _b, r = sign_in(app, idp, other)
    assert_closed(r)
    assert rows_for(pool, other) == NOTHING
    _b, r = sign_in(app, idp, listed)
    assert r.status_code == 302, r.text
    assert_own_team(pool, listed)


def test_on_admits_a_new_address_and_every_change_is_audited_with_who(app, idp, client, world, pool, switch_site):
    since = last_audit_id(pool)
    sysadmin = world.users["sys"]
    assert move(client, world, free_signup="test", free_signup_test_addresses="a@signup-switch.test").status_code == 200
    assert move(client, world, free_signup="on").status_code == 200
    email = new_email("on")
    _b, r = sign_in(app, idp, email)
    assert r.status_code == 302, r.text
    assert_own_team(pool, email)
    assert move(client, world, free_signup="off").status_code == 200
    assert move(client, world, free_signup="off").status_code == 200     # no change: no row
    rows = [(a["actor_kind"], a["actor_user_id"], a["target"], a["old_value"], a["new_value"])
            for a in switch_audit(pool, since)]
    assert rows == [
        ("apikey", sysadmin, "free_signup", "off", "test"),
        ("apikey", sysadmin, "free_signup_test_addresses", "", "a@signup-switch.test"),
        ("apikey", sysadmin, "free_signup", "test", "on"),
        ("apikey", sysadmin, "free_signup", "on", "off"),
    ], rows
    # back at off, the next new address is refused again
    late = new_email("late")
    _b, r = sign_in(app, idp, late)
    assert_closed(r)
    assert rows_for(pool, late) == NOTHING


@pytest.mark.parametrize("settings, words", [
    ({"free_signup": "open"}, "give off, test or on"),
    ({"free_signup": ""}, "give off, test or on"),
    ({"free_signup_test_addresses": "someone@lab.test, not an address"}, "is not an email address"),
    ({"free_signup_apps": "lab-app, Not An App!"}, "is not an app id"),
])
def test_a_wrong_value_is_refused_and_stores_and_audits_nothing(client, world, pool, switch_site, settings, words):
    since = last_audit_id(pool)
    r = move(client, world, **settings)
    assert r.status_code == 400 and words in r.json()["message"], r.text
    assert switch_audit(pool, since) == []
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.site_config WHERE name LIKE 'free\\_signup%' "
                      "AND name <> 'free_signup_apps'") == 0          # the app list is the tests' own (FREE_APP)


def test_only_a_site_administrator_moves_the_switch(client, world, pool, switch_site):
    since = last_audit_id(pool)
    assert move(client, world, who="admin", free_signup="on").status_code == 403
    assert move(client, world, who="alice", free_signup="on").status_code == 403
    assert move(client, world, who="alice_ro", free_signup="on").status_code == 403
    assert switch_audit(pool, since) == []
    with pool.tx(readonly=True) as tx:
        assert signup.free_mode(tx) == "off"
