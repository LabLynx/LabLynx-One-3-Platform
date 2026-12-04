# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform and the local test identity provider on a private PostgreSQL server (no network)
# oap-vocabulary: compatibility-api - reads and changes site settings through the Compatibility API (Charter Article 8)
"""A81 for 3 alone (#103 R111, R78): a first sign-in makes a minimal account, by the platform's own account rules.

Every clause of A81 that concerns the platform alone is proved by tests/unit/test_signup.py, end to end against the local
test identity provider: one minimal account in the named team only (not a team admin or owner, not a site administrator,
not write-exempt, no key), the audit log, a second sign-in creating nothing, read-only on, saml_user_default 0, a team
setting naming no team, an archived or a deleted account's address. This file adds the one clause that file lacks: a site
whose two settings are 1 and a team called Home team puts the newcomer in Home team, and in no other. Nothing is read from,
or compared with, any other system."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_signup import account, assert_minimal, new_email, nothing_for, open_site, put, sign_in  # noqa: E402,F401
from test_sso import app, browser, cfg, idp, start  # noqa: E402,F401


@pytest.fixture
def home_team(pool, open_site):
    with pool.tx() as tx:
        tid = tx.val("SELECT id FROM oap.teams WHERE lower(name) = 'home team'") or tx.val(
            "INSERT INTO oap.teams (name) VALUES ('Home team') RETURNING id")
    put(pool, "saml_team_default", str(tid))
    return tid


def test_a_site_set_to_1_and_1_puts_the_newcomer_in_home_team_only(app, idp, open_site, pool, home_team):
    email = new_email()
    b, r = sign_in(app, idp, email, uid="u-" + email)
    assert r.status_code == 302, r.text
    acct = account(pool, email)
    assert_minimal(acct, home_team)
    s = b.get("/api/v2/oap/session").json()
    assert s["team"] == home_team and [t["name"] for t in s["teams"]] == ["Home team"]
    assert [(a["category"], a["team_id"]) for a in acct["audit"]] == [("user.create", home_team), ("membership.add", home_team)]


def test_one_account_and_no_second_one_after_a_second_sign_in(app, idp, open_site, pool, home_team):
    email = new_email()
    sign_in(app, idp, email, uid="u-" + email)
    first = account(pool, email)
    sign_in(app, idp, email, uid="u-" + email)
    again = account(pool, email)
    assert again["id"] == first["id"] and again["teams"] == first["teams"] and len(again["audit"]) == 2
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE email = :e", e=email) == 1


def test_planted_a_default_team_that_is_gone_makes_no_account(app, idp, open_site, pool, home_team):
    """The home-team test above would fail if the setting were ignored: with the setting naming no team, nothing is made."""
    put(pool, "saml_team_default", "0")
    email = new_email()
    _b, r = sign_in(app, idp, email, uid="u-" + email)
    assert r.status_code != 302 or nothing_for(pool, email)
    assert nothing_for(pool, email)
