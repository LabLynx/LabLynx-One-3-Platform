# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The three stable addresses for LabLynx's marketing site (#152 R20 and R10, plan line T7), against the real scratch
database, end to end through HTTP and the local test identity provider (tests/saml_idp_local.py). Nothing here reaches
a live site.

  * Sign in (/signin) opens the sign-in page (the provider is asked, not passively), and finishing it signs the person
    in and lands on the site's root;
  * Sign up (/signup) with Free sign-up off (as shipped, and stored off) shows the closed message and makes nothing; in
    test only and on it opens the same sign-in page, and on makes the new person their own team;
  * Contact sales (/contact-sales) goes to the address in the site setting contact_sales_url (empty as shipped: a plain
    page says none is set); a site administrator changes it through the site settings API, audited; a bad value is
    refused;
  * the full addresses are made from the one address setting (T1) and follow it.
"""
import os
import sys
import types
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.api import sitelinks  # noqa: E402
from oap.auth import address, saml, signup, xmldsig  # noqa: E402
from test_signup import account, open_site, put  # noqa: E402,F401
from test_signup_switch_db import assert_own_team, last_audit_id, move, new_email, switch_site  # noqa: E402,F401
from test_signup_team_db import NOTHING, rows_for  # noqa: E402
from test_sso import ACS, BASE, SP_ENTITY, app, browser, cfg, idp  # noqa: E402,F401

FREE_APP = "lab-app"       # an app id the tests' site offers free


@pytest.fixture(autouse=True)
def _free_apps_named(pool):
    """The site names the app a new Free team may use (free_signup_apps): the Platform names no product of its own."""
    put(pool, "free_signup_apps", FREE_APP)
    yield
    put(pool, "free_signup_apps", None)


def follow_to_provider(b, r, idp):
    """The marketing link's answer is a redirect to the sign-in start; play it and read the request sent to the
    provider. Returns (the sign-in start's address, the provider's address, its query, the AuthnRequest)."""
    assert r.status_code == 302, (r.status_code, r.text)
    start = r.headers["location"]
    assert start.startswith(BASE + "/auth/saml/login?"), start
    r2 = b.get(start)
    assert r2.status_code == 302, r2.text
    loc = urlparse(r2.headers["location"])
    assert "%s://%s%s" % (loc.scheme, loc.netloc, loc.path) == idp.sso_url
    q = parse_qs(loc.query)
    return start, loc, q, xmldsig.parse(saml.inflate(q["SAMLRequest"][0]))


def finish(b, idp, req, email):
    return b.post("/auth/saml/acs", data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                       in_response_to=req.get("ID"), email=email),
                                          "RelayState": req.get("ID")})


def assert_signin_page(start, req):
    assert parse_qs(urlparse(start).query) == {"next": ["/"]}         # back to the site's root
    assert req.get("IsPassive") in (None, "false")                    # the sign-in page, not the silent try


@pytest.fixture
def no_contact_setting(pool):
    put(pool, "contact_sales_url", None)
    yield
    put(pool, "contact_sales_url", None)


# ------------------------------------------------------------------------- Sign in
def test_sign_in_opens_the_sign_in_page_and_lands_signed_in_on_the_root(app, idp, world, pool):
    b = browser(app)
    r = b.get(address.SIGNIN_PATH)                    # no session, no key: a visitor from the marketing site
    start, _loc, _q, req = follow_to_provider(b, r, idp)
    assert_signin_page(start, req)
    assert r.headers["cache-control"] == "no-store"
    done = finish(b, idp, req, "alice@example.com")
    assert done.status_code == 302 and done.headers["location"] == "/", done.text
    me = b.get("/api/v2/oap/session")
    assert me.status_code == 200 and me.json()["userid"] == world.users["alice"]


# ------------------------------------------------------------------------- Sign up
def test_sign_up_with_the_switch_off_shows_the_closed_message_and_makes_nothing(app, client, world, pool, switch_site,
                                                                               no_contact_setting):
    b = browser(app)
    for stored in (None, "off"):                      # as shipped (nothing stored), then off stored explicitly
        if stored:
            assert move(client, world, free_signup=stored).status_code == 200
        since = last_audit_id(pool)
        r = b.get(address.SIGNUP_PATH)
        assert r.status_code == 403, r.text
        assert sitelinks.CLOSED_TITLE in r.text and signup.CLOSED_HINT in r.text
        assert "location" not in r.headers and not r.headers.get_list("set-cookie")     # no sign-in was started
        assert address.signin_link(app.state.settings) in r.text                        # Sign in, for an account
        assert "Contact sales" not in r.text                                            # none set: no dead link
        assert r.headers["cache-control"] == "no-store"
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT count(*) FROM oap.audit_events WHERE id > :s", s=since) == 0


@pytest.mark.parametrize("position", ["test", "on"])
def test_sign_up_open_goes_to_the_same_sign_in_page(app, idp, client, world, pool, switch_site, position):
    assert move(client, world, free_signup=position).status_code == 200
    b = browser(app)
    start, _loc, _q, req = follow_to_provider(b, b.get(address.SIGNUP_PATH), idp)
    assert_signin_page(start, req)
    assert start == sitelinks.signin_target(app.state.settings)
    assert b.get(address.SIGNIN_PATH).headers["location"] == start                      # Sign up and Sign in agree


def cfg_of(app):
    return app.state.settings


def test_sign_up_on_makes_the_new_person_their_own_team(app, idp, client, world, pool, switch_site):
    assert move(client, world, free_signup="on").status_code == 200
    email = new_email("link")
    b = browser(app)
    _start, _loc, _q, req = follow_to_provider(b, b.get(address.SIGNUP_PATH), idp)
    done = finish(b, idp, req, email)
    # #152 T6b: a new Free team's owner first sees its name, to keep or change, and then lands on the site's root
    assert done.status_code == 302 and done.headers["location"] == address.url(cfg_of(app), "/welcome/team-name") + \
        "?next=%2F", done.text
    page = b.get("/welcome/team-name?next=%2F")
    assert page.status_code == 200 and '<a id="tn-keep" href="/"' in page.text, page.text
    assert_own_team(pool, email)


def test_sign_up_in_test_only_refuses_an_unlisted_address_with_the_closed_message(app, idp, client, world, pool,
                                                                                switch_site):
    assert move(client, world, free_signup="test", free_signup_test_addresses="listed@site-links.test").status_code == 200
    email = new_email("unlisted")
    b = browser(app)
    _start, _loc, _q, req = follow_to_provider(b, b.get(address.SIGNUP_PATH), idp)
    r = finish(b, idp, req, email)
    assert r.status_code == 403 and signup.CLOSED_HINT in r.text, r.text
    assert rows_for(pool, email) == NOTHING


# ------------------------------------------------------------------------- Contact sales
def test_contact_sales_goes_to_the_address_in_the_setting(app, client, world, pool, no_contact_setting):
    b = browser(app)
    r = b.get(address.CONTACT_SALES_PATH)            # as shipped: none set, a plain page, never a guessed address
    assert r.status_code == 404 and sitelinks.NO_CONTACT_TITLE in r.text and "location" not in r.headers, r.text
    assert client.get("/api/v2/config", headers=world.h("sys")).json()["contact_sales_url"] == ""
    since = last_audit_id(pool)
    for value in ("https://sales.example.test/talk-to-us?from=teams", "https://www.example.test/contact/"):
        assert move(client, world, contact_sales_url=value).status_code == 200
        r = b.get(address.CONTACT_SALES_PATH)
        assert r.status_code == 302 and r.headers["location"] == value, r.headers
        assert client.get("/api/v2/config", headers=world.h("sys")).json()["contact_sales_url"] == value
    # the closed page's Contact sales link is the setting's too
    closed = b.get(address.SIGNUP_PATH).text
    assert "Contact sales" in closed and "https://www.example.test/contact/" in closed
    with pool.tx(readonly=True) as tx:
        rows = tx.all("SELECT target, new_value FROM oap.audit_events WHERE id > :s AND category = 'config.update' "
                      "AND target = 'contact_sales_url' ORDER BY id", s=since)
    assert [r["new_value"] for r in rows] == ["https://sales.example.test/talk-to-us?from=teams",
                                              "https://www.example.test/contact/"]
    # empty clears it
    assert move(client, world, contact_sales_url="").status_code == 200
    assert b.get(address.CONTACT_SALES_PATH).status_code == 404


def test_contact_sales_takes_an_email_address_and_opens_mail(app, client, world, pool, no_contact_setting):
    """John 12-24: configurable, either a page or an email address. A bare address is kept as mailto:."""
    b = browser(app)
    for given, kept in (("sales@example.test", "mailto:sales@example.test"),
                        ("  Sales.Team+web@mail.example.test ", "mailto:Sales.Team+web@mail.example.test"),
                        ("mailto:sales@example.test", "mailto:sales@example.test"),
                        ("MAILTO:sales@example.test", "mailto:sales@example.test")):
        assert move(client, world, contact_sales_url=given).status_code == 200, given
        assert client.get("/api/v2/config", headers=world.h("sys")).json()["contact_sales_url"] == kept
        # the test client cannot build a next request from a mailto: Location (httpx), so the route is called as
        # the server calls it; a browser hands the address to its email program
        r = sitelinks.contact_sales(types.SimpleNamespace(app=app))
        assert r.status_code == 302 and r.headers["location"] == kept, r.headers
        assert r.headers["cache-control"] == "no-store"
    closed = b.get(address.SIGNUP_PATH).text
    assert 'href="mailto:sales@example.test"' in closed
    # back to a page works too
    assert move(client, world, contact_sales_url="https://www.example.test/contact/").status_code == 200
    assert b.get(address.CONTACT_SALES_PATH).headers["location"] == "https://www.example.test/contact/"


@pytest.mark.parametrize("bad", ["http://sales.example.test/", "javascript:alert(1)", "//sales.example.test",
                                 "https://", "https://user:pw@sales.example.test/", "mailto:sales@example.test?bcc=x@evil.test",
                                 "https://sales.example.test/a b", "sales@", "@example.test", "sales@example",
                                 "sales@example.test\r\nBcc: x@evil.test", "mailto:", "sales example@example.test",
                                 "sales@exa_mple.test", "mailto:sales@example.test/x"])
def test_a_bad_contact_sales_address_is_refused_and_stores_nothing(app, client, world, pool, no_contact_setting, bad):
    since = last_audit_id(pool)
    r = move(client, world, contact_sales_url=bad)
    assert r.status_code == 400 and "contact_sales_url" in r.json()["message"], r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.site_config WHERE name = 'contact_sales_url'") == 0
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE id > :s", s=since) == 0
    assert browser(app).get(address.CONTACT_SALES_PATH).status_code == 404


def test_only_a_site_administrator_changes_contact_sales(client, world, pool, no_contact_setting):
    for who in ("admin", "alice", "alice_ro"):
        assert move(client, world, who=who, contact_sales_url="https://x.example.test/").status_code == 403
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.site_config WHERE name = 'contact_sales_url'") == 0


# ------------------------------------------------------------------------- made from the one address setting
def test_the_three_addresses_are_made_from_the_address_setting_and_follow_it():
    c = types.SimpleNamespace(base_url="https://teams.example.test", root_path="/oap")
    assert address.site_links(c) == {"Sign up": "https://teams.example.test/oap/signup",
                                     "Sign in": "https://teams.example.test/oap/signin",
                                     "Contact sales": "https://teams.example.test/oap/contact-sales"}
    c.base_url = "https://other.example.test/"
    assert all(v.startswith("https://other.example.test/oap/") for v in address.site_links(c).values())
    c.root_path = ""
    assert address.signin_link(c) == "https://other.example.test/signin"


def test_the_sign_in_target_follows_the_address_setting(cfg):
    import dataclasses
    c = dataclasses.replace(cfg, base_url="https://teams.example.test", root_path="/oap")
    assert sitelinks.signin_target(c) == "https://teams.example.test/oap/auth/saml/login?next=%2F"
