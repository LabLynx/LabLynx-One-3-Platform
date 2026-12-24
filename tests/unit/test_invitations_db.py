# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Invitations by email (#152 R4, plan line T5) against the real scratch database, end to end: invitations are sent
through the API, delivered by the outbox job to a mail server on this machine, and each link is followed in its own
browser and accepted by signing in through HTTP and the local test identity provider (tests/saml_idp_local.py).
Making accounts at sign-in is switched off for these tests, as on the Teams site with Free sign-up off, so a member
made here was made by the invitation alone. Nothing here reaches a live site.

Done checks (scripts/check_invitations.py runs them by name):
  1. test_sixty_invited_all_sent_each_accepts_and_is_a_member
  2. test_reused_expired_revoked_and_wrong_email_links_fail_with_a_plain_message
  3. test_the_audit_log_shows_send_accept_expire_and_revoke, test_a_member_who_is_not_an_admin_cannot_invite
"""
import datetime as dt
import email
import email.policy
import itertools
import json
import os
import re
import sys
import uuid
from html import unescape
from urllib.parse import urlparse

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.people import invitations as I  # noqa: E402
from oap.worker import handlers  # noqa: E402
from test_signup import open_site, put  # noqa: E402,F401
from test_sso import ACS, BASE, SP_ENTITY, app, browser, cfg, idp, start  # noqa: E402,F401
from test_worker import no_smtp_password, smtp, wctx  # noqa: E402,F401

FREE_APP = "lab-app"       # an app id the tests' site offers free


@pytest.fixture(autouse=True)
def _free_apps_named(pool):
    """The site names the app a new Free team may use (free_signup_apps): the Platform names no product of its own."""
    put(pool, "free_signup_apps", FREE_APP)
    yield
    put(pool, "free_signup_apps", None)

RUN = uuid.uuid4().hex[:6]
_n = itertools.count(1)


def addr(tag):
    return "%s-%s-%d@invite.test" % (tag, RUN, next(_n))


@pytest.fixture
def closed_site(pool, open_site):
    """Accounts are not made at sign-in (saml_user_default off, Free sign-up off): only an invitation lets a newcomer in."""
    put(pool, "saml_user_default", None)
    put(pool, "free_signup", None)
    put(pool, "invite_expiry_days", None)
    yield open_site
    put(pool, "invite_expiry_days", None)


def invite(client, world, who, team, emails):
    return client.post("/api/v2/teams/%s/invitations" % team, json={"emails": emails}, headers=world.h(who))


def deliver(wctx):
    total = 0
    while True:
        n = handlers.outbox(wctx, {})["sent"]
        total += n
        if not n:
            return total


def links_by_address(smtp):
    """{address: link} from the messages the mail server received."""
    out = {}
    for rcpt, data in smtp.received:
        msg = email.message_from_bytes(data, policy=email.policy.default)
        text = msg.get_body(("plain",)).get_content()
        m = re.search(r"(https?://\S+/invite/\S+)", text)
        if m:
            out[rcpt[0].strip("<>").lower()] = m.group(1)
    return out


def follow(app, idp, link, email_):
    """Open the link in a fresh browser, take its sign-in, sign in as email_, and open the page it returns to."""
    b = browser(app)
    path = urlparse(link).path
    page = b.get(path)
    if page.status_code != 200:
        return b, page, None, None
    href = unescape(re.search(r'href="([^"]+/auth/saml/login[^"]*)"', page.text).group(1))
    q = dict(x.split("=", 1) for x in urlparse(href).query.split("&"))
    from urllib.parse import unquote
    _r, _loc, _q, req = start(b, next=unquote(q["next"]))
    r = b.post("/auth/saml/acs", data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                   in_response_to=req.get("ID"), email=email_),
                                       "RelayState": req.get("ID")})
    after = b.get(urlparse(r.headers["location"]).path) if r.status_code == 302 else None
    return b, page, r, after


def membership(pool, email_, team):
    with pool.tx(readonly=True) as tx:
        return tx.one("SELECT m.is_admin, m.is_owner, m.is_archived FROM oap.memberships m JOIN oap.users u "
                      "ON u.id = m.user_id WHERE lower(u.email) = :e AND m.team_id = :t", e=email_, t=team)


def audit_since(pool, since, *categories):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT category, actor_kind, actor_user_id, team_id, new_value, detail FROM oap.audit_events "
                      "WHERE id > :s AND category = ANY(:c) ORDER BY id", s=since, c=list(categories))


def last_audit(pool):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT coalesce(max(id), 0) FROM oap.audit_events")


def make_past(pool, inv_id):
    with pool.tx() as tx:
        v = json.loads(tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=I.PREFIX + inv_id))
        v["expires_at"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        tx.run("UPDATE oap.site_config SET value = :v WHERE name = :n", v=json.dumps(v), n=I.PREFIX + inv_id)


# ----------------------------------------------------------------------------------- check 1
def test_sixty_invited_all_sent_each_accepts_and_is_a_member(app, idp, client, world, pool, closed_site, smtp, wctx):
    team = world.teams["A"]
    people = [addr("sixty") for _ in range(60)]
    with pool.tx(readonly=True) as tx:
        teams_before = tx.val("SELECT count(*) FROM oap.teams")
    since = last_audit(pool)
    r = invite(client, world, "admin", team, people)
    assert r.status_code == 200, r.text
    assert r.json()["sent"] == 60 and all(x["result"] == "sent" for x in r.json()["results"])
    assert deliver(wctx) >= 60
    links = links_by_address(smtp)
    assert set(people) <= set(links), sorted(set(people) - set(links))
    for e in people:
        assert links[e].startswith(BASE + "/invite/")          # made from the site's address setting
    for e in people:
        _b, page, r, after = follow(app, idp, links[e], e)
        assert page.status_code == 200 and "Sign in and join" in page.text
        assert r.status_code == 302, (e, r.status_code, r.text)
        assert after.status_code == 200 and "You are now a member of the team Team A." in after.text
        m = membership(pool, e, team)
        assert m is not None and not m["is_admin"] and not m["is_owner"] and not m["is_archived"]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.teams") == teams_before      # no team was made for anyone
        assert tx.val("SELECT count(*) FROM oap.memberships m JOIN oap.users u ON u.id = m.user_id "
                      "WHERE u.email = ANY(:e)", e=people) == 60           # each in this one team, and no other
        assert tx.val("SELECT count(*) FROM oap.email_outbox WHERE to_address = ANY(:e) AND sent_at IS NOT NULL",
                      e=people) == 60
    rows = audit_since(pool, since, "invite.send", "invite.accept", "user.create", "membership.add")
    count = lambda c: sum(1 for x in rows if x["category"] == c)  # noqa: E731
    assert (count("invite.send"), count("invite.accept"), count("user.create"), count("membership.add")) == (60, 60, 60, 60)
    assert all(x["detail"].get("by") == "invitation" for x in rows if x["category"] == "user.create")
    pending = client.get("/api/v2/teams/%d/invitations?state=pending" % team, headers=world.h("admin")).json()
    assert not any(x["email"] in people for x in pending)


def test_an_existing_account_accepts_and_joins_without_a_new_account(app, idp, client, world, pool, closed_site, smtp,
                                                                      wctx):
    team = world.teams["A"]
    e = "bea@example.com"                       # a member of team B
    assert invite(client, world, "admin", team, [e]).json()["sent"] == 1
    deliver(wctx)
    _b, _page, r, after = follow(app, idp, links_by_address(smtp)[e], e)
    assert r.status_code == 302 and after.status_code == 200
    assert membership(pool, e, team) is not None and membership(pool, e, world.teams["B"]) is not None
    with pool.tx() as tx:      # put the world back as the other tests expect it
        tx.run("DELETE FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=world.users["bea"], t=team)


# ----------------------------------------------------------------------------------- check 2
def test_reused_expired_revoked_and_wrong_email_links_fail_with_a_plain_message(app, idp, client, world, pool,
                                                                                 closed_site, smtp, wctx):
    team = world.teams["A"]
    used, late, withdrawn, meant, other = (addr(t) for t in ("used", "late", "withdrawn", "meant", "other"))
    r = invite(client, world, "admin", team, [used, late, withdrawn, meant])
    ids = {x["email"]: x["id"] for x in r.json()["results"]}
    deliver(wctx)
    links = links_by_address(smtp)

    # reused: accepted once, then the same link fails, for someone else signing in and for a browser with no session
    _b, _p, r, after = follow(app, idp, links[used], used)
    assert r.status_code == 302 and after.status_code == 200
    b2, page, _r, _a = follow(app, idp, links[used], other)
    assert page.status_code == 410 and I.USED in unescape(page.text)
    assert membership(pool, other, team) is None

    # expired: past its end, the page says so and the sign-in from it makes no account and no member
    make_past(pool, ids[late])
    _b, page, _r, _a = follow(app, idp, links[late], late)
    assert page.status_code == 410 and I.EXPIRED in unescape(page.text)
    r = _sign_in_from(app, idp, links[late], late)
    assert r.status_code == 403 and I.EXPIRED in r.json()["message"], r.text
    assert membership(pool, late, team) is None and _no_account(pool, late)

    # revoked: withdrawn by the team before it was used
    assert client.delete("/api/v2/teams/%d/invitations/%s" % (team, ids[withdrawn]),
                         headers=world.h("admin")).status_code == 200
    _b, page, _r, _a = follow(app, idp, links[withdrawn], withdrawn)
    assert page.status_code == 410 and I.REVOKED in unescape(page.text)
    r = _sign_in_from(app, idp, links[withdrawn], withdrawn)
    assert r.status_code == 403 and I.REVOKED in r.json()["message"]
    assert membership(pool, withdrawn, team) is None and _no_account(pool, withdrawn)
    again = client.delete("/api/v2/teams/%d/invitations/%s" % (team, ids[withdrawn]), headers=world.h("admin"))
    assert again.status_code == 409

    # wrong email: a newcomer with another address, and an existing account with another address
    r = _sign_in_from(app, idp, links[meant], other)
    assert r.status_code == 403 and I.WRONG_EMAIL in r.json()["message"]
    assert _no_account(pool, other)
    b, page, r, after = follow(app, idp, links[meant], "bea@example.com")
    assert r.status_code == 302                       # bea is signed in (her own account) ...
    assert after.status_code == 403 and I.WRONG_EMAIL in unescape(after.text)     # ... and told why she did not join
    assert membership(pool, "bea@example.com", team) is None
    # the right person can still use it afterwards: a wrong-email attempt does not spend the link
    _b, _p, r, after = follow(app, idp, links[meant], meant)
    assert r.status_code == 302 and after.status_code == 200 and membership(pool, meant, team) is not None

    # a link that is not one
    page = browser(app).get("/invite/" + "0" * 12 + "x" * 32)
    assert page.status_code == 404 and I.UNKNOWN in unescape(page.text)


def _sign_in_from(app, idp, link, email_):
    """A sign-in started from the link's page, answered for email_: the acs answer itself."""
    b = browser(app)
    _r, _loc, _q, req = start(b, next=urlparse(link).path)
    return b.post("/auth/saml/acs", data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                      in_response_to=req.get("ID"), email=email_),
                                          "RelayState": req.get("ID")})


def _no_account(pool, email_):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.users WHERE lower(email) = :e", e=email_) == 0


# ----------------------------------------------------------------------------------- check 3
def test_the_audit_log_shows_send_accept_expire_and_revoke(app, idp, client, world, pool, closed_site, smtp, wctx):
    team = world.teams["A"]
    a, b_, c_ = addr("logged"), addr("logged"), addr("logged")
    since = last_audit(pool)
    ids = {x["email"]: x["id"] for x in invite(client, world, "admin", team, [a, b_, c_]).json()["results"]}
    deliver(wctx)
    links = links_by_address(smtp)
    follow(app, idp, links[a], a)                                                   # accept
    client.delete("/api/v2/teams/%d/invitations/%s" % (team, ids[b_]), headers=world.h("admin"))     # revoke
    make_past(pool, ids[c_])
    assert handlers.invitations_expire(wctx, {})["expired"] >= 1                    # expire, by the hourly job
    rows = audit_since(pool, since, "invite.send", "invite.accept", "invite.revoke", "invite.expire")
    seen = {(x["category"], x["detail"]["invitation"]) for x in rows}
    assert {("invite.send", ids[a]), ("invite.send", ids[b_]), ("invite.send", ids[c_]), ("invite.accept", ids[a]),
            ("invite.revoke", ids[b_]), ("invite.expire", ids[c_])} <= seen, seen
    assert all(x["team_id"] == team for x in rows)
    admin = world.users["admin"]
    by = {(x["category"], x["detail"]["invitation"]): x for x in rows}
    assert by[("invite.send", ids[a])]["actor_user_id"] == admin
    assert by[("invite.revoke", ids[b_])]["actor_user_id"] == admin
    assert by[("invite.expire", ids[c_])]["actor_kind"] == "system"
    with pool.tx(readonly=True) as tx:
        joined = tx.val("SELECT id FROM oap.users WHERE email = :e", e=a)
    assert by[("invite.accept", ids[a])]["actor_user_id"] == joined
    # the team's list shows each state, and the expiry is written once only
    listed = {x["id"]: x["state"] for x in client.get("/api/v2/teams/%d/invitations" % team,
                                                      headers=world.h("admin")).json()}
    assert (listed[ids[a]], listed[ids[b_]], listed[ids[c_]]) == ("accepted", "revoked", "expired")
    assert sum(1 for x in audit_since(pool, since, "invite.expire") if x["detail"]["invitation"] == ids[c_]) == 1


def test_a_member_who_is_not_an_admin_cannot_invite(client, world, pool, closed_site):
    team = world.teams["A"]
    since = last_audit(pool)
    for who in ("alice", "alice_ro", "bea", "out"):
        r = invite(client, world, who, team, [addr("refused")])
        assert r.status_code == 403, (who, r.text)
        assert client.get("/api/v2/teams/%d/invitations" % team, headers=world.h(who)).status_code == 403
    assert I.NOT_ADMIN in invite(client, world, "alice", team, [addr("refused")]).json()["message"]
    assert audit_since(pool, since, "invite.send") == []
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.email_outbox WHERE to_address LIKE :p", p="refused-" + RUN + "%") == 0
    # nor withdraw one an administrator sent
    inv = invite(client, world, "admin", team, [addr("kept")]).json()["results"][0]["id"]
    assert client.delete("/api/v2/teams/%d/invitations/%s" % (team, inv), headers=world.h("alice")).status_code == 403
    # an owner who is not marked administrator may invite; so may a site administrator
    with pool.tx() as tx:
        tx.run("UPDATE oap.memberships SET is_owner = true WHERE user_id = :u AND team_id = :t",
               u=world.users["bob"], t=team)
    try:
        assert invite(client, world, "bob", team, [addr("owner")]).json()["sent"] == 1
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.memberships SET is_owner = false WHERE user_id = :u AND team_id = :t",
                   u=world.users["bob"], t=team)
    assert invite(client, world, "sys", team, [addr("site")]).json()["sent"] == 1


def test_no_limit_expiry_setting_and_answers_per_address(client, world, pool, closed_site):
    team = world.teams["A"]
    assert client.patch("/api/v2/config", json={"invite_expiry_days": 0}, headers=world.h("sys")).status_code == 400
    assert client.patch("/api/v2/config", json={"invite_expiry_days": 3}, headers=world.h("sys")).status_code == 200
    many = [addr("many") for _ in range(150)]
    r = invite(client, world, "admin", team, many + ["not an address", "alice@example.com", many[0].upper()])
    assert r.status_code == 200 and r.json()["sent"] == 150
    res = {x["email"]: x for x in r.json()["results"]}
    assert res["alice@example.com"]["result"] == "already a member"
    assert res["not an address"]["result"] == "not an email address"
    end = dt.datetime.strptime(res[many[0]]["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    left = end - dt.datetime.now(dt.timezone.utc)
    assert dt.timedelta(days=2, hours=23) < left <= dt.timedelta(days=3)
    # inviting the same address again replaces the open invitation: only the newest link works
    again = invite(client, world, "admin", team, [many[1]]).json()["results"][0]["id"]
    listed = {x["id"]: x for x in client.get("/api/v2/teams/%d/invitations" % team, headers=world.h("admin")).json()}
    assert listed[again]["state"] == "pending" and listed[res[many[1]]["id"]]["state"] == "revoked"
    # the invitations are not site settings
    cfg_answer = client.get("/api/v2/config", headers=world.h("sys")).json()
    assert not any(k.startswith(I.PREFIX) for k in cfg_answer) and cfg_answer["invite_expiry_days"] == "3"
    assert client.patch("/api/v2/config", json={I.PREFIX + res[many[2]]["id"]: "{}"},
                        headers=world.h("sys")).status_code == 400
