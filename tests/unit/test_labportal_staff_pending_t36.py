# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabPortal staff named before they have an account (#152 T36, D.5802, Teams-launch runbook finding 3), through the API and
the site's real sign-in against the scratch database.

1  the owner names an email address no account holds: a pending staff grant is made (not yet staff), the person is sent the
   site's invitation to the lab's own team, and the audit log has labportal.staff_pending
2  that person's first sign-in from the invitation link makes the account, joins the lab's team and activates the grant: they
   are the lab's LabPortal staff, the session says so, the grant is gone, and the audit log has labportal.staff_activate
   written by the person themselves
3  the grant activates at the first sign-in however the person gets in (here: Free sign-up, no link)
4  removed before sign-in: the grant goes, its invitation is withdrawn, labportal.staff_pending_remove is written, and a later
   sign-in makes nobody staff
5  the grants are not site settings (GET /api/v2/config leaves them out, PATCH cannot write them); an outsider cannot make one,
   and a lab without LabPortal cannot either
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.people import labportal as LP  # noqa: E402
from test_invitations_db import (audit_since, closed_site, deliver, follow, last_audit, links_by_address,  # noqa: E402,F401
                                 membership)
from test_labportal_157 import (RUN, _free_apps_named, api, make, make_lab, session, sysadmin)  # noqa: E402,F401
from test_signup import open_site, put, sign_in  # noqa: E402,F401
from test_sso import ACS, SP_ENTITY, app, browser, cfg, idp, start  # noqa: E402,F401
from test_worker import no_smtp_password, smtp, wctx  # noqa: E402,F401

CATS = ("labportal.staff_pending", "labportal.staff_activate", "labportal.staff_pending_remove", "invite.send",
        "invite.accept", "invite.revoke", "user.create", "membership.add")


def staff_path(lab_id, email):
    return "/labs/%d/labportal/staff/%s" % (lab_id, email)


def is_staff_row(pool, lab_id, email):
    with pool.tx(readonly=True) as tx:
        return bool(tx.val("SELECT 1 FROM oap.lab_staff s JOIN oap.users u ON u.id = s.user_id WHERE s.lab_id = :l "
                           "AND lower(u.email) = :e", l=lab_id, e=email))


def pending_rows(pool, lab_id):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT name, value FROM oap.site_config WHERE name LIKE :p",
                      p="labportal\\_staff\\_pending\\_%d\\_%%" % lab_id)


def test_named_before_an_account_then_the_first_sign_in_activates_it(app, idp, client, make, sysadmin, pool, closed_site,
                                                                       smtp, wctx, cfg):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "pend")
    email = "newstaff-%s@staff36.test" % RUN
    since = last_audit(pool)
    r = api(client, "put", staff_path(lab_id, email), owner)
    assert r.status_code == 200, r.text
    body = r.json()
    assert staff.id in body["staff"] and email not in [p["email"] for p in body["staff_people"]]
    assert [g["email"] for g in body["staff_pending"]] == [email] and body["staff_pending"][0]["invitation"]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE lower(email) = :e", e=email) == 0     # no account made by naming
    assert len(pending_rows(pool, lab_id)) == 1
    # the owner's lab view lists the pending person apart from the staff
    lp = api(client, "get", "/labs/%d" % lab_id, owner).json()["labportal"]
    assert [g["email"] for g in lp["staff_pending"]] == [email]
    named = audit_since(pool, since, *CATS)
    pend = [x for x in named if x["category"] == "labportal.staff_pending"]
    assert len(pend) == 1 and pend[0]["actor_user_id"] == owner.id and pend[0]["new_value"] == email
    assert pend[0]["detail"]["lab"] == lab_id and pend[0]["detail"]["team"] == owner.teams[0]
    assert [x["detail"]["email"] for x in named if x["category"] == "invite.send"] == [email]

    # first sign-in, from the invitation link the person was sent
    deliver(wctx)
    b, page, resp, after = follow(app, idp, links_by_address(smtp)[email], email)
    assert page.status_code == 200 and resp.status_code == 302 and after.status_code == 200
    assert is_staff_row(pool, lab_id, email)
    m = membership(pool, email, owner.teams[0])
    assert m is not None and not m["is_admin"] and not m["is_owner"]
    assert pending_rows(pool, lab_id) == []
    s = b.get("/api/v2/oap/session").json()
    assert s["labportal"]["role"] == "staff" and s["labportal"]["lab"]["id"] == lab_id
    assert b.get("/api/v2/oap/labportal/requests").status_code == 200
    rows = audit_since(pool, since, *CATS)
    with pool.tx(readonly=True) as tx:
        uid = tx.val("SELECT id FROM oap.users WHERE lower(email) = :e", e=email)
    act = [x for x in rows if x["category"] == "labportal.staff_activate"]
    assert len(act) == 1 and act[0]["actor_user_id"] == uid and act[0]["actor_kind"] == "user"
    assert act[0]["detail"]["lab"] == lab_id and act[0]["detail"]["named_by"] == owner.id and act[0]["detail"]["email"] == email
    cats = [x["category"] for x in rows]
    assert cats.index("labportal.staff_pending") < cats.index("labportal.staff_activate")
    # the owner's view now has them as staff, nobody pending
    lp = api(client, "get", "/labs/%d" % lab_id, owner).json()["labportal"]
    assert email in [p["email"] for p in lp["staff_people"]] and lp["staff_pending"] == []
    # a second sign-in activates nothing more
    sign_in(app, idp, email)
    assert len([x for x in audit_since(pool, since, *CATS) if x["category"] == "labportal.staff_activate"]) == 1


def test_the_grant_activates_at_a_first_sign_in_without_the_link(app, idp, client, make, sysadmin, pool, open_site):
    owner, _staff, lab_id = make_lab(client, make, sysadmin, "pendfree")
    email = "walkstaff-%s@staff36.test" % RUN
    assert api(client, "put", staff_path(lab_id, email.upper()), owner).status_code == 200      # the address is case-blind
    assert [g["email"] for g in api(client, "get", "/labs/%d" % lab_id, owner).json()["labportal"]["staff_pending"]] == [email]
    put(pool, "free_signup", "on")
    try:
        since = last_audit(pool)
        b, r = sign_in(app, idp, email)
        assert r.status_code == 302, r.text
    finally:
        put(pool, "free_signup", None)
    assert is_staff_row(pool, lab_id, email) and pending_rows(pool, lab_id) == []
    assert [x["detail"]["lab"] for x in audit_since(pool, since, "labportal.staff_activate")] == [lab_id]
    assert b.get("/api/v2/oap/session").json()["labportal"]["role"] == "staff"


def test_removed_before_sign_in_the_invitation_is_withdrawn_and_nobody_becomes_staff(app, idp, client, make, sysadmin, pool,
                                                                                      closed_site, smtp, wctx, cfg):
    owner, _staff, lab_id = make_lab(client, make, sysadmin, "pendrm")
    email = "gone-%s@staff36.test" % RUN
    since = last_audit(pool)
    inv = api(client, "put", staff_path(lab_id, email), owner).json()["staff_pending"][0]["invitation"]
    r = api(client, "delete", staff_path(lab_id, email), owner)
    assert r.status_code == 200 and r.json()["staff_pending"] == []
    assert pending_rows(pool, lab_id) == []
    rows = audit_since(pool, since, *CATS)
    rm = [x for x in rows if x["category"] == "labportal.staff_pending_remove"]
    assert len(rm) == 1 and rm[0]["actor_user_id"] == owner.id and rm[0]["detail"]["invitation"] == inv
    assert [x["detail"]["invitation"] for x in rows if x["category"] == "invite.revoke"] == [inv]
    # the withdrawn link lets nobody in, and nobody is staff
    deliver(wctx)
    _b, page, _resp, _after = follow(app, idp, links_by_address(smtp)[email], email)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE lower(email) = :e", e=email) == 0
    assert not is_staff_row(pool, lab_id, email)
    assert not [x for x in audit_since(pool, since, "labportal.staff_activate")]
    # removing it again: nothing to remove
    assert api(client, "delete", staff_path(lab_id, email), owner).status_code == 404


def test_grants_are_not_settings_and_only_the_lab_with_labportal_makes_them(client, make, sysadmin, pool, world):
    owner, _staff, lab_id = make_lab(client, make, sysadmin, "pendcfg")
    email = "cfg-%s@staff36.test" % RUN
    assert api(client, "put", staff_path(lab_id, email), owner).status_code == 200
    [row] = pending_rows(pool, lab_id)
    conf = client.get("/api/v2/config", headers=sysadmin)
    assert conf.status_code == 200 and not any(k.startswith(LP.PENDING_PREFIX) for k in conf.json())
    r = client.patch("/api/v2/config", json={row["name"]: "{}"}, headers=sysadmin)
    assert r.status_code == 400 and "Unknown setting" in r.json()["message"]
    # an outsider cannot name pending staff in someone else's lab
    stranger = make("pendstr", teams=1)
    assert api(client, "put", staff_path(lab_id, "x-" + email), stranger).status_code in (403, 404)
    # a lab that does not hold LabPortal cannot
    owner2, _s2, lab2 = make_lab(client, make, sysadmin, "pendoff", grant=False)
    assert api(client, "put", staff_path(lab2, "y-" + email), owner2).status_code == 403
    assert len(pending_rows(pool, lab_id)) == 1 and pending_rows(pool, lab2) == []
    api(client, "delete", staff_path(lab_id, email), owner)


def test_a_stranger_named_by_id_or_email_reveals_nothing_6_2r0_B01(client, make, sysadmin, pool, world):
    """6.2r0 B-01: naming a person the lab owner shares no team with answered with that person's email and name. Now an id is
    answered as no such person, and an address as an address with no account: a pending grant the person accepts by signing in.
    The answer carries nothing the owner did not type, and the person is not made staff."""
    owner, _staff, lab_id = make_lab(client, make, sysadmin, "b01lp")
    stranger = make("b01lps", teams=1)
    with pool.tx(readonly=True) as tx:
        s_email = tx.val("SELECT email FROM oap.users WHERE id = :u", u=stranger.id).lower()
        nobody = tx.val("SELECT max(id) + 1000 FROM oap.users")
    a, b = api(client, "put", "/labs/%d/labportal/staff/%d" % (lab_id, stranger.id), owner), \
        api(client, "put", "/labs/%d/labportal/staff/%d" % (lab_id, nobody), owner)
    assert (a.status_code, a.json().get("message")) == (b.status_code, b.json().get("message")) and a.status_code == 404, a.text
    r = api(client, "put", staff_path(lab_id, s_email), owner)
    assert r.status_code == 200, r.text
    body = r.json()
    assert stranger.id not in body["staff"] and stranger.id not in [x["id"] for x in body["staff_people"]]
    assert "b01lps Portal" not in r.text                          # the stranger's name (Person: firstname tag, lastname Portal)
    assert s_email in [g["email"] for g in body["staff_pending"]]
    assert not is_staff_row(pool, lab_id, s_email)
    api(client, "delete", staff_path(lab_id, s_email), owner)


def test_a_lab_administrator_does_not_invite_into_the_owners_team_6_2r0_B02(client, make, sysadmin, pool, world):
    """6.2r0 B-02: a lab administrator naming a new address as staff sent an invitation into the owner's own team (by_lab
    skipped the team-admin test), so they could add anyone to it. Now the grant is made with no invitation into a team the
    administrator does not run; the owner naming an address still sends one."""
    owner, staff, lab_id = make_lab(client, make, sysadmin, "b02lp")
    assert api(client, "put", "/labs/%d/administrators/%d" % (lab_id, staff.id), owner).status_code == 200   # a plain member
    email = "b02-%s@staff36.test" % RUN
    r = api(client, "put", staff_path(lab_id, email), staff)
    assert r.status_code == 200, r.text
    [g] = [g for g in r.json()["staff_pending"] if g["email"] == email]
    assert g["invitation"] is None, g
    with pool.tx(readonly=True) as tx:
        assert not tx.val("SELECT 1 FROM oap.site_config WHERE name LIKE 'team\\_invite\\_%' AND value LIKE :e", e="%" + email + "%")
    api(client, "delete", staff_path(lab_id, email), owner)
    r = api(client, "put", staff_path(lab_id, email), owner)
    [g] = [g for g in r.json()["staff_pending"] if g["email"] == email]
    assert g["invitation"], g
    api(client, "delete", staff_path(lab_id, email), owner)
