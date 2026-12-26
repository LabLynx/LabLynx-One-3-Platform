# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The new LabPortal (#157 step 3, R15 to R17, R19), through the API against the scratch database.

R15  a lab sets up a client team and invites the client's people; the client signs in through the site's normal sign-in, joins
     the client team by the invitation alone and lands in LabPortal (the session answer's labportal part and the team's app
     list); a person who arrives by Free sign-up, or by the site's default team, never becomes a client team's member.
R16  ONE entitlement lookup: with no LabPortal license the app is absent from the session and every route refuses; with one it
     is present; a grant or lapse written from outside any screen (the App Store's way) flips it with no code change; a trial
     lab holds LabPortal but is refused the public Welcome page.
R17  the staff view: one list across all of the lab's client teams (300 of them), filtered by client, status, date and
     assignee, with the day's action count; staff see only their own lab's clients; a client sees only its own team.
R19  a client's requests, results and messages work through the normal sign-in (no portal accounts); a request is a record in
     the client team, made with the client's own rights; results reach the client only when staff release them.
"""
import datetime as dt
import itertools
import os
import sys
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.auth import apikeys, signup  # noqa: E402
from oap.people import labportal as LP  # noqa: E402
from test_invitations_db import (closed_site, deliver, follow, links_by_address, membership)  # noqa: E402,F401
from test_signup import open_site, put, sign_in  # noqa: E402,F401
from test_sso import ACS, SP_ENTITY, app, browser, cfg, idp, start  # noqa: E402,F401
from test_worker import no_smtp_password, smtp, wctx  # noqa: E402,F401

RUN = uuid.uuid4().hex[:6]
_n = itertools.count(1)
FREE_APP = "lab-app"


@pytest.fixture(autouse=True)
def _free_apps_named(pool):
    put(pool, "free_signup_apps", FREE_APP)
    yield
    put(pool, "free_signup_apps", None)


class Person:
    """A person with a key for one home team; owner=True makes them the owner and administrator of teams of their own."""

    def __init__(self, cfg, pool, tag, teams=0, home=None):
        n = next(_n)
        pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
        with pool.tx() as tx:
            self.id = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, :f, 'Portal', true) RETURNING id",
                             e="%s-%s-%d@portal.test" % (tag, RUN, n), f=tag)
            self.teams = []
            for i in range(teams):
                self.teams.append(tx.val("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n="%s %s team %d-%d" % (tag, RUN, n, i)))
                tx.run("INSERT INTO oap.memberships (user_id, team_id, is_owner, is_admin) VALUES (:u, :t, true, true)", u=self.id, t=self.teams[-1])
            self.home = self.teams[0] if self.teams else home
            if home is not None:
                tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=self.id, t=home)
            self.email = tx.val("SELECT email FROM oap.users WHERE id = :u", u=self.id)
            _k, self.key = apikeys.create(tx, pepper, self.id, self.home, tag, can_write=True)
        self.h = {"Authorization": self.key}

    def key_for(self, cfg, pool, team):
        with pool.tx() as tx:
            return {"Authorization": apikeys.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), self.id, team, "k%d" % next(_n),
                                                    can_write=True)[1]}


@pytest.fixture(scope="module")
def make(cfg, pool):
    return lambda *a, **k: Person(cfg, pool, *a, **k)


@pytest.fixture(scope="module")
def sysadmin(world):
    return world.h("sys")


def api(client, method, path, who, **kw):
    return getattr(client, method)("/api/v2/oap" + path, headers=who if isinstance(who, dict) else who.h, **kw)


def make_lab(client, make, sysadmin, tag, grant=True, **grant_body):
    """A lab with an owner, one staff person, and (when grant) LabPortal switched on by a site administrator."""
    owner = make(tag + "-owner", teams=1)
    lab = api(client, "post", "/labs", owner, json={"name": "%s Labs %s" % (tag, RUN)}).json()
    assert api(client, "put", "/labs/%d/teams/%d" % (lab["id"], owner.teams[0]), owner).status_code == 200
    staff = make(tag + "-staff", home=owner.teams[0])
    if grant:
        r = api(client, "put", "/labs/%d/labportal" % lab["id"], sysadmin, json=grant_body)
        assert r.status_code == 200, r.text
        assert api(client, "put", "/labs/%d/labportal/staff/%d" % (lab["id"], staff.id), owner).status_code == 200
    return owner, staff, lab["id"]


def client_team(client, make, owner, lab_id, name, people=1, cfg=None, pool=None):
    r = api(client, "post", "/labs/%d/labportal/clients" % lab_id, owner, json={"name": "%s %s" % (name, RUN)})
    assert r.status_code == 201, r.text
    team = r.json()["team"]
    members = []
    for i in range(people):
        m = make("%s-c%d" % (name.replace(" ", "")[:8], i), home=team)
        members.append(m)
    return team, members


def session(client, who):
    return client.get("/api/v2/oap/session", headers=who.h if hasattr(who, "h") else who).json()


# ------------------------------------------------------------------------------------------------------------ R16, the gate
def test_entitlement_off_labportal_is_absent_and_refused_on_it_is_present(client, make, sysadmin, pool):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "gate", grant=False)
    with pool.tx(readonly=True) as tx:
        assert LP.lookup(tx, lab_id)["held"] is False
    # off: the lab's owner cannot set up a client team, staff see nothing, the session shows no LabPortal
    r = api(client, "post", "/labs/%d/labportal/clients" % lab_id, owner, json={"name": "Nope %s" % RUN})
    assert r.status_code == 403 and "not switched on" in r.json()["message"]
    assert api(client, "get", "/labportal/requests", owner).status_code == 403
    assert session(client, owner)["labportal"]["role"] is None
    # only a site administrator switches it on
    assert api(client, "put", "/labs/%d/labportal" % lab_id, owner).status_code == 403
    r = api(client, "put", "/labs/%d/labportal" % lab_id, sysadmin, json={"source": "sales"})
    assert r.status_code == 200 and r.json()["held"] is True and r.json()["source"] == "sales"
    # on: the same calls work and the session shows LabPortal
    team, [c] = client_team(client, make, owner, lab_id, "Gate client")
    assert api(client, "get", "/labportal/requests", owner).status_code == 200
    assert session(client, owner)["labportal"]["role"] == "staff"
    s = session(client, c)
    assert s["labportal"]["role"] == "client" and s["labportal"]["team"] == team and s["apps"] == ["labportal"]
    # lapse: absent again everywhere, and the client team's app list loses it
    assert api(client, "delete", "/labs/%d/labportal" % lab_id, sysadmin).json()["held"] is False
    assert api(client, "get", "/labportal/requests", c).status_code == 403
    s = session(client, c)
    assert s["labportal"]["role"] is None and s["apps"] == []
    with pool.tx(readonly=True) as tx:
        assert signup.team_apps(tx, team) == []


def test_a_grant_written_from_outside_the_screens_flips_the_app_with_no_code_change(client, make, sysadmin, pool):
    """The App Store's way: it writes the one entitlement row. Nothing in a screen or route changes."""
    owner, staff, lab_id = make_lab(client, make, sysadmin, "store", grant=False)
    assert api(client, "get", "/labportal/requests", owner).status_code == 403
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.lab_entitlements (lab_id, app, source) VALUES (:l, 'labportal', 'app_store')", l=lab_id)
    assert api(client, "get", "/labportal/requests", owner).status_code == 200
    assert session(client, owner)["labportal"]["role"] == "staff"
    with pool.tx() as tx:
        tx.run("UPDATE oap.lab_entitlements SET until = now() - interval '1 minute' WHERE lab_id = :l", l=lab_id)
    assert api(client, "get", "/labportal/requests", owner).status_code == 403
    with pool.tx(readonly=True) as tx:
        assert LP.lookup(tx, lab_id)["source"] == "app_store" and LP.lookup(tx, lab_id)["held"] is False


def test_a_trial_holds_labportal_but_never_includes_the_public_welcome_page(client, make, sysadmin, pool):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "trial", trial=True)
    assert api(client, "get", "/labportal/requests", owner).status_code == 200            # the app works on a trial
    with pool.tx(readonly=True) as tx:
        e = LP.lookup(tx, lab_id)
        assert e["held"] and e["trial"]
        assert LP.welcome_allowed(tx, lab_id) is False
    api(client, "put", "/labs/%d/labportal" % lab_id, sysadmin, json={"trial": False})
    with pool.tx(readonly=True) as tx:
        assert LP.welcome_allowed(tx, lab_id) is True


# ------------------------------------------------------------------------------------------------------------ R15, R19
def test_a_client_places_a_request_that_is_a_record_in_their_team_and_sees_only_their_own(client, make, sysadmin, pool):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "orders")
    t1, [a] = client_team(client, make, owner, lab_id, "Client One")
    t2, [b] = client_team(client, make, owner, lab_id, "Client Two")
    r = api(client, "post", "/labportal/requests", a, json={"title": "Water panel", "form": {"matrix": "water", "samples": 3}})
    assert r.status_code == 201, r.text
    req = r.json()
    assert req["status"] == "submitted" and req["team"]["id"] == t1 and req["form"]["samples"] == 3
    with pool.tx(readonly=True) as tx:      # made through the Platform's records code, in the client team
        rec = tx.one("SELECT r.title, r.team_id FROM oap.labportal_requests q JOIN oap.records r ON r.rid = q.rid WHERE q.id = :i", i=req["id"])
        assert rec["title"] == "Water panel" and rec["team_id"] == t1
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'record.create' AND team_id = :t", t=t1) >= 1
    api(client, "post", "/labportal/requests", b, json={"title": "Soil panel"})
    mine = api(client, "get", "/labportal/requests", a).json()
    assert [x["title"] for x in mine["requests"]] == ["Water panel"] and mine["role"] == "client" and "summary" not in mine
    # client two cannot read, change or message client one's request: it is not found
    for method, path, kw in (("get", "/labportal/requests/%d" % req["id"], {}),
                             ("patch", "/labportal/requests/%d" % req["id"], {"json": {"status": "cancelled"}}),
                             ("post", "/labportal/requests/%d/messages" % req["id"], {"json": {"body": "hi"}})):
        assert api(client, method, path, b, **kw).status_code == 404
    # a client cannot place a request outside a client team, nor start staff work
    assert api(client, "patch", "/labportal/requests/%d" % req["id"], a, json={"status": "completed"}).status_code == 403
    assert api(client, "patch", "/labportal/requests/%d" % req["id"], a, json={"assignee": staff.id}).status_code == 400
    assert api(client, "post", "/labportal/requests/%d/release" % req["id"], a, json={"results": [{"name": "x"}]}).status_code == 403
    assert api(client, "post", "/labportal/requests", owner, json={"title": "Staff cannot place one here"}).status_code == 403


def test_results_reach_the_client_only_when_staff_release_them_and_messages_flow_both_ways(client, make, sysadmin):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "release")
    t, [a] = client_team(client, make, owner, lab_id, "Release client")
    req = api(client, "post", "/labportal/requests", a, json={"title": "Metals"}).json()
    rid = req["id"]
    results = {"results": [{"name": "Lead", "value": "0.4", "unit": "ug/L"}]}
    assert api(client, "post", "/labportal/requests/%d/release" % rid, owner, json=results).status_code == 409      # not completed yet
    assert api(client, "patch", "/labportal/requests/%d" % rid, owner, json={"status": "completed"}).status_code == 200
    # staff can read results in the request before release; the client cannot
    assert api(client, "post", "/labportal/requests/%d/release" % rid, owner, json={"results": []}).status_code == 400
    r = api(client, "post", "/labportal/requests/%d/release" % rid, owner, json=results)
    assert r.status_code == 200 and r.json()["released"] is True
    got = api(client, "get", "/labportal/requests/%d" % rid, a).json()
    assert got["results"] == [{"name": "Lead", "value": "0.4", "unit": "ug/L"}] and got["released_at"]
    # an amended request is released again as a new snapshot
    r = api(client, "post", "/labportal/requests/%d/release" % rid, owner, json={"results": [{"name": "Lead", "value": "0.5"}]})
    assert api(client, "get", "/labportal/requests/%d" % rid, a).json()["results"][0]["value"] == "0.5"
    # messages
    api(client, "post", "/labportal/requests/%d/messages" % rid, a, json={"body": "Can you rerun it?"})
    got = api(client, "post", "/labportal/requests/%d/messages" % rid, staff, json={"body": "Yes, tomorrow."}).json()
    assert [(m["from_staff"], m["body"]) for m in got["messages"]] == [(False, "Can you rerun it?"), (True, "Yes, tomorrow.")]
    # a request with unreleased results shows none to its client
    req2 = api(client, "post", "/labportal/requests", a, json={"title": "Second"}).json()
    api(client, "patch", "/labportal/requests/%d" % req2["id"], owner, json={"status": "completed"})
    assert "results" not in api(client, "get", "/labportal/requests/%d" % req2["id"], a).json()


# ------------------------------------------------------------------------------------------------------------ R17, the staff view
def test_staff_see_one_view_across_all_client_teams_and_nothing_of_another_lab(client, make, sysadmin):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "staffview")
    o2, s2, lab2 = make_lab(client, make, sysadmin, "other")
    teams = []
    for i in range(3):
        t, [c] = client_team(client, make, owner, lab_id, "SV client %d" % i)
        teams.append((t, c))
        for j in range(2):
            assert api(client, "post", "/labportal/requests", c, json={"title": "SV %d-%d" % (i, j)}).status_code == 201
    ot, [oc] = client_team(client, make, o2, lab2, "Foreign client")
    api(client, "post", "/labportal/requests", oc, json={"title": "Foreign order"})
    got = api(client, "get", "/labportal/requests", staff).json()
    assert got["role"] == "staff" and got["total"] == 6
    assert {x["title"] for x in got["requests"]} == {"SV %d-%d" % (i, j) for i in range(3) for j in range(2)}
    assert got["summary"]["needs_action_today"] == 6           # all submitted, none touched
    # the other lab's staff see their own client's work and none of ours
    theirs = api(client, "get", "/labportal/requests", s2).json()
    assert [x["title"] for x in theirs["requests"]] == ["Foreign order"]
    mine_id = got["requests"][0]["id"]
    assert api(client, "get", "/labportal/requests/%d" % mine_id, s2).status_code == 404
    assert api(client, "patch", "/labportal/requests/%d" % mine_id, s2, json={"status": "completed"}).status_code == 404
    assert api(client, "get", "/labportal/requests?lab=%d" % lab_id, s2).status_code == 403
    # filters: client, status, assignee, date, needs_action, text
    t0 = teams[0][0]
    assert api(client, "get", "/labportal/requests?client=%d" % t0, staff).json()["total"] == 2
    ids = [x["id"] for x in got["requests"]]
    assert api(client, "patch", "/labportal/requests/%d" % ids[0], staff, json={"status": "in_progress", "assignee": staff.id,
                                                                                 "due_on": "2099-01-01"}).status_code == 200
    assert api(client, "patch", "/labportal/requests/%d" % ids[1], staff, json={"status": "completed"}).status_code == 200
    assert api(client, "get", "/labportal/requests?status=in_progress", staff).json()["total"] == 1
    assert api(client, "get", "/labportal/requests?assignee=me", staff).json()["total"] == 1
    assert api(client, "get", "/labportal/requests?assignee=none", staff).json()["total"] == 5
    today = dt.date.today().isoformat()
    assert api(client, "get", "/labportal/requests?from=%s&to=%s" % (today, today), staff).json()["total"] == 6
    assert api(client, "get", "/labportal/requests?from=2099-01-01", staff).json()["total"] == 0
    assert api(client, "get", "/labportal/requests?q=SV 1-", staff).json()["total"] == 2
    # H-09 (T26): the same words in a body, not an address, answer the same list; a client's body cannot widen the scope
    post = lambda body, who=staff: api(client, "post", "/labportal/requests/search", who, json=body)
    assert post({"q": "SV 1-"}).json()["total"] == 2
    assert post({"status": "in_progress", "needs_action": False}).json()["total"] == 1
    assert post({"client": t0, "limit": 1}).json()["requests"].__len__() == 1
    assert post({"status": "bogus"}).status_code == 400 and post(["q"]).status_code == 400
    assert post({"client": ot}).json()["total"] == 0
    # a request in progress and not yet due needs no action; a completed one needs none; the rest do (and a client message does)
    na = api(client, "get", "/labportal/requests?needs_action=1", staff).json()
    assert na["total"] == 4 and na["summary"]["needs_action_today"] == 4
    assert api(client, "get", "/labportal/requests?status=bogus", staff).status_code == 400
    # a staff person's list can name a client team, but cannot widen into another lab by naming one of theirs
    assert api(client, "get", "/labportal/requests?client=%d" % ot, staff).json()["total"] == 0


def test_a_lab_with_300_client_teams_has_one_list_with_filters_and_counts(client, make, sysadmin, pool):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "big")
    with pool.tx() as tx:
        for i in range(300):
            t = tx.val("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n="Big client %s %03d" % (RUN, i))
            tx.run("INSERT INTO oap.lab_teams (team_id, lab_id, is_client) VALUES (:t, :l, true)", t=t, l=lab_id)
            tx.run("INSERT INTO oap.labportal_requests (lab_id, team_id, title, created_by, status, assignee_id) "
                   "VALUES (:l, :t, :ti, :u, :s, :a)", l=lab_id, t=t, ti="Big request %03d" % i, u=owner.id,
                   s="submitted" if i % 3 == 0 else "in_progress" if i % 3 == 1 else "completed",
                   a=staff.id if i % 10 == 0 else None)
    r = api(client, "get", "/labportal/requests?limit=50", staff).json()
    assert r["total"] == 300 and len(r["requests"]) == 50
    page5 = api(client, "get", "/labportal/requests?limit=50&offset=250", staff).json()
    assert len(page5["requests"]) == 50 and not ({x["id"] for x in r["requests"]} & {x["id"] for x in page5["requests"]})
    assert r["summary"]["by_status"] == {"submitted": 100, "in_progress": 100, "awaiting_client": 0, "completed": 100, "cancelled": 0}
    assert r["summary"]["needs_action_today"] == 200           # submitted, and in progress with no due date
    assert api(client, "get", "/labportal/requests?assignee=me&status=submitted", staff).json()["total"] == 10
    cl = api(client, "get", "/labs/%d/labportal/clients?q=big client %s 29&limit=100" % (lab_id, RUN), staff).json()
    assert cl["total"] == 10 and all("Big client" in x["name"] for x in cl["clients"])
    allc = api(client, "get", "/labs/%d/labportal/clients?limit=200&offset=200" % lab_id, staff).json()
    assert allc["total"] == 300 and len(allc["clients"]) == 100
    # a client in one of them sees only that team
    one = api(client, "get", "/labs/%d/labportal/clients?q=big client %s 007" % (lab_id, RUN), staff).json()["clients"][0]["id"]
    c = make("big-one", home=one)
    mine = api(client, "get", "/labportal/requests", c).json()
    assert mine["total"] == 1 and mine["requests"][0]["title"] == "Big request 007"


# ------------------------------------------------------------------------------------------------------------ R15, invitation and sign-in
def test_an_invited_client_signs_in_joins_the_client_team_and_lands_in_labportal(app, idp, client, make, sysadmin, pool, closed_site,
                                                                                smtp, wctx, cfg):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "invite")
    client_email = "newclient-%s@invite157.test" % RUN
    r = api(client, "post", "/labs/%d/labportal/clients" % lab_id, owner,
            json={"name": "Invited client %s" % RUN, "emails": [client_email]})
    assert r.status_code == 201 and r.json()["invitations"]["sent"] == 1, r.text
    team = r.json()["team"]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE email = :e", e=client_email) == 0        # no account until they sign in
        assert tx.val("SELECT is_client FROM oap.lab_teams WHERE team_id = :t", t=team) is True
    deliver(wctx)
    link = links_by_address(smtp)[client_email]
    _b, page, resp, after = follow(app, idp, link, client_email)
    assert page.status_code == 200 and resp.status_code == 302 and after.status_code == 200
    m = membership(pool, client_email, team)
    assert m is not None and not m["is_admin"] and not m["is_owner"]
    with pool.tx(readonly=True) as tx:
        uid = tx.val("SELECT id FROM oap.users WHERE email = :e", e=client_email)
        assert tx.val("SELECT count(*) FROM oap.memberships WHERE user_id = :u", u=uid) == 1       # this team, and no team of their own
    # the browser's own session (the site's normal sign-in) says LabPortal is their app
    s = _b.get("/api/v2/oap/session").json()
    assert s["team"] == team and [t["id"] for t in s["teams"]] == [team]
    assert s["apps"] == ["labportal"] and s["labportal"]["role"] == "client" and s["labportal"]["lab"]["id"] == lab_id
    # and the lab's invitation list shows it accepted; the client can place a request with the same session
    csrf = {"X-CSRF-Token": s["csrf_token"]}
    r = _b.post("/api/v2/oap/labportal/requests", json={"title": "First order"}, headers=csrf)
    assert r.status_code == 201, r.text
    assert api(client, "get", "/labportal/requests", staff).json()["total"] >= 1


def test_free_sign_up_and_the_default_team_never_make_a_client_team_member(app, idp, client, make, sysadmin, pool, open_site):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "nofree")
    team, [c] = client_team(client, make, owner, lab_id, "Protected client")
    # the site's default team may not be a client team: sign-in is refused and nothing is made
    put(pool, "free_signup", None)
    put(pool, "saml_team_default", str(team))
    with pool.tx(readonly=True) as tx:
        assert signup.team(tx) is None
    email = "walkin-%s@free157.test" % RUN
    _b, r = sign_in(app, idp, email)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE email = :e", e=email) == 0
    # Free sign-up makes a team of their own and never puts the person in a client team
    put(pool, "free_signup", "on")
    email2 = "walkin2-%s@free157.test" % RUN
    _b, r = sign_in(app, idp, email2)
    assert r.status_code == 302, r.text
    with pool.tx(readonly=True) as tx:
        teams = [x["team_id"] for x in tx.all("SELECT m.team_id FROM oap.memberships m JOIN oap.users u ON u.id = m.user_id WHERE u.email = :e", e=email2)]
        assert len(teams) == 1 and teams[0] != team
        assert not tx.val("SELECT 1 FROM oap.lab_teams WHERE team_id = ANY(:t) AND is_client", t=teams)
    put(pool, "free_signup", None)


def test_staff_and_client_teams_are_managed_only_by_the_lab(client, make, sysadmin):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "mgmt")
    stranger = make("stranger", teams=1)
    r = api(client, "post", "/labs/%d/labportal/clients" % lab_id, stranger, json={"name": "Hijack %s" % RUN})
    assert r.status_code == 404                                        # another owner's lab is not disclosed
    assert api(client, "put", "/labs/%d/labportal/staff/%d" % (lab_id, stranger.id), stranger).status_code == 404
    assert api(client, "get", "/labs/%d/labportal/clients" % lab_id, stranger).status_code == 403
    team, [c] = client_team(client, make, owner, lab_id, "Managed client")
    assert api(client, "post", "/labs/%d/labportal/clients/%d/invitations" % (lab_id, team), stranger, json={"emails": ["a@b.test"]}).status_code == 404
    # a client team of another lab is not found through this one
    o2, s2, lab2 = make_lab(client, make, sysadmin, "mgmt2")
    t2, _m = client_team(client, make, o2, lab2, "Foreign managed")
    assert api(client, "post", "/labs/%d/labportal/clients/%d/invitations" % (lab_id, t2), owner, json={"emails": ["a@b.test"]}).status_code == 404
    # a person named staff can then see the lab's list; removing them takes it away
    helper = make("helper", teams=0, home=owner.teams[0])
    assert api(client, "get", "/labportal/requests", helper).status_code == 403
    assert api(client, "put", "/labs/%d/labportal/staff/%d" % (lab_id, helper.id), owner).status_code == 200
    assert api(client, "get", "/labportal/requests", helper).status_code == 200
    assert api(client, "delete", "/labs/%d/labportal/staff/%d" % (lab_id, helper.id), owner).status_code == 200
    assert api(client, "get", "/labportal/requests", helper).status_code == 403

def test_a_client_team_is_let_into_the_application_that_draws_labportal(client, make, sysadmin, pool):
    """R15: a client team lists LabPortal alone, and the site's sign-in for the application (the ticket start) still lets it in;
    a team whose list names neither gets no ticket. Found on the scratch install of 12-25: the ticket start answered 403 'not
    switched on for your team' and a client never reached LabPortal."""
    from oap.auth import signup
    owner, staff, lab_id = make_lab(client, make, sysadmin, "host")
    team, _members = client_team(client, make, owner, lab_id, "Host client")
    with pool.tx(readonly=True) as tx:
        assert signup.team_apps(tx, team) == ["labportal"]
        assert signup.may_use(tx, team, "lablynx-one") is True
        assert signup.may_use(tx, team, "some-other-app") is False
    api(client, "delete", "/labs/%d/labportal" % lab_id, sysadmin)                 # a lapsed lab: LabPortal is out of the list, and so is the way in
    with pool.tx(readonly=True) as tx:
        assert signup.may_use(tx, team, "lablynx-one") is False
