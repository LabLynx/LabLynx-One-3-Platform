# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The team name at Free sign-up (#152 R3, plan line T6b) against the real scratch database, end to end: people sign in
through HTTP and the local test identity provider (tests/saml_idp_local.py); renames go through the Platform API with
the person's own session and its CSRF token, exactly as the page and team admin send them. Nothing here reaches a live
site.

John Jones 2026-12-23 3:34 PM CST: "instead of taking the name from the email just give them the name you have already
designed for and let them change on the spot or later as they see fit. this avoids problems with gmail addresses".

  1. A Free sign-up lands on the team name page with the default name in an editable box; saving a name there renames
     the team; Keep this name leaves the default. The page's own script is run (node) to prove it sends exactly the
     calls this test sends.
  2. Later, the owner and a team administrator rename from team admin (PATCH /api/v2/teams/{id}); a plain member is
     refused; an owner who is not an administrator may still rename, and may change nothing else.
  3. A blank name, a 121-character name and another team's name in any case are refused with a plain message and
     change nothing; names are trimmed; 120 characters is allowed.
  4. Each rename writes exactly one team.rename audit row with the old and new name; a refused or unchanged one none.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from html import unescape
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.api import sso, teamname  # noqa: E402
from oap.people import admin as A  # noqa: E402
from test_free_limits_db import new_address, sign_in_from, team_of  # noqa: E402
from test_signup import account, open_site, put  # noqa: E402,F401
from test_sso import ACS, BASE, SP_ENTITY, app, cfg, idp, start  # noqa: E402,F401

FREE_APP = "lab-app"       # an app id the tests' site offers free


@pytest.fixture(autouse=True)
def _free_apps_named(pool):
    """The site names the app a new Free team may use (free_signup_apps): the Platform names no product of its own."""
    put(pool, "free_signup_apps", FREE_APP)
    yield
    put(pool, "free_signup_apps", None)

RUN = uuid.uuid4().hex[:8]
_n = [0]


def new_email(tag="p"):
    _n[0] += 1
    return "%s%d-%s@gmail-like-%s.test" % (tag, _n[0], RUN, RUN)


@pytest.fixture
def free_on(pool, open_site):
    put(pool, "free_signup", "on")
    yield open_site
    put(pool, "free_signup", None)


def sign_up(app, idp, email=None):
    """A Free sign-up through the identity provider. Returns (browser, answer, email, team id)."""
    email = email or new_email()
    b, r = sign_in_from(app, idp, email, new_address())
    assert r.status_code == 302, r.text
    _uid, team = team_of(pool_ref[0], email)
    return b, r, email, team


pool_ref = [None]


@pytest.fixture(autouse=True)
def _keep_pool(pool):
    pool_ref[0] = pool


def path_of(url):
    u = urlparse(url)
    return u.path + ("?" + u.query if u.query else "")


def team_name(pool, team):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT name FROM oap.teams WHERE id = :t", t=team)


def renames(pool, team):
    with pool.tx(readonly=True) as tx:
        return [(r["old_value"], r["new_value"], r["actor_user_id"]) for r in tx.all(
            "SELECT old_value, new_value, actor_user_id FROM oap.audit_events WHERE category = 'team.rename' "
            "AND team_id = :t ORDER BY id", t=team)]


def rename(b, team, name):
    """What the team name page's script and team admin send: the session's CSRF token, then PATCH /api/v2/teams/{id}."""
    tok = b.get("/api/v2/oap/session").json()["csrf_token"]
    return b.patch("/api/v2/teams/%d" % team, json={"name": name}, headers={"X-CSRF-Token": tok})


def box(page_html):
    m = re.search(r'<input id="tn-name" name="name" value="([^"]*)" maxlength="(\d+)"', page_html)
    assert m, page_html
    return unescape(m.group(1)), int(m.group(2))


def add_member(pool, team, email, admin=False, owner=False):
    """Fixture setup: put a signed-up person into another person's team (the invitation route is proved in T5)."""
    with pool.tx() as tx:
        uid = tx.val("SELECT id FROM oap.users WHERE email = :e", e=email)
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, :a, :o)",
               u=uid, t=team, a=admin, o=owner)
    return uid


# ------------------------------------------------------------------------------------- 1. at sign-up
def test_a_free_sign_up_lands_on_the_name_box_and_saving_there_renames_the_team(app, idp, pool, free_on):
    b, r, email, team = sign_up(app, idp)
    loc = urlparse(r.headers["location"])
    # then on to the page the sign-in was going to: with none named, LabLynx OAP Admin's home (sso.ADMIN_HOME, D.4030)
    assert loc.path.endswith(teamname.PATH) and parse_qs(loc.query)["next"] == [sso.ADMIN_HOME]
    default = "Team of " + email
    assert team_name(pool, team) == default                       # the name sign-up already gives, never the domain
    page = b.get(path_of(r.headers["location"]))
    assert page.status_code == 200 and page.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    assert box(page.text) == (default, 120)                       # the default, in an editable box
    assert 'data-team="%d"' % team in page.text and ('href="%s"' % sso.ADMIN_HOME) in page.text and "Keep this name" in page.text
    got = rename(b, team, "  Bench Chemistry Group  ")
    assert got.status_code == 200 and got.json()["name"] == "Bench Chemistry Group", got.text
    assert team_name(pool, team) == "Bench Chemistry Group"
    uid = account(pool, email)["id"]
    assert renames(pool, team) == [(default, "Bench Chemistry Group", uid)]


def test_keep_this_name_leaves_the_default(app, idp, pool, free_on):
    b, r, email, team = sign_up(app, idp)
    page = b.get(path_of(r.headers["location"]))
    keep = re.search(r'<a id="tn-keep" href="([^"]+)"', page.text).group(1)
    assert b.get(unescape(keep)).status_code in (200, 302, 307, 404)     # just the page it was going to
    assert team_name(pool, team) == "Team of " + email and renames(pool, team) == []


def test_the_page_script_sends_the_session_token_then_the_rename_and_goes_on(app, idp, pool, free_on):
    node = shutil.which("node")
    assert node, "node is needed to run the page's own script"
    b, r, email, team = sign_up(app, idp)
    page = b.get(path_of(r.headers["location"])).text
    script = re.search(r"<script nonce=\"[^\"]+\">(.*?)</script>", page, re.S).group(1)
    harness = r"""
const calls = []; const box = { value: process.argv[1] }; const msg = { textContent: '' }; let submit;
const form = { getAttribute: k => ({ 'data-team': '%d', 'data-next': '/one' })[k],
               addEventListener: (ev, fn) => { submit = fn; } };
global.document = { getElementById: id => ({ tn: form, 'tn-name': box, 'tn-msg': msg })[id] };
global.location = { href: '' };
global.fetch = (url, init) => { calls.push([init.method, url, init.headers['X-CSRF-Token'] || null, init.body || null]);
  const body = init.method === 'GET' ? { csrf_token: 'TOKEN' } : (process.argv[2] === 'refuse' ? { message: 'NOPE' } : {});
  return Promise.resolve({ ok: !(init.method === 'PATCH' && process.argv[2] === 'refuse'), status: 400,
                           json: () => Promise.resolve(body) }); };
%s
submit({ preventDefault() {} });
setTimeout(() => console.log(JSON.stringify({ calls, href: location.href, msg: msg.textContent })), 50);
""" % (team, script)
    def run(name, mode=""):
        out = subprocess.run([node, "-e", harness, name, mode], capture_output=True, text=True, timeout=30)
        assert out.returncode == 0, out.stderr
        return json.loads(out.stdout)
    ok = run("  New Name  ")
    assert ok["calls"] == [["GET", "../api/v2/oap/session", None, None],
                           ["PATCH", "../api/v2/teams/%d" % team, "TOKEN", json.dumps({"name": "New Name"}, separators=(",", ":"))]]
    assert ok["href"] == "/one" and ok["msg"] == ""
    bad = run("Taken", "refuse")                                   # the API's own words are shown; the page stays
    assert bad["href"] == "" and bad["msg"] == "NOPE"
    blank = run("   ")                                             # nothing sent for a blank box
    assert blank["calls"] == [] and blank["msg"] == A.NAME_BLANK
    long_ = run("x" * 121)
    assert long_["calls"] == [] and long_["msg"] == A.NAME_LONG % 121


def test_a_long_email_still_gets_a_default_name_within_120_characters(app, idp, pool, free_on):
    email = ("l" * 60) + "-" + RUN + "@" + ("d" * 60) + "-" + RUN + ".test"
    b, r, _e, team = sign_up(app, idp, email)
    name = team_name(pool, team)
    assert len(name) == 120 and name == ("Team of " + email)[:120]
    assert box(b.get(path_of(r.headers["location"])).text)[0] == name


def test_without_a_session_or_the_right_the_page_just_goes_on(app, idp, pool, free_on, world):
    from fastapi.testclient import TestClient
    anon = TestClient(app, base_url=BASE, follow_redirects=False)
    r = anon.get(teamname.PATH + "?next=/one")
    assert r.status_code == 302 and r.headers["location"] == "/one"
    r = anon.get(teamname.PATH + "?next=https://elsewhere.example/x")
    assert r.status_code == 302 and r.headers["location"] == "/"             # never another site
    b, _r, owner, team = sign_up(app, idp)
    pb, _r2, plain, _t = sign_up(app, idp)
    add_member(pool, team, plain)
    assert pb.patch("/api/v2/oap/session", json={"team": team},
                    headers={"X-CSRF-Token": pb.get("/api/v2/oap/session").json()["csrf_token"]}).status_code == 200
    r = pb.get(teamname.PATH + "?next=/one")                                   # a plain member sees no box
    assert r.status_code == 302 and r.headers["location"] == "/one"


def test_an_existing_person_signing_in_again_is_not_offered_the_box(app, idp, pool, free_on):
    _b, _r, email, _team = sign_up(app, idp)
    _b2, r = sign_in_from(app, idp, email, new_address())
    assert r.status_code == 302 and teamname.PATH not in r.headers["location"]


# ------------------------------------------------------------------------------------- 2. later, from team admin
def test_owner_and_team_admin_rename_later_and_a_plain_member_is_refused(app, idp, pool, free_on):
    ob, _r, owner, team = sign_up(app, idp)
    ab, _r, adm, _t = sign_up(app, idp)
    pb, _r, plain, _t = sign_up(app, idp)
    xb, _r, own2, _t = sign_up(app, idp)
    a_uid = add_member(pool, team, adm, admin=True)
    add_member(pool, team, plain)
    o2_uid = add_member(pool, team, own2, owner=True)               # an owner who is not an administrator
    default = "Team of " + owner
    assert rename(ob, team, "Owner Named " + RUN).status_code == 200
    assert rename(ab, team, "Admin Named " + RUN).status_code == 200
    r = rename(pb, team, "Member Named " + RUN)
    assert r.status_code == 403 and r.json()["message"] == A.NAME_NOT_YOURS, r.text
    assert team_name(pool, team) == "Admin Named " + RUN
    assert rename(xb, team, "Second Owner " + RUN).status_code == 200
    tok = xb.get("/api/v2/oap/session").json()["csrf_token"]
    r = xb.patch("/api/v2/teams/%d" % team, json={"name": "X" + RUN, "announcement": "hi"}, headers={"X-CSRF-Token": tok})
    assert r.status_code == 403                                    # an owner alone renames, and changes nothing else
    o_uid = account(pool, owner)["id"]
    assert renames(pool, team) == [(default, "Owner Named " + RUN, o_uid),
                                   ("Owner Named " + RUN, "Admin Named " + RUN, a_uid),
                                   ("Admin Named " + RUN, "Second Owner " + RUN, o2_uid)]


# The Studio's team page (eln-ai-studio/ai-chat/one-administration.js, teamNameCard) is workspace code, not the
# Platform's: its test stays in the workspace copy of this file.


# ------------------------------------------------------------------------------------- 3. refusals
def test_blank_too_long_and_taken_names_are_refused_plainly_and_change_nothing(app, idp, pool, free_on, world):
    ob, _r, owner, team = sign_up(app, idp)
    _b2, _r2, other, other_team = sign_up(app, idp)
    assert rename(_b2, other_team, "Shared Lab " + RUN).status_code == 200
    before = team_name(pool, team)
    for name, words in (("", A.NAME_BLANK), ("    ", A.NAME_BLANK), ("y" * 121, A.NAME_LONG % 121),
                        ("shared lab " + RUN.upper(), A.NAME_TAKEN),
                        ("  SHARED LAB " + RUN + " ", A.NAME_TAKEN),
                        ("team " + "a", A.NAME_TAKEN)):
        r = rename(ob, team, name)
        assert r.status_code == 400 and r.json()["message"] == words, (name, r.text)
    assert team_name(pool, team) == before and renames(pool, team) == []
    assert "at most 120 characters" in A.NAME_LONG % 121
    assert "already" not in A.NAME_TAKEN and "Another team" not in A.NAME_TAKEN      # D.5776: it never says a team has the name
    r = rename(ob, team, "z" * 120)                                # exactly 120 is allowed
    assert r.status_code == 200 and team_name(pool, team) == "z" * 120
    r = rename(ob, team, ("Z" * 120))                              # its own name in another case is not "taken"
    assert r.status_code == 200 and team_name(pool, team) == "Z" * 120


# ------------------------------------------------------------------------------------- 4. the audit log
def test_each_rename_is_one_team_rename_row_with_old_and_new(app, idp, pool, free_on):
    ob, _r, owner, team = sign_up(app, idp)
    names = ["First %s" % RUN, "Second %s" % RUN, "Third %s" % RUN]
    for n in names:
        assert rename(ob, team, n).status_code == 200
    assert rename(ob, team, names[-1]).status_code == 200           # unchanged: no row
    assert rename(ob, team, "").status_code == 400                  # refused: no row
    uid = account(pool, owner)["id"]
    assert renames(pool, team) == [("Team of " + owner, names[0], uid), (names[0], names[1], uid),
                                   (names[1], names[2], uid)]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'team.update' AND target = 'name' "
                      "AND team_id = :t", t=team) == 0
