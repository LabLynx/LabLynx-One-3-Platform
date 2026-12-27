# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Labs (#157 R8 to R13), through the API against the scratch database.

R8   an account owner makes, renames, fills and empties a lab with their own key; each act leaves an audit row; a person
     who is not the account owner is refused; labs carried over from the Studio are kept, once.
R9   the session answer names each team's lab (the front end shows lab headings only for two or more).
R10  a lab's apps narrow its teams' menus; a lab administrator manages their own teams and not another lab's; storage
     per lab is read; billing reads as handled by LabLynx.
R11  a second lab with the same name, in any case, is refused, also when two requests arrive at once; the message names no
     one else's data.
R12  web names are unique ignoring case; reserved paths are refused; a renamed web name forwards and stays held.
R13  a lab's branding is in the session answer of a member of its teams; a team with no lab has none.
D.5788  the session answer carries each team's owner flag, which is not the admin flag.
"""
import itertools
import threading
import uuid

import pytest

from oap.auth import apikeys
from oap.people import labs as L

RUN = uuid.uuid4().hex[:6]
_n = itertools.count(1)
LOGO = "data:image/png;base64,iVBORw0KGgo="


class Person:
    def __init__(self, cfg, pool, tag, teams=0, sysadmin=False):
        n = next(_n)
        pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
        with pool.tx() as tx:
            self.id = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                             "VALUES (:e, :f, 'Lab', true, :s) RETURNING id", e="%s-%s-%d@labs.test" % (tag, RUN, n),
                             f=tag, s=sysadmin)
            self.teams = []
            for i in range(teams):
                self.teams.append(tx.val("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id",
                                         n="%s %s team %d-%d" % (tag, RUN, n, i)))
            for t in self.teams:
                tx.run("INSERT INTO oap.memberships (user_id, team_id, is_owner, is_admin) VALUES (:u, :t, true, true)",
                       u=self.id, t=t)
            home = self.teams[0] if self.teams else tx.val("SELECT min(id) FROM oap.teams")
            if not self.teams:
                tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=self.id, t=home)
            _k, self.key = apikeys.create(tx, pepper, self.id, home, tag, can_write=True)
        self.h = {"Authorization": self.key}


@pytest.fixture(scope="module")
def make(cfg, pool, client):
    return lambda *a, **k: Person(cfg, pool, *a, **k)


def lab(client, who, name, **more):
    r = client.post("/api/v2/oap/labs", json=dict(name=name, **more), headers=who.h)
    return r


def audit(pool, category, lab_id):
    with pool.tx() as tx:
        rows = tx.all("SELECT * FROM oap.audit_events WHERE category = :c ORDER BY id", c=category)
    return [r for r in rows if lab_id is None or (r.get("detail") or {}).get("lab") == lab_id]


def test_owner_creates_renames_fills_and_empties_a_lab_each_with_an_audit_row(client, make, pool):
    o = make("owner", teams=2)
    r = lab(client, o, "Acme Labs %s" % RUN)
    assert r.status_code == 201, r.text
    lid = r.json()["id"]
    assert r.json()["web_name"] == "acme-labs-%s" % RUN
    assert r.json()["billing"] == "Handled by LabLynx"
    assert audit(pool, "lab.create", lid)
    r = client.patch("/api/v2/oap/labs/%d" % lid, json={"name": "Acme Renamed %s" % RUN}, headers=o.h)
    assert r.status_code == 200 and r.json()["name"] == "Acme Renamed %s" % RUN
    assert audit(pool, "lab.rename", lid)
    for t in o.teams:
        assert client.put("/api/v2/oap/labs/%d/teams/%d" % (lid, t), headers=o.h).status_code == 200
    assert len(audit(pool, "lab.team_add", lid)) == 2
    got = client.get("/api/v2/oap/labs/%d" % lid, headers=o.h).json()
    assert [t["id"] for t in got["teams"]] == sorted(o.teams) or {t["id"] for t in got["teams"]} == set(o.teams)
    assert got["storage"]["used_bytes"] == 0
    assert client.delete("/api/v2/oap/labs/%d/teams/%d" % (lid, o.teams[0]), headers=o.h).status_code == 200
    assert audit(pool, "lab.team_remove", lid)
    assert [x["id"] for x in client.get("/api/v2/oap/labs", headers=o.h).json()] == [lid]


def test_someone_who_is_not_the_account_owner_is_refused_and_sees_nothing(client, make):
    o, other, member = make("o2", teams=1), make("o3", teams=1), make("m")
    lid = lab(client, o, "Private %s" % RUN).json()["id"]
    assert lab(client, member, "Member lab %s" % RUN).status_code == 403          # owns no team: no lab
    assert client.patch("/api/v2/oap/labs/%d" % lid, json={"name": "Taken over"}, headers=other.h).status_code == 404
    assert client.get("/api/v2/oap/labs/%d" % lid, headers=other.h).status_code == 404
    assert client.get("/api/v2/oap/labs", headers=other.h).json() == []
    # a lab holds only teams its account owner owns
    assert client.put("/api/v2/oap/labs/%d/teams/%d" % (lid, other.teams[0]), headers=o.h).status_code == 403


def test_a_second_lab_with_the_same_name_in_any_case_is_refused_without_naming_anyone(client, make):
    a, b = make("n1", teams=1), make("n2", teams=1)
    assert lab(client, a, "Same Name %s" % RUN, web_name="same-a-%s" % RUN).status_code == 201
    r = lab(client, b, "same name %s" % RUN, web_name="same-b-%s" % RUN)
    assert r.status_code == 409
    assert "n1" not in r.text and a.key not in r.text and str(a.id) not in r.json()["message"]
    assert r.json()["message"] == L.TAKEN_NAME


def test_two_requests_at_once_cannot_both_take_a_name(cfg, pool, make):
    people = [make("c%d" % i, teams=1) for i in range(4)]
    from oap.audit import writer as aw
    results, gate = [], threading.Barrier(len(people))

    def go(p, i):
        try:
            with pool.tx() as tx:
                gate.wait(10)
                from oap.auth import principal
                pr = principal.load(tx, p.id, p.teams[0], via="key")
                L.create(tx, pr, aw.Actor(kind="user", user_id=p.id), {"name": "Race Lab %s" % RUN, "web_name": "race-%s-%d" % (RUN, i)})
            results.append("ok")
        except Exception as e:      # noqa: BLE001
            results.append(getattr(e, "status", None) or type(e).__name__)
    ts = [threading.Thread(target=go, args=(p, i)) for i, p in enumerate(people)]
    [t.start() for t in ts]
    [t.join(30) for t in ts]
    assert results.count("ok") == 1, results
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.labs WHERE lower(name) = lower(:n)", n="Race Lab %s" % RUN) == 1


def test_web_names_collide_ignoring_case_and_reserved_paths_are_refused(client, make):
    a, b = make("w1", teams=1), make("w2", teams=1)
    assert lab(client, a, "Web One %s" % RUN, web_name="Webby-Labs-%s" % RUN).json()["web_name"] == "webby-labs-%s" % RUN
    r = lab(client, b, "Web Two %s" % RUN, web_name="WEBBY-labs-%s" % RUN)
    assert r.status_code == 409 and r.json()["message"] == L.TAKEN_WEB
    for word in ("one", "sign-in", "sign-up", "admin", "api", "static", "assets", "docs", "login", "logout", "help",
                 "eln-chat", "eln", "platform", "oap"):
        r = lab(client, b, "Reserved %s %s" % (word, RUN), web_name=word)
        assert r.status_code == 409 and r.json()["message"] == L.RESERVED_WEB, word
    assert lab(client, b, "Bad %s" % RUN, web_name="no spaces").status_code == 400


def test_a_renamed_web_name_forwards_and_stays_held(client, make, pool):
    a, b = make("r1", teams=1), make("r2", teams=1)
    lid = lab(client, a, "Fwd Lab %s" % RUN, web_name="fwd-old-%s" % RUN).json()["id"]
    r = client.patch("/api/v2/oap/labs/%d" % lid, json={"web_name": "fwd-new-%s" % RUN}, headers=a.h)
    assert r.status_code == 200 and r.json()["web_name"] == "fwd-new-%s" % RUN
    assert r.json()["former_web_names"] == ["fwd-old-%s" % RUN]
    with pool.tx() as tx:
        old, new = L.resolve(tx, "FWD-OLD-%s" % RUN), L.resolve(tx, "fwd-new-%s" % RUN)
        assert old["forwards"] is True and old["web_name"] == "fwd-new-%s" % RUN and old["id"] == lid
        assert new["forwards"] is False
        assert L.resolve(tx, "nobody-%s" % RUN) is None
    assert lab(client, b, "Grab %s" % RUN, web_name="fwd-old-%s" % RUN).status_code == 409      # held
    assert client.patch("/api/v2/oap/labs/%d" % lid, json={"web_name": "fwd-old-%s" % RUN}, headers=a.h).status_code == 200  # its own
    assert audit(pool, "lab.web_name", lid)


def test_lab_apps_narrow_the_teams_menu_and_a_lab_administrator_manages_only_their_own_lab(client, make, pool):
    o, adm, other = make("p1", teams=2), make("p2", teams=1), make("p3", teams=1)
    lid = lab(client, o, "Apps Lab %s" % RUN, teams=o.teams).json()["id"]
    other_lab = lab(client, other, "Other Lab %s" % RUN, teams=other.teams).json()["id"]
    assert client.patch("/api/v2/oap/labs/%d" % lid, json={"apps": ["app-one", "app-two"]}, headers=o.h).status_code == 200
    with pool.tx() as tx:
        from oap.auth import signup
        # #152 T23: the application every app is drawn in stays, though the lab screen never offers it
        assert signup.team_apps(tx, o.teams[0]) == ["lablynx-one", "app-one", "app-two"]
        assert signup.all_team_apps(tx)[o.teams[1]] == ["lablynx-one", "app-one", "app-two"]
        assert signup.made_team(tx, o.id) is None                      # a lab's list never makes a team look like a Free one
    assert client.patch("/api/v2/oap/labs/%d" % lid, json={"apps": None}, headers=o.h).status_code == 200
    with pool.tx() as tx:
        assert signup.team_apps(tx, o.teams[0]) is None
    # the administrator is named by the account owner; a plain person cannot name one
    with pool.tx() as tx:       # the administrator also administers one of the lab's teams (so the owner knows them: 6.2r0 B-01)
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, true)", u=adm.id, t=o.teams[1])
    assert client.put("/api/v2/oap/labs/%d/administrators/%d" % (lid, adm.id), headers=adm.h).status_code == 404
    assert client.put("/api/v2/oap/labs/%d/administrators/%d" % (lid, adm.id), headers=o.h).status_code == 200
    assert client.delete("/api/v2/oap/labs/%d/teams/%d" % (lid, o.teams[1]), headers=adm.h).status_code == 200
    assert client.delete("/api/v2/oap/labs/%d/teams/%d" % (lid, o.teams[0]), headers=adm.h).status_code == 403     # not theirs
    assert client.patch("/api/v2/oap/labs/%d" % lid, json={"name": "Hijack"}, headers=adm.h).status_code == 403     # owner only
    assert client.get("/api/v2/oap/labs/%d" % other_lab, headers=adm.h).status_code == 404                           # another lab
    assert client.delete("/api/v2/oap/labs/%d/teams/%d" % (other_lab, other.teams[0]), headers=adm.h).status_code == 404


def test_branding_reaches_the_session_of_a_member_and_a_team_with_no_lab_has_none(client, make):
    o = make("b1", teams=2)
    lid = lab(client, o, "Brand Lab %s" % RUN, teams=[o.teams[0]]).json()["id"]
    r = client.patch("/api/v2/oap/labs/%d" % lid, json={"branding": {"logo": LOGO, "primary": "#1a5fb4", "accent": "#ff7800"}}, headers=o.h)
    assert r.status_code == 200 and r.json()["branding"]["primary"] == "#1a5fb4"
    s = client.get("/api/v2/oap/session", headers=o.h).json()
    assert s["team"] == o.teams[0] and s["lab"]["branding"]["logo"] == LOGO and s["lab"]["name"] == "Brand Lab %s" % RUN
    by = {t["id"]: t for t in s["teams"]}
    assert by[o.teams[0]]["lab"]["id"] == lid and by[o.teams[1]]["lab"] is None
    for bad in ({"logo": "http://x/y.png"}, {"primary": "red"}, {"mystery": "#000000"}):
        assert client.patch("/api/v2/oap/labs/%d" % lid, json={"branding": bad}, headers=o.h).status_code == 400


def test_session_names_the_team_owner_apart_from_the_admin_flag_D5788(client, make, pool):
    o = make("s1", teams=1)
    with pool.tx() as tx:       # an administrator of someone else's team, not its owner
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, true, false)",
               u=o.id, t=tx.val("SELECT min(id) FROM oap.teams"))
    by = {t["id"]: t for t in client.get("/api/v2/oap/session", headers=o.h).json()["teams"]}
    assert by[o.teams[0]]["is_owner"] == 1
    other = [t for tid, t in by.items() if tid != o.teams[0]][0]
    assert other["is_admin"] == 1 and other["is_owner"] == 0


def test_studio_labs_are_carried_over_once_and_unchanged(client, make, pool):
    sysadm = make("sys", sysadmin=True)
    o = make("co", teams=2)
    body = {"labs": [{"origin": "studio:lab-%s" % RUN, "name": "Carried %s" % RUN, "teams": o.teams + [99999999]}]}
    r = client.post("/api/v2/oap/labs/carry-over", json=body, headers=sysadm.h)
    assert r.status_code == 200, r.text
    assert len(r.json()["made"]) == 1 and r.json()["skipped"] == [{"origin": "studio:lab-%s" % RUN, "team": 99999999}]
    lid = r.json()["made"][0]["id"]
    got = client.get("/api/v2/oap/labs/%d" % lid, headers=o.h).json()      # its teams' owner owns it
    assert got["name"] == "Carried %s" % RUN and {t["id"] for t in got["teams"]} == set(o.teams)
    again = client.post("/api/v2/oap/labs/carry-over", json=body, headers=sysadm.h).json()
    assert again["made"] == [] and again["kept"] == [{"origin": "studio:lab-%s" % RUN, "id": lid}]
    assert client.post("/api/v2/oap/labs/carry-over", json=body, headers=o.h).status_code == 403


def test_a_lab_owner_cannot_look_up_a_stranger_by_id_or_email_6_2r0_B01(client, make, pool):
    """6.2r0 B-01: every Free sign-up can make a lab; naming a person as lab administrator answered with that person's email
    and name for any id or address on the site. A person the owner shares no team with is now answered exactly as an id or
    address no account holds, and nothing about them comes back. A person in one of the owner's teams can still be named."""
    o, stranger, colleague = make("b01o", teams=1), make("b01s", teams=1), make("b01c", teams=0)
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=colleague.id, t=o.teams[0])
        s_email = tx.val("SELECT email FROM oap.users WHERE id = :u", u=stranger.id)
        nobody = tx.val("SELECT max(id) + 1000 FROM oap.users")
    lid = lab(client, o, "B01 Lab %s" % RUN, teams=o.teams).json()["id"]
    url = "/api/v2/oap/labs/%d/administrators/%s"
    missing = client.put(url % (lid, nobody), headers=o.h)
    missing_mail = client.put(url % (lid, "nobody-%s@labs.test" % RUN), headers=o.h)
    for token in (stranger.id, s_email):
        r = client.put(url % (lid, token), headers=o.h)
        same = [(x.status_code, x.json().get("message")) for x in (r, missing, missing_mail)]
        assert same[0] == same[1] == same[2] and same[0][0] == 404, same
        assert s_email not in r.text
    with pool.tx() as tx:
        assert not tx.val("SELECT 1 FROM oap.lab_admins WHERE lab_id = :l AND user_id = :u", l=lid, u=stranger.id)
    r = client.put(url % (lid, colleague.id), headers=o.h)
    assert r.status_code == 200 and colleague.id in r.json()["administrators"], r.text
