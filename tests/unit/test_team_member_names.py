# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""GET /api/v2/oap/teams/{id}/member-names: the names of one team's members, open to an application acting for a
person.

Written before the route, in a session separate from the one that builds it (Charter 17.5 and 17.6). Each test marked
NOT_BUILT fails today because there is no such route. The unmarked tests pass today and must keep passing once it is built:
they pin what stays closed (the people list, one person by number, the query's memberships and teams sources, the team
list, a key naming nobody, a write to the route, a person's own read leaving no row).

What the requirement asks, and so what is tested here:
  * one team at a time, and only a team the person named is an active member of; any other team answers as a team that does
    not exist, byte for byte apart from the request id, under either scope; under a team-scope key only the key's team;
  * each active member's user number, first name and last name, and nothing else; no member archived from the team, no
    person archived from the site, nobody from a team the person is not in;
  * read-only, no body, passes read-only mode and a key that cannot write; audited as read.act_for with the team and the
    number of names; refused if the row cannot be written; a refused read leaves no row;
  * api:users.read, refused in one answer whoever is named; a key naming nobody gets none of it;
  * a person's own session and own key read it the same way; a site administrator gets a member's answer.

What was assumed, because the requirement leaves it to the build. Each is a line to change here, with the reason, if the
build decides otherwise:
  * THE ANSWER IS A JSON LIST, one object per member, each exactly {"userid", "firstname", "lastname"}: the names 2.x's
    own user objects use for the same three things. Order is not tested.
  * THE CATALOG ENTRY IS GET /api/v2/oap/teams/{team_id}/member-names, act_for true, its
    parameter named {team_id} as the one-team read's is (test_acting_reads.py's exact-list test leaves out that one path).
  * A TEAM THAT DOES NOT EXIST ANSWERS 404, as the one-team read answers a team that does not exist.
  * THE AUDIT ROW NAMES THE ROUTE AS "GET /api/v2/oap/teams/{team}/member-names", as test_acting_reads.py's AS_RECORDED
    names the one-team read, holds the team in team_id or in detail.team, and the count of names in detail.count.
  * A PERSON ARCHIVED FROM THE SITE is a user row with archived_at set; ARCHIVED FROM THE TEAM is memberships.is_archived.

Scratch databases only: one for this file from conftest, dropped when it finishes. Nothing here touches an install."""
import hashlib
import json
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from oap.audit import writer
from oap.auth import apikeys, sessions

from test_acting_reads import EVERYTHING, IDENTITY, QUERY, READ_PERMISSIONS, REDEEM, START, Opened, Sealed, _catalog, _read_only, _rows_since
from test_acting_team_and_actions import NO_SUCH_TEAM
from test_charter_v11_gaps import _top
from test_charter_v12_gaps import ACT_FOR, ACT_TEAM, _fingerprint, _person

NOT_BUILT = pytest.mark.xfail(strict=True, reason="not built yet: the route is written by another session")

NAMES = "/api/v2/oap/teams/%s/member-names"
FIELDS = {"userid", "firstname", "lastname"}
AS_RECORDED = "GET /api/v2/oap/teams/{team}/member-names"
REFUSED = "This application's approved permissions do not cover that."
NEVER_IN_IT = ("email", "@example.com", "last_login", "created_at", "is_sysadmin", "is_admin", "is_owner", "is_archived",
               "validated", "archived", "teams", "fullname")


class Named(Sealed):
    """test_acting_reads.py's sealed install, and three more people in Team A: gone (archived from Team A, still in Team C),
    left (archived from the site) and wren (in Teams A and C, active in both)."""

    def __init__(self, client, cfg, pool, world, folder):
        super().__init__(client, cfg, pool, world, folder)
        c = world.teams["C"]
        self.c = c
        self.gone = _person(pool, cfg, "gone", (self.a, c))["id"]
        self.left = _person(pool, cfg, "left", (self.a,))["id"]
        self.wren = _person(pool, cfg, "wren", (self.a, c))["id"]
        with pool.tx() as tx:
            tx.run("UPDATE oap.memberships SET is_archived = true WHERE user_id = :u AND team_id = :t", u=self.gone, t=self.a)
            tx.run("UPDATE oap.users SET archived_at = now() WHERE id = :u", u=self.left)

    def uid_of(self, who):
        if isinstance(who, int):
            return who
        return getattr(self, who) if who in ("gone", "left", "wren") else self.reach.uid(who)

    def open_for(self, key, who, team=None):
        """An application session for anyone, by name or number, opened through the ticket a browser would carry."""
        uid, team = self.uid_of(who), team or self.a
        with self.pool.tx() as tx:
            cookie = sessions.create(tx, apikeys.read_pepper(self.cfg.api_key_pepper_file), uid, team)
        r = self.client.get(START, params={"app": key["app"], "state": "x"}, follow_redirects=False,
                            headers={"Cookie": "%s=%s" % (sessions.cookie_name(self.cfg), cookie)})
        assert r.status_code == 302, r.text
        ticket = parse_qs(urlsplit(r.headers["location"]).fragment)["ticket"][0]
        r = self.client.post(REDEEM, json={"ticket": ticket, "state": "x"}, headers=key["h"])
        assert r.status_code == 200 and r.json().get("app_session"), r.text
        return Opened(key, uid, team, r.json()["app_session"], cookie)

    def names(self, h, team):
        return self.client.get(NAMES % team, headers=h)

    def active(self, team):
        """What the answer must hold: every active member of the team who is not archived from the site."""
        with self.pool.tx() as tx:
            rows = tx.all("SELECT u.id, u.firstname, u.lastname FROM oap.users u JOIN oap.memberships m ON m.user_id = u.id "
                          "WHERE m.team_id = :t AND NOT m.is_archived AND u.archived_at IS NULL AND u.deleted_at IS NULL", t=team)
        return sorted((r["id"], r["firstname"], r["lastname"]) for r in rows)


@pytest.fixture(scope="module")
def named(client, cfg, pool, world, tmp_path_factory):
    return Named(client, cfg, pool, world, tmp_path_factory.mktemp("web"))


def _as_set(r):
    assert r.status_code == 200, (r.status_code, r.text)
    got = r.json()
    assert isinstance(got, list), got
    return sorted((m["userid"], m["firstname"], m["lastname"]) for m in got)


def _not_a_team(named, h):
    """The answer the route gives these headers for a team that does not exist."""
    return _fingerprint(named.names(h, NO_SUCH_TEAM))


# ------------------------------------------------------------------------------ the catalog
def test_the_catalog_has_x41_open_to_acting():
    route = ("GET", "/api/v2/oap/teams/{team_id}/member-names")
    entry = next((e for e in _catalog() if (e["method"], e["path"]) == route), None)
    assert entry is not None, "no %s %s in the endpoint catalog" % route
    assert entry.get("act_for") is True, entry


# ------------------------------------------------------------------------------ what it answers
def test_a_member_reads_each_active_member_of_the_team_by_number_and_name(named):
    r = named.names(named.open_for(named.site, "alice").h, named.a)
    assert _as_set(r) == named.active(named.a)
    assert {named.reach.uid(w) for w in ("alice", "bob", "admin", "dana")} <= {m[0] for m in _as_set(r)}


def test_each_member_carries_the_number_and_the_two_names_and_nothing_else(named):
    r = named.names(named.open_for(named.site, "alice").h, named.a)
    assert r.status_code == 200, r.text
    assert r.json() and all(set(m) == FIELDS for m in r.json()), r.json()
    assert all(isinstance(m["userid"], int) for m in r.json())
    text = r.text
    assert not [w for w in NEVER_IN_IT if w in text], text


@pytest.mark.parametrize("who", ("gone", "left"), ids=("archived-from-the-team", "archived-from-the-site"))
def test_someone_archived_is_left_out(named, who):
    got = {m[0] for m in _as_set(named.names(named.open_for(named.site, "alice").h, named.a))}
    assert got and getattr(named, who) not in got


def test_nobody_from_a_team_the_person_is_not_in_is_in_it(named, world):
    got = {m[0] for m in _as_set(named.names(named.open_for(named.site, "alice").h, named.a))}
    assert got and not got & {world.users["bea"], world.users["out"], world.users["sys"]}


def test_a_member_of_two_teams_is_answered_each_team_on_its_own(named):
    """dana is in A and B. Each read answers its own team only: no acting read lists people across teams."""
    h = named.open_for(named.site, "dana").h
    a, b = _as_set(named.names(h, named.a)), _as_set(named.names(h, named.b))
    assert a == named.active(named.a) and b == named.active(named.b) and a != b


def test_a_site_administrator_gets_a_members_answer(named):
    """keeper is a site administrator in Team A only."""
    member = _as_set(named.names(named.open_for(named.site, "alice").h, named.a))
    h = named.open_for(named.site, "keeper").h
    assert _as_set(named.names(h, named.a)) == member
    assert _fingerprint(named.names(h, named.b)) == _not_a_team(named, h)


def test_the_persons_own_session_and_own_key_read_it_the_same_way(named, world):
    acting = _as_set(named.names(named.open_for(named.site, "alice").h, named.a))
    assert _as_set(named.cast.by_session("alice", "GET", NAMES % named.a)) == acting
    assert _as_set(named.client.get(NAMES % named.a, headers=world.h("alice"))) == acting
    assert named.client.get(NAMES % named.b, headers=world.h("alice")).status_code == 404


# ------------------------------------------------------------------------------ only the person's own teams
@pytest.mark.parametrize("who, team", (("alice", "b"), ("alice", "c"), ("bea", "a"), ("gone", "a")),
                         ids=("member-of-A-asks-B", "member-of-A-asks-C", "member-of-B-asks-A", "archived-from-A-asks-A"))
def test_a_team_the_person_is_not_an_active_member_of_answers_as_one_that_does_not_exist(named, who, team):
    own = {"alice": named.a, "bea": named.b, "gone": named.c}[who]
    h = named.open_for(named.site, who, own).h
    assert named.names(h, own).status_code == 200                       # the route is there: the refusal is about the team
    r = named.names(h, getattr(named, team))
    assert r.status_code == 404, r.text
    assert _fingerprint(r) == _not_a_team(named, h)


def test_under_a_team_scope_key_only_the_keys_team_answers(named):
    """dana is in A and B; the team-scope key is Team A's. B answers as a team that does not exist."""
    h = named.open_for(named.team, "dana").h
    assert _as_set(named.names(h, named.a)) == named.active(named.a)
    r = named.names(h, named.b)
    assert r.status_code == 404 and _fingerprint(r) == _not_a_team(named, h)


def test_one_team_only_whatever_else_the_request_says(named):
    h = named.open_for(named.site, "dana").h
    alone = _as_set(named.names(h, named.a))
    widened = named.client.get(NAMES % named.a, params={"team": named.b, "teams": "%d,%d" % (named.a, named.b), "all": 1}, headers=h)
    assert _as_set(widened) == alone
    assert named.client.get(NAMES % ("%d,%d" % (named.a, named.b)), headers=h).status_code != 200


# ------------------------------------------------------------------------------ permission and who is named
def test_it_needs_api_users_read_in_one_answer_whoever_is_named(named):
    key = named.install("site", (IDENTITY,) + tuple(p for p in READ_PERMISSIONS if p != "api:users.read"))
    full = named.names(named.open_for(named.site, "alice").h, named.a)
    assert full.status_code == 200, full.text                           # the route is there: the refusal is the permission
    answers = [named.names(named.open_for(key, who).h, named.a) for who in ("alice", "bob")]
    assert answers[0].status_code == 403 and answers[0].json()["message"] == REFUSED, answers[0].text
    assert _fingerprint(answers[0]) == _fingerprint(answers[1])


@pytest.mark.parametrize("who", ("signed-in", "not-signed-in", "does-not-exist"))
def test_a_key_acting_for_someone_with_no_application_session_gets_none_of_it(named, pool, world, who):
    """A stolen key answers exactly as a closed route does, whoever is named. Today a path with no route answers 400, not
    the closed route's 403, which is why this is marked."""
    uid = {"signed-in": world.users["alice"], "not-signed-in": world.users["out"], "does-not-exist": 2000000}[who]
    h = named.named(named.site, uid)
    top = _top(pool)
    r = named.names(h, named.a)
    assert r.status_code == 403 and _fingerprint(r) == named.closed(h)
    assert b"firstname" not in r.content and _top(pool) == top


def test_a_key_naming_nobody_gets_none_of_it(named, pool):
    """The application's key alone names nobody. Passes today, and must still pass once the route is built."""
    top = _top(pool)
    r = named.names(named.site["h"], named.a)
    assert r.status_code >= 400 and b"firstname" not in r.content
    assert _top(pool) == top


def test_the_good_session_is_what_passes_the_same_check(named):
    """The other half of the two tests above: they could pass with the route never built."""
    assert named.names(named.open_for(named.site, "alice").h, named.a).status_code == 200


# ------------------------------------------------------------------------------ read-only, and audited
@pytest.mark.parametrize("method", ("POST", "PUT", "PATCH", "DELETE"))
def test_nothing_but_a_read_goes_to_it(named, pool, method):
    h = named.open_for(named.site, "alice").h
    top = _top(pool)
    before = named.active(named.a)
    r = named.client.request(method, NAMES % named.a, json={"userid": 1, "firstname": "X"}, headers=h)
    assert r.status_code >= 400, r.text
    assert named.active(named.a) == before and not _rows_since(pool, top, "read.act_for")


def test_it_reads_with_a_key_that_cannot_write_and_in_read_only_mode(named, pool):
    key = named.install("site")
    with pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET can_write = false WHERE id = :k", k=key["id"])
    h = named.open_for(key, "alice").h
    with _read_only(pool):
        assert _as_set(named.names(h, named.a)) == named.active(named.a)


def test_a_read_that_answers_leaves_one_row_with_the_team_and_the_count(named, pool, world):
    opened = named.open_for(named.site, "dana")
    top = _top(pool)
    r = named.names(opened.h, named.b)
    assert r.status_code == 200, r.text
    rows = _rows_since(pool, top, "read.act_for")
    assert len(rows) == 1, rows
    row, detail = rows[0], rows[0]["detail"]
    assert (row["actor_kind"], row["actor_user_id"], row["api_key_id"], row["application"]) \
        == ("apikey", named.reach.uid("dana"), named.site["id"], named.site["app"])
    assert detail["route"] == AS_RECORDED and detail["app_session"] == opened.row(pool)["id"]
    assert detail["count"] == len(r.json())
    assert named.b in (row["team_id"], detail.get("team")), (row["team_id"], detail)


def test_a_refused_team_leaves_no_row_and_an_answered_one_does(named, pool):
    h = named.open_for(named.site, "alice").h
    top = _top(pool)
    assert named.names(h, named.b).status_code == 404
    assert _top(pool) == top
    assert named.names(h, named.a).status_code == 200
    assert len(_rows_since(pool, top, "read.act_for")) == 1


def test_it_is_refused_when_its_row_cannot_be_written(named, monkeypatch):
    h = named.open_for(named.site, "alice").h
    assert named.names(h, named.a).status_code == 200
    real = writer.write

    def broken(tx, actor, category, **kw):
        if category == "read.act_for":
            raise RuntimeError("the audit log cannot be written")
        return real(tx, actor, category, **kw)

    monkeypatch.setattr(writer, "write", broken)
    r = TestClient(named.client.app, raise_server_exceptions=False).get(NAMES % named.a, headers=h)
    assert r.status_code >= 400 and b"firstname" not in r.content


def test_a_persons_own_read_leaves_no_row(named, pool, world):
    top = _top(pool)
    named.cast.by_session("alice", "GET", NAMES % named.a)
    named.client.get(NAMES % named.a, headers=world.h("alice"))
    assert _top(pool) == top


# ------------------------------------------------------------------------------ what stays closed
def _closed_like_config(named, h):
    return named.client.get("/api/v2/config", headers=h).json()


@pytest.mark.parametrize("url", ("/api/v2/users", "/api/v2/users?team={a}", "/api/v2/users/{bob}", "/api/v2/users/{alice}"),
                         ids=("people-list", "people-of-a-team", "someone-by-number", "self-by-number"))
def test_the_people_list_and_one_person_by_number_stay_closed(named, world, url):
    opened = named.open_for(named.site, "alice")
    assert named.client.get("/api/v2/users/me", headers=opened.h).status_code == 200      # the session is good
    r = named.client.get(url.format(a=named.a, bob=world.users["bob"], alice=world.users["alice"]), headers=opened.h)
    assert r.status_code == 403 and r.json() == _closed_like_config(named, named.named(named.site, "alice"))
    assert b"firstname" not in r.content


@pytest.mark.parametrize("source", ("memberships", "teams"))
def test_the_query_still_has_no_door_to_memberships_or_teams(named, source):
    opened = named.open_for(named.site, "alice")
    r = named.client.post(QUERY, json={"from": source, "select": ["user", "team"]}, headers=opened.h)
    assert r.status_code == 403 and r.json() == _closed_like_config(named, named.named(named.site, "alice"))


def test_the_team_list_stays_closed_to_acting(named):
    opened = named.open_for(named.site, "alice")
    r = named.client.get("/api/v2/teams", headers=opened.h)
    assert r.status_code == 403


def test_everything_this_file_installs_holds_every_read():
    """So a refusal above is about the route's rule, not about a key that was never given the read."""
    assert "api:users.read" in EVERYTHING
