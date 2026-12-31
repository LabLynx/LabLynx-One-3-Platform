# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""What an application's key may read for a person, and what stands between a stolen key and that read.

Redeeming a ticket opens an application session. Its token goes to the application's server, once, and comes back in
X-OAP-App-Session on each request. With an open session a key may read through a closed list of routes, as that person.
With anything else the request answers exactly as a closed route does, before the person named is looked at. So a key
alone reads as nobody, whoever is signed in.

An application session lives on its platform session. Every way of ending that one ends this one, because it is read on
every request. Thirty minutes idle or twelve hours open ends it too. Using it never keeps the platform session alive.

Each read that answers writes one audit row in category read.act_for, where acting is decided. If the row cannot be
written, the read is refused.

Writes follow the same rule on a sealed install. One server setting, off by default, lets a write go on a live session
alone, for an application with no package on the record, and it never covers a read.

A job has no person, so it holds no application session. It may read one thing, the records it may change, on a closed
list of fields, and each such read leaves a row of its own.

What was assumed, because the specification leaves it to the build. Each is a line to change here, with the reason, if
the build decides otherwise:
  * THE REDEEM ANSWER CARRIES THE TOKEN IN app_session, beside userid and the rest. A key with no scope gets no such name.
  * THE TABLE IS oap.application_sessions, with id, token_hash (bytes), user_id, app, api_key_id, session_hash (the
    platform session's id_hash), teams (an integer array), opened_at and last_used_at.
  * AN AUDIT ROW NAMES THE SESSION IN detail.app_session, BY THE TABLE'S id, and the route in detail.route, by its method
    and path. One record is the row's record_id. Anything else is detail.count, and an export adds detail.format.
  * THE SETTING IS Settings.act_writes_on_live_session, read from OAP_ACT_WRITES_ON_LIVE_SESSION.
  * THE ONE 403 IS THE ANSWER A CLOSED ROUTE GIVES TODAY. A read of /users/<number> and the query's memberships and teams
    sources give the same one.
  * A SESSION PRESENTED WITH NOBODY NAMED ANSWERS 403, with no read done.
  * REDEEMING A TICKET IS A WRITE TO READ-ONLY MODE, as every other POST is that is not marked as a read, so these tests
    open the session first and turn read-only on after it.
  * THE CATALOG MARKS A JOB'S ROUTES job true.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import contextlib
import hashlib
import json
import logging
import os
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient

from oap import settings as settings_mod
from oap.api import deps
from oap.audit import writer
from oap.auth import apikeys, sessions
from oap.files import store as store_mod
from oap.main import create_app
from oap.worker import handlers, runner

from test_acting_team_and_actions import (NO_SUCH_ID, NO_SUCH_TEAM, WAY_IDS, WAYS_IN, Reach, _cmt02, _in_team_b, _lnk05, _next, _rec04,
                                          _rqa02, _status_url, _upl02)
from test_charter_v11_gaps import _id, _rows, _top
from test_charter_v12_gaps import ACT_FOR, ACT_TEAM, CATALOG, ENTRIES, MAKE_KEY, READ_ONLY, VERIFY, _fingerprint
from test_packages_api import HOST_KEYS, WANTED, approve, uploaded, wanted_row

SESSION = "X-OAP-App-Session"
FIELD = "app_session"
SETTING = "act_writes_on_live_session"
START, REDEEM = "/api/v2/oap/application-tickets/start", "/api/v2/oap/application-tickets/redeem"
QUERY = "/api/v2/oap/query"
ITEMS = "/api/v2/items"
NOBODY = 2000000
IDENTITY = "api:identity.read"
READ_PERMISSIONS = ("api:entries.read", "api:items.read", "api:templates.read", "api:teams.read", "api:users.read", "api:site.read")
WRITE_PERMISSIONS = ("api:entries.write", "api:items.write", "api:templates.write", "api:teams.write")
EVERYTHING = (IDENTITY,) + READ_PERMISSIONS + WRITE_PERMISSIONS
# every read on the list, and the one read each needs
NEEDS = {"records": "api:entries.read", "record": "api:entries.read", "comments": "api:entries.read", "uploads": "api:entries.read",
         "upload": "api:entries.read", "statuses": "api:teams.read", "tags": "api:teams.read", "groups": "api:teams.read",
         "team": "api:teams.read", "me": "api:users.read", "info": "api:site.read", "bookings": "api:items.read",
         "query": "api:entries.read", "batch read": "api:entries.read", "extra fields": "api:entries.read", "history": "api:entries.read",
         "where found": "api:entries.read"}
LISTED = tuple(sorted(NEEDS))
# "requests" left this list: open for the person's own requests only, proved in
# test_request_actions_acting.py; asked with no person named it still gets the one refusal (the test below)
OFF_THE_LIST = ("teams", "users", "config", "signature keys", "session", "keys", "one status")
# Where the catalog has each, by method and path
ON_THE_CATALOG = {"records": ("GET", "/api/v2/{kind}"), "record": ("GET", "/api/v2/{kind}/{id}"), "comments": ("GET", "/api/v2/{kind}/{id}/comments"),
                  "uploads": ("GET", "/api/v2/{kind}/{id}/uploads"), "upload": ("GET", "/api/v2/{kind}/{id}/uploads/{upload_id}"),
                  "statuses": ("GET", "/api/v2/teams/{team_id}/{lookup}"), "tags": ("GET", "/api/v2/teams/{team_id}/tags"),
                  "groups": ("GET", "/api/v2/teams/{team_id}/teamgroups"), "team": ("GET", "/api/v2/teams/{team_id}"), "me": ("GET", "/api/v2/users/{user_id}"),
                  "info": ("GET", "/api/v2/info"), "bookings": ("GET", "/api/v2/events"),
                  "query": ("POST", "/api/v2/oap/query"),
                  "batch read": ("POST", "/api/v2/oap/{kind}/batch-read"), "extra fields": ("GET", "/api/v2/oap/{kind}/extra-fields"),
                  "where found": ("POST", "/api/v2/oap/{kind}/where-found"),
                  "history": ("GET", "/api/v2/oap/{kind}/{id}/changelog"), "teams": ("GET", "/api/v2/teams"), "users": ("GET", "/api/v2/users"),
                  "config": ("GET", "/api/v2/config"), "signature keys": ("GET", "/api/v2/users/me/sig_keys"), "session": ("GET", "/api/v2/oap/session"),
                  "requests": ("GET", "/api/v2/oap/request_actions"), "keys": ("GET", "/api/v2/apikeys"),
                  "one status": ("GET", "/api/v2/teams/{team_id}/{lookup}/{lookup_id}")}
JOB_ROUTES = {("PATCH", "/api/v2/{kind}/{id}"), ("POST", "/api/v2/{kind}/{id}/comments"), ("POST", "/api/v2/teams/{team_id}/{lookup}"),
              ("POST", "/api/v2/oap/query")}
# What the row a read leaves says of each
AS_RECORDED = {"records": "GET /api/v2/{kind}", "record": "GET /api/v2/{kind}/{rec_id}", "comments": "GET /api/v2/{kind}/{rec_id}/comments",
               "uploads": "GET /api/v2/{kind}/{rec_id}/uploads", "upload": "GET /api/v2/{kind}/{rec_id}/uploads/{upload_id}",
               "statuses": "GET /api/v2/teams/{team}/{lookup}", "tags": "GET /api/v2/teams/{team}/tags", "groups": "GET /api/v2/teams/{team}/teamgroups",
               "team": "GET /api/v2/teams/{team}", "me": "GET /api/v2/users/{user}", "info": "GET /api/v2/info", "bookings": "GET /api/v2/events",
               "query": "POST /api/v2/oap/query", "batch read": "POST /api/v2/oap/{kind}/batch-read", "extra fields": "GET /api/v2/oap/{kind}/extra-fields",
               "where found": "POST /api/v2/oap/{kind}/where-found",
               "history": "GET /api/v2/oap/{kind}/{rec_id}/changelog"}
WHOLE_DAY = {"start": "2000-01-01T00:00:00", "end": "2200-01-01T00:00:00"}


class Opened:
    """An application session as the application's server holds it."""

    def __init__(self, key, uid, team, token, cookie):
        self.key, self.uid, self.team, self.token, self.cookie = key, uid, team, token, cookie

    @property
    def h(self):
        return dict(self.key["h"], **{ACT_FOR: str(self.uid), ACT_TEAM: str(self.team), SESSION: self.token})

    def row(self, pool):
        with pool.tx() as tx:
            return dict(tx.one("SELECT * FROM oap.application_sessions WHERE token_hash = :h", h=hashlib.sha256(self.token.encode()).digest()))


class Sealed:
    """A sealed install: an installed application's keys, one of each scope, and a record with something on it. Team A's
    alice owns the entry; dana belongs to Teams A and B; dora belongs to A and is an admin of B."""

    def __init__(self, client, cfg, pool, world, folder):
        self.client, self.cfg, self.pool, self.world = client, cfg, pool, world
        self.reach = Reach(client, cfg, pool, world)
        self.cast = self.reach.cast
        self.a, self.b = self.cast.a, self.cast.b
        web = folder / "web.json"
        web.write_text(json.dumps({"apps_domain": "example.test", "host_prefix": "", "platform_host": "lab.other.test"}))
        cfg.web_settings_file = str(web)
        if hasattr(cfg, SETTING):
            setattr(cfg, SETTING, False)
        self.host = {"Authorization": client.post(HOST_KEYS, json={"name": "this file's Host"}, headers=world.h("sys")).json()["key"]}
        self.site, self.team = self.install("site"), self.install("team")
        h = world.h("alice")
        self.item = self.reach.record(_next("An instrument"), "alice", ITEMS, 40, 40)
        self.entry = self.reach.record(_next("A record"), "alice", ENTRIES, 30, 30)
        url = "%s/%d" % (ENTRIES, self.entry)
        assert client.patch(url, json={"body": "<p>The body</p>", "metadata": json.dumps({"extra_fields": {"Batch": {"type": "text", "value": "B-1"}}})},
                            headers=h).status_code == 200
        assert client.post(url + "/comments", json={"comment": "A comment"}, headers=h).status_code < 300
        upload = client.post(url + "/uploads", files={"file": ("note.txt", b"a small file", "text/plain")}, headers=h)
        self.upload = _id(upload)
        assert client.post("%s/items_links/%d" % (url, self.item), headers=h).status_code < 300

    def install(self, scope="site", permissions=EVERYTHING):
        """An application as the Host installs it: its package approved and wanted, and its first key."""
        app = _next("sealed")
        client, world = self.client, self.world
        pkg = uploaded(client, world, app, "1.0.0", tuple(permissions), extra={"key": {"act_for": scope}} if scope else None)
        assert approve(client, world, pkg).status_code == 200
        r = client.put("%s/%s" % (WANTED, app), json=dict({"package_id": pkg["id"]}, **({"scope": scope} if scope else {})), headers=world.h("sys"))
        assert r.status_code == 200, r.text
        key = wanted_row(client, self.host, app)["app_key"]
        with self.pool.tx() as tx:
            kid = tx.val("SELECT api_key_id FROM oap.key_limits WHERE app = :a", a=app)
            tx.run("UPDATE oap.api_keys SET team_id = :t WHERE id = :k", t=self.a, k=kid)
        return {"id": kid, "key": key, "app": app, "h": {"Authorization": key}}

    def sign_in(self, who, team=None):
        uid = self.reach.uid(who)
        with self.pool.tx() as tx:
            return sessions.create(tx, apikeys.read_pepper(self.cfg.api_key_pepper_file), uid, team or self.a)

    def ticket(self, key, cookie, state="x"):
        r = self.client.get(START, params={"app": key["app"], "state": state}, follow_redirects=False,
                            headers={"Cookie": "%s=%s" % (sessions.cookie_name(self.cfg), cookie)})
        assert r.status_code == 302, r.text
        return parse_qs(urlsplit(r.headers["location"]).fragment)["ticket"][0]

    def redeem(self, key, ticket, state="x"):
        return self.client.post(REDEEM, json={"ticket": ticket, "state": state}, headers=key["h"])

    def opened(self, key, who="alice", team=None, cookie=None):
        cookie = cookie or self.sign_in(who, team)
        r = self.redeem(key, self.ticket(key, cookie))
        assert r.status_code == 200, r.text
        token = r.json().get(FIELD)
        assert token, "no application session was opened"
        return Opened(key, self.reach.uid(who), team or self.a, token, cookie)

    def named(self, key, who, team=None, token=None):
        """A request naming someone, with the key and whatever token is given."""
        uid = who if isinstance(who, int) else self.reach.uid(who)
        h = dict(key["h"], **{ACT_FOR: str(uid), ACT_TEAM: str(team or self.a)})
        return dict(h, **{SESSION: token}) if token else h

    def closed(self, h):
        """The answer a route off the list gives these headers: what every failure of the session check must equal."""
        return _fingerprint(self.client.get("/api/v2/teams", headers=h))

    def age(self, opened, **sets):
        """Moves a session's clock, as time would."""
        assignments = ", ".join("%s = now() - CAST(:%s AS interval)" % (k, k) for k in sets)
        with self.pool.tx() as tx:
            tx.run("UPDATE oap.application_sessions SET " + assignments + " WHERE token_hash = :h",
                   h=hashlib.sha256(opened.token.encode()).digest(), **sets)

    def end_platform_session(self, cookie, sql):
        with self.pool.tx() as tx:
            tx.run("UPDATE oap.sessions SET " + sql + " WHERE id_hash = :h", h=sessions.hash_cookie(cookie))

    def by_cookie(self, cookie, method, url, **kw):
        c, jar = self.client, {sessions.cookie_name(self.cfg): cookie}
        try:
            token = c.get("/api/v2/oap/session", cookies=jar).json()["csrf_token"]
            return c.request(method, url, cookies=jar, headers={"X-CSRF-Token": token}, **kw)
        finally:
            c.cookies.clear()

    def read(self, h, route):
        method, url, body = self.routes()[route]
        return self.client.request(method, url, json=body, headers=h)

    def routes(self):
        """Every read on the list, each as (method, url, body)."""
        rec = "%s/%d" % (ENTRIES, self.entry)
        team = "/api/v2/teams/%d" % self.a
        return {"records": ("GET", ENTRIES, None), "record": ("GET", rec, None), "comments": ("GET", rec + "/comments", None),
                "uploads": ("GET", rec + "/uploads", None), "upload": ("GET", "%s/uploads/%d" % (rec, self.upload), None),
                "statuses": ("GET", team + "/experiments_status", None), "tags": ("GET", team + "/tags", None),
                "groups": ("GET", team + "/teamgroups", None), "team": ("GET", team, None), "me": ("GET", "/api/v2/users/me", None),
                "info": ("GET", "/api/v2/info", None), "bookings": ("GET", "/api/v2/events?start=%(start)s&end=%(end)s" % WHOLE_DAY, None),
                "query": ("POST", QUERY, {"from": "entries", "select": ["id", "title"]}),
                "batch read": ("POST", "/api/v2/oap/entries/batch-read", {"ids": [self.entry]}),
                "where found": ("POST", "/api/v2/oap/entries/where-found", {"word": "a", "teams": [self.a]}),
                "extra fields": ("GET", "/api/v2/oap/entries/extra-fields", None), "history": ("GET", "/api/v2/oap/entries/%d/changelog" % self.entry, None)}


@pytest.fixture(scope="module")
def sealed(client, cfg, pool, world, tmp_path_factory):
    return Sealed(client, cfg, pool, world, tmp_path_factory.mktemp("web"))


@contextlib.contextmanager
def _read_only(pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        yield
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


@pytest.fixture
def read_only(pool):
    with _read_only(pool):
        yield


@pytest.fixture
def setting_on(cfg):
    setattr(cfg, SETTING, True)
    yield
    setattr(cfg, SETTING, False)


def _body(r):
    """The answer to compare. /info's server_time is the clock at the moment of the read, so two reads a second
    apart differ there and nowhere else; it is left out (the gate once failed on that alone)."""
    if "json" not in r.headers.get("content-type", ""):
        return r.content
    out = r.json()
    if isinstance(out, dict) and "server_time" in out:
        out = {k: v for k, v in out.items() if k != "server_time"}
    return out


def _catalog():
    if not os.path.exists(CATALOG):
        pytest.skip("a published copy: the endpoint catalog is not part of it")
    with open(CATALOG, encoding="utf-8") as fh:
        return json.load(fh)


def _rows_since(pool, top, category):
    return [dict(r) for r in _rows(pool, "id > :t AND category = :c", t=top, c=category)]


# ------------------------------------------------------------------------------ the list of reads
def test_the_table_of_reads_answers_for_the_persons_own_key(sealed):
    """What these tests send is a good request. A refusal below is about acting, not about the request."""
    for route in LISTED:
        r = sealed.read(sealed.world.h("alice"), route)
        assert r.status_code == 200, (route, r.text)


def _route(entry):
    return entry["method"], entry["path"]


def test_the_list_above_is_on_the_catalog():
    routes = {_route(e) for e in _catalog()}
    assert not {ON_THE_CATALOG[n] for n in LISTED + OFF_THE_LIST} - routes


def test_the_catalog_opens_exactly_the_reads_on_the_list():
    reads = {ON_THE_CATALOG["query"], ON_THE_CATALOG["batch read"], ON_THE_CATALOG["where found"]}
    marked = {_route(e) for e in _catalog() if e.get("act_for") and (e["method"] == "GET" or _route(e) in reads)}
    # The team member names route is proved in test_team_member_names.py, written before it is built; left out here so
    # this test holds both before and after it is added to the catalog. Nothing else may join the list unseen.
    # The request actions route likewise, in test_request_actions_acting.py
    # The field names across teams (X-97) are for a site administrator named in an open session: proved in test_field_names_report.py
    # The team app lists (X-165, #64 LVF6t) are proved in test_lvf6t_team_list_gates_acting.py
    marked = {m for m in marked if m[1] not in ("/api/v2/oap/teams/{team_id}/member-names", "/api/v2/oap/request_actions",
                                                "/api/v2/oap/{kind}/field-names", "/api/v2/oap/team-apps")}
    # App storage reads (D.5805) have their own permission per collection (storage:<collection>:read) and their own
    # proofs, team isolation included: test_app_storage_d5805.py
    marked = {m for m in marked if not m[1].startswith("/api/v2/apps/{app}/collections/")}
    assert marked == {ON_THE_CATALOG[n] for n in LISTED}


def test_the_catalog_opens_none_of_the_reads_off_the_list():
    off = {ON_THE_CATALOG[n] for n in OFF_THE_LIST}
    assert not [e["id"] for e in _catalog() if _route(e) in off and e.get("act_for")]


def test_the_catalog_marks_a_jobs_routes_and_no_others():
    assert {_route(e) for e in _catalog() if e.get("job")} == JOB_ROUTES


@pytest.mark.parametrize("route", LISTED)
def test_a_listed_read_answers_for_a_person_with_an_open_session(sealed, route):
    r = sealed.read(sealed.opened(sealed.site, "alice").h, route)
    own = sealed.cast.by_session("alice", *sealed.routes()[route][:2], json=sealed.routes()[route][2])
    assert (r.status_code, _body(r)) == (200, _body(own)), route


def test_the_changelog_of_an_item_is_on_the_list_too(sealed):
    r = sealed.client.get("/api/v2/oap/items/%d/changelog" % sealed.item, headers=sealed.opened(sealed.site, "alice").h)
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("who, base", (("bob", 30), ("admin", 20), ("bea", 20)), ids=("member", "team-admin", "no-access"))
def test_each_person_gets_their_own_sessions_answer(sealed, who, base):
    eid = sealed.reach.record(_next("Read by"), "alice", ENTRIES, base, base)
    url = "%s/%d" % (ENTRIES, eid)
    team = sealed.b if who == "bea" else sealed.a
    r = sealed.client.get(url, headers=sealed.opened(sealed.site, who, team).h)
    own = sealed.cast.by_session(who, "GET", url)
    assert (r.status_code, _body(r)) == (own.status_code, _body(own))


def test_a_site_administrator_named_gets_a_members_answer(sealed):
    """keeper is a site administrator of no team's records here, and may read a private record in person."""
    eid = sealed.reach.record(_next("Private"), "alice", ENTRIES, 10, 10)
    url = "%s/%d" % (ENTRIES, eid)
    member = sealed.client.get(url, headers=sealed.opened(sealed.site, "bob").h)
    named = sealed.client.get(url, headers=sealed.opened(sealed.site, "keeper").h)
    assert (named.status_code, named.json()["message"]) == (member.status_code, member.json()["message"])


@pytest.mark.parametrize("route, url", (("teams", "/api/v2/teams"), ("users", "/api/v2/users"), ("config", "/api/v2/config"),
                                        ("signature keys", "/api/v2/users/me/sig_keys"), ("session", "/api/v2/oap/session"),
                                        ("requests", "/api/v2/oap/request_actions"), ("keys", "/api/v2/apikeys"),
                                        ("audit", "/api/v2/oap/audit"),
                                        ("one status", "/api/v2/teams/current/experiments_status/1")),
                         ids=lambda v: v if not v.startswith("/") else "")
def test_a_read_off_the_list_gets_the_one_refusal_even_with_a_session(sealed, pool, route, url):
    opened = sealed.opened(sealed.site, "alice")
    assert sealed.read(opened.h, "record").status_code == 200            # the session is good: only the route is closed
    top = _top(pool)
    r = sealed.client.get(url, headers=opened.h)
    assert r.status_code == 403
    assert r.json() == sealed.client.get("/api/v2/config", headers=sealed.named(sealed.site, "alice")).json()
    assert _top(pool) == top


def test_a_read_added_later_stays_closed(sealed, pool):
    app, calls = sealed.client.app, []

    def added(c=Depends(deps.ctx)):
        calls.append(c.principal.user_id)
        return {"ok": True}

    app.add_api_route("/api/v2/oap/read-added-in-this-test", added, methods=["GET"])
    try:
        opened = sealed.opened(sealed.site, "alice")
        assert sealed.read(opened.h, "record").status_code == 200
        r = sealed.client.get("/api/v2/oap/read-added-in-this-test", headers=opened.h)
        assert r.status_code == 403 and calls == []
    finally:
        app.router.routes.pop()


@pytest.mark.parametrize("who", ("self", "someone-else", "nobody"))
def test_the_person_read_answers_only_for_me(sealed, world, who):
    opened = sealed.opened(sealed.site, "alice")
    assert sealed.client.get("/api/v2/users/me", headers=opened.h).status_code == 200
    number = {"self": world.users["alice"], "someone-else": world.users["bob"], "nobody": NOBODY}[who]
    r = sealed.client.get("/api/v2/users/%d" % number, headers=opened.h)
    assert r.status_code == 403
    assert r.json() == sealed.client.get("/api/v2/config", headers=sealed.named(sealed.site, "alice")).json()


@pytest.mark.parametrize("source", ("memberships", "teams"))
def test_the_query_has_no_door_to_people_or_teams(sealed, source):
    opened = sealed.opened(sealed.site, "alice")
    assert sealed.read(opened.h, "query").status_code == 200
    r = sealed.client.post(QUERY, json={"from": source}, headers=opened.h)
    assert r.status_code == 403
    assert r.json() == sealed.client.get("/api/v2/config", headers=sealed.named(sealed.site, "alice")).json()


def test_the_query_answers_on_records_and_events(sealed):
    opened = sealed.opened(sealed.site, "alice")
    assert sealed.client.post(QUERY, json={"from": "items", "select": ["id"]}, headers=opened.h).status_code == 200
    assert sealed.client.post(QUERY, json={"from": "events", "select": ["id"]}, headers=opened.h).status_code == 200


# ------------------------------------------------------------------------------ the team rule
def _team_b_read(sealed, way):
    who, eid = _in_team_b(sealed.reach, way)
    assert sealed.cast.by_session(who, "GET", "%s/%d" % (ENTRIES, eid)).status_code == 200    # the way in is real
    return sealed.opened(sealed.team, who), eid


@pytest.mark.parametrize("suffix", ("", "/comments", "/uploads"), ids=("record", "comments", "uploads"))
@pytest.mark.parametrize("way", WAYS_IN, ids=WAY_IDS)
def test_another_teams_record_reads_as_one_that_does_not_exist(sealed, way, suffix):
    opened, eid = _team_b_read(sealed, way)
    h = opened.h
    r = sealed.client.get("%s/%d%s" % (ENTRIES, eid, suffix), headers=h)
    assert r.status_code == 404, r.text
    assert _fingerprint(r) == _fingerprint(sealed.client.get("%s/%d%s" % (ENTRIES, NO_SUCH_ID, suffix), headers=h))


@pytest.mark.parametrize("way", WAYS_IN, ids=WAY_IDS)
def test_another_teams_change_history_reads_as_one_that_does_not_exist(sealed, way):
    opened, eid = _team_b_read(sealed, way)
    url = "/api/v2/oap/entries/%d/changelog"
    r = sealed.client.get(url % eid, headers=opened.h)
    assert _fingerprint(r) == _fingerprint(sealed.client.get(url % NO_SUCH_ID, headers=opened.h))


@pytest.mark.parametrize("way", WAYS_IN, ids=WAY_IDS)
def test_a_list_query_and_count_hold_only_the_team_named(sealed, way):
    opened, eid = _team_b_read(sealed, way)
    listed = sealed.client.get(ENTRIES, params={"limit": 1000}, headers=opened.h)
    assert listed.status_code == 200 and eid not in [r["id"] for r in listed.json()]
    rows = sealed.client.post(QUERY, json={"from": "entries", "select": ["id", "team"], "limit": 1000}, headers=opened.h).json()
    assert eid not in [r[0] for r in rows["rows"]] and {r[1] for r in rows["rows"]} <= {sealed.a}
    count = sealed.client.post(QUERY, json={"from": "entries", "aggregates": ["count"]}, headers=opened.h).json()
    assert count["rows"][0][0] == len(rows["rows"])


@pytest.mark.parametrize("way", WAYS_IN, ids=WAY_IDS)
def test_the_batch_read_lists_another_teams_record_under_missing(sealed, way):
    opened, eid = _team_b_read(sealed, way)
    got = sealed.client.post("/api/v2/oap/entries/batch-read", json={"ids": [eid, sealed.entry]}, headers=opened.h).json()
    assert got["missing"] == [eid] and got["refused"] == []
    assert [r["id"] for r in got["records"]] == [sealed.entry]


def test_a_link_to_another_teams_record_is_not_in_the_answer(sealed, world):
    theirs = sealed.reach.record(_next("Team B's instrument"), "bea", ITEMS, 40, 40)
    mine = sealed.entry
    assert sealed.client.post("%s/%d/items_links/%d" % (ENTRIES, mine, theirs), headers=world.h("alice")).status_code < 300
    answer = sealed.client.get("%s/%d" % (ENTRIES, mine), headers=sealed.opened(sealed.team, "dana").h)
    assert answer.status_code == 200 and str(theirs) not in [str(x.get("entityid")) for x in answer.json().get("items_links", [])]


@pytest.mark.parametrize("url", ("/api/v2/teams/{team}", "/api/v2/teams/{team}/experiments_status", "/api/v2/teams/{team}/tags",
                                 "/api/v2/teams/{team}/teamgroups"), ids=("team", "statuses", "tags", "groups"))
def test_another_team_in_a_path_is_a_team_that_does_not_exist(sealed, url):
    h = sealed.opened(sealed.team, "dana").h
    r = sealed.client.get(url.format(team=sealed.b), headers=h)
    assert _fingerprint(r) == _fingerprint(sealed.client.get(url.format(team=NO_SUCH_TEAM), headers=h))


def test_another_team_in_a_body_or_a_parameter_is_a_team_that_does_not_exist(sealed):
    h = sealed.opened(sealed.team, "dana").h
    c = sealed.client
    ask = lambda t: c.post(QUERY, json={"from": "entries", "select": ["id"], "team": t}, headers=h)           # noqa: E731
    assert _fingerprint(ask(sealed.b)) == _fingerprint(ask(NO_SUCH_TEAM))
    fields = lambda t: c.get("/api/v2/oap/entries/extra-fields", params={"team": t}, headers=h)               # noqa: E731
    assert _fingerprint(fields(sealed.b)) == _fingerprint(fields(NO_SUCH_TEAM))


def test_the_person_read_lists_only_the_team_named(sealed):
    got = sealed.client.get("/api/v2/users/me", headers=sealed.opened(sealed.team, "dana").h).json()
    assert [t["id"] for t in got["teams"]] == [sealed.a]


def test_status_lists_equal_those_of_a_person_who_holds_only_the_team(sealed):
    url = "/api/v2/teams/%d/experiments_status" % sealed.a
    r = sealed.client.get(url, headers=sealed.opened(sealed.team, "dana").h)
    assert r.json() == sealed.cast.by_session("bob", "GET", url).json()


def test_extra_fields_are_built_from_the_team_named_and_not_from_a_kept_answer(sealed):
    name = _next("Only in Team B")
    eid = sealed.reach.record(_next("Team B's fields"), "bea", ENTRIES, 40, 40)
    meta = json.dumps({"extra_fields": {name: {"type": "text", "value": "x"}}})
    assert sealed.client.patch("%s/%d" % (ENTRIES, eid), json={"metadata": meta}, headers=sealed.world.h("bea")).status_code == 200
    url = "/api/v2/oap/entries/extra-fields"
    wide = sealed.client.get(url, headers=sealed.opened(sealed.site, "dana").h)            # the wider reach is asked first, and kept
    assert name in [f["name"] for f in wide.json()["fields"]]
    narrow = sealed.client.get(url, headers=sealed.opened(sealed.team, "dana").h)
    assert name not in [f["name"] for f in narrow.json()["fields"]]


def test_a_booking_in_another_team_is_not_in_the_answer(sealed, world):
    item = sealed.reach.record(_next("Team B's bookable"), "bea", ITEMS, 40, 40)
    assert sealed.client.patch("%s/%d" % (ITEMS, item), json={"is_bookable": 1}, headers=world.h("bea")).status_code == 200
    ev = _id(sealed.client.post("/api/v2/events/%d" % item, json={"start": "2030-01-01T10:00:00", "end": "2030-01-01T11:00:00", "title": "B"},
                                headers=world.h("bea")))
    got = sealed.client.get("/api/v2/events", params=WHOLE_DAY, headers=sealed.opened(sealed.team, "dana").h)
    assert got.status_code == 200 and ev not in [e["id"] for e in got.json()]


@pytest.mark.parametrize("way", WAYS_IN, ids=WAY_IDS)
def test_a_site_scope_key_reads_as_the_persons_session(sealed, way):
    who, eid = _in_team_b(sealed.reach, way)
    url = "%s/%d" % (ENTRIES, eid)
    r = sealed.client.get(url, headers=sealed.opened(sealed.site, who).h)
    assert (r.status_code, _body(r)) == (200, _body(sealed.cast.by_session(who, "GET", url)))


# ------------------------------------------------------------------------------ the permission rule
@pytest.mark.parametrize("route", LISTED)
def test_each_read_needs_its_permission_in_one_answer_whoever_is_named(sealed, route):
    key = sealed.install("site", (IDENTITY,) + tuple(p for p in READ_PERMISSIONS if p != NEEDS[route]))
    answers = [sealed.read(sealed.opened(key, who).h, route) for who in ("alice", "bob")]
    assert answers[0].status_code == 403
    assert answers[0].json()["message"] == "This application's approved permissions do not cover that."
    assert _fingerprint(answers[0]) == _fingerprint(answers[1])


def test_a_key_holding_only_one_read_reads_nothing_else(sealed):
    key = sealed.install("site", (IDENTITY, "api:entries.read"))
    h = sealed.opened(key, "alice").h
    assert sealed.read(h, "record").status_code == 200
    for url in ("%s/%d" % (ITEMS, sealed.item), "/api/v2/teams/%d" % sealed.a, "/api/v2/users/me"):
        assert sealed.client.get(url, headers=h).status_code == 403, url
    for body in ({"from": "items"}, {"from": "events"}, {"from": "entries", "select": ["id", "links.items.title"]}):
        assert sealed.client.post(QUERY, json=body, headers=h).status_code == 403, body


def test_a_read_goes_with_a_key_that_cannot_write_and_in_read_only_mode(sealed, pool):
    key = sealed.install("site")
    with pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET can_write = false WHERE id = :k", k=key["id"])
    h = sealed.opened(key, "alice").h
    with _read_only(pool):
        for route in ("query", "batch read", "record"):
            assert sealed.read(h, route).status_code == 200, route


# ------------------------------------------------------------------------------ the audit row
@pytest.mark.parametrize("route", LISTED)
def test_a_read_that_answers_leaves_one_row(sealed, pool, world, route):
    opened = sealed.opened(sealed.site, "alice")
    top = _top(pool)
    assert sealed.read(opened.h, route).status_code == 200
    rows = _rows_since(pool, top, "read.act_for")
    assert len(rows) == 1
    row = rows[0]
    assert (row["actor_kind"], row["actor_user_id"], row["api_key_id"], row["application"], row["team_id"]) \
        == ("apikey", world.users["alice"], sealed.site["id"], sealed.site["app"], sealed.a)
    detail = row["detail"]
    assert detail["route"] == AS_RECORDED[route] and detail["app_session"] == opened.row(pool)["id"]
    if route in ("record", "comments", "uploads", "upload", "history"):
        assert row["record_id"] == sealed.entry
    else:
        assert isinstance(detail.get("count"), int)
    assert _rows(pool, "id > :t AND category <> 'read.act_for'", t=top) == []


def test_a_list_row_counts_the_records_answered(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    top = _top(pool)
    r = sealed.client.get(ENTRIES, params={"limit": 3}, headers=opened.h)
    assert _rows_since(pool, top, "read.act_for")[0]["detail"]["count"] == len(r.json())


def test_an_export_names_its_format(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    top = _top(pool)
    assert sealed.client.get(ENTRIES, params={"format": "csv"}, headers=opened.h).status_code == 200
    assert _rows_since(pool, top, "read.act_for")[0]["detail"]["format"] == "csv"


def test_the_rows_verify_and_the_person_reads_them(sealed, pool, world):
    opened = sealed.opened(sealed.site, "alice")
    top = _top(pool)
    assert sealed.read(opened.h, "record").status_code == 200
    assert sealed.client.get(VERIFY, headers=world.h("sys")).json()["ok"]
    seen = sealed.client.get("/api/v2/oap/audit", params={"category": "read.act_for"}, headers=world.h("alice")).json()["events"]
    assert [e["id"] for e in seen if e["id"] > top]


def test_a_persons_own_read_leaves_no_acting_row(sealed, pool, world):
    """A session's read and a person's own key's read are not an application's: no read.act_for row. Since #103 R107 they
    leave their access entry (read.access), one each, naming the record (test_access_recording.py proves the rest)."""
    top = _top(pool)
    url = "%s/%d" % (ENTRIES, sealed.entry)
    assert sealed.cast.by_session("alice", "GET", url).status_code == 200
    assert sealed.client.get(url, headers=world.h("alice")).status_code == 200
    rows = _rows(pool, "id > :t", t=top)
    assert [(r["category"], r["record_id"]) for r in rows] == [("read.access", sealed.entry)] * 2


def test_a_refused_read_leaves_no_row(sealed, pool):
    opened = sealed.opened(sealed.site, "bea", sealed.b)
    private = sealed.reach.record(_next("Not Bea's"), "alice", ENTRIES, 10, 10)
    top = _top(pool)
    assert sealed.client.get("%s/%d" % (ENTRIES, private), headers=opened.h).status_code >= 400
    assert sealed.client.get("/api/v2/config", headers=opened.h).status_code == 403
    assert _top(pool) == top


def test_a_read_is_refused_when_its_row_cannot_be_written(sealed, pool, monkeypatch):
    opened = sealed.opened(sealed.site, "alice")
    assert sealed.read(opened.h, "record").status_code == 200
    real = writer.write

    def broken(tx, actor, category, **kw):
        if category == "read.act_for":
            raise RuntimeError("the audit log cannot be written")
        return real(tx, actor, category, **kw)

    monkeypatch.setattr(writer, "write", broken)
    answer = TestClient(sealed.client.app, raise_server_exceptions=False).get("%s/%d" % (ENTRIES, sealed.entry), headers=opened.h)
    assert answer.status_code >= 400 and b"The body" not in answer.content


def test_read_only_mode_does_not_stop_the_row(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    with _read_only(pool):
        top = _top(pool)
        assert sealed.read(opened.h, "batch read").status_code == 200
        assert len(_rows_since(pool, top, "read.act_for")) == 1


# ------------------------------------------------------------------------------ the key alone reads as nobody
@pytest.mark.parametrize("route", LISTED)
@pytest.mark.parametrize("who", ("signed-in", "holds-a-session", "not-signed-in", "does-not-exist"))
def test_a_key_alone_reads_as_nobody(sealed, pool, world, route, who):
    """A stolen key. Whoever is named, and whatever they have open, the answer is the closed route's, with no row."""
    named = {"signed-in": "alice", "holds-a-session": "bob", "not-signed-in": "out", "does-not-exist": NOBODY}[who]
    if who == "holds-a-session":
        try:
            sealed.opened(sealed.site, "bob")
        except AssertionError:
            pass                                         # today nothing opens: the rule below holds either way
    h = sealed.named(sealed.site, named)
    top = _top(pool)
    assert _fingerprint(sealed.read(h, route)) == sealed.closed(h)
    assert _top(pool) == top


def _made_up(sealed):
    return sealed.named(sealed.site, "alice", token="m" * 43)


def _ended(sealed):
    opened = sealed.opened(sealed.site, "alice")
    sealed.age(opened, last_used_at="31 minutes")
    return opened.h


def _another_persons(sealed):
    theirs = sealed.opened(sealed.site, "bob")
    return sealed.named(sealed.site, "alice", token=theirs.token)


def _another_applications(sealed):
    theirs = sealed.opened(sealed.team, "alice")
    return sealed.named(sealed.site, "alice", token=theirs.token)


def _revoked_key(sealed):
    key = sealed.install("site")
    opened = sealed.opened(key, "alice")
    with sealed.pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE id = :k", k=key["id"])
    remade = sealed.install("site")
    return sealed.named(remade, "alice", token=opened.token)


def _outside_its_reach(sealed):
    opened = sealed.opened(sealed.team, "dana")
    return sealed.named(sealed.team, "dana", sealed.b, opened.token)


def _nobody_with_a_token(sealed):
    opened = sealed.opened(sealed.site, "alice")
    return sealed.named(sealed.site, NOBODY, token=opened.token)


# Only a token that was once good needs the build. A made-up one is refused today because every read is closed.
BAD_SESSIONS = (("an-ended-session", _ended), ("another-persons", _another_persons), ("another-applications", _another_applications),
                ("under-a-revoked-key", _revoked_key), ("a-team-outside-its-reach", _outside_its_reach),
                ("a-person-who-does-not-exist", _nobody_with_a_token))


def test_a_made_up_token_answers_exactly_as_a_closed_route(sealed, pool):
    h = _made_up(sealed)
    top = _top(pool)
    for route in ("record", "query", "me"):
        assert _fingerprint(sealed.read(h, route)) == sealed.closed(h), route
    assert _top(pool) == top


@pytest.mark.parametrize("name, make", BAD_SESSIONS, ids=[b[0] for b in BAD_SESSIONS])
def test_a_bad_session_answers_exactly_as_a_closed_route(sealed, pool, name, make):
    h = make(sealed)
    top = _top(pool)
    for route in ("record", "query", "me"):
        assert _fingerprint(sealed.read(h, route)) == sealed.closed(h), route
    assert _top(pool) == top


def test_a_good_session_for_a_person_is_what_passes_the_same_check(sealed):
    """The other half of the test above: it could pass with every route still closed."""
    assert sealed.read(sealed.opened(sealed.site, "alice").h, "record").status_code == 200


def test_a_refused_read_counts_as_the_credentials_own(cfg, sealed):
    limited = settings_mod.Settings(**{**cfg.__dict__, "rate_burst": 3, "rate_sustained": 20})
    with TestClient(create_app(limited)) as c:
        limiter = c.app.state.limiter
        stopped = limiter.clock()
        limiter.clock = lambda: stopped
        codes = [c.get(ENTRIES, headers=sealed.named(sealed.site, NOBODY + n)).status_code for n in range(4)]
    assert codes == [403, 403, 403, 429]


def test_a_key_naming_nobody_still_reads_what_it_read(sealed):
    key = sealed.install("site", ("api:teams.read",))
    assert sealed.client.get("/api/v2/teams", headers=key["h"]).status_code == 200


# ------------------------------------------------------------------------------ opening a session
def test_redeeming_with_a_scoped_key_answers_the_token_beside_who_it_is(sealed, world):
    r = sealed.redeem(sealed.site, sealed.ticket(sealed.site, sealed.sign_in("alice")))
    got = r.json()
    assert got["userid"] == world.users["alice"] and len(got[FIELD]) >= 43
    assert r.headers["cache-control"] == "no-store"


def test_a_key_with_no_scope_learns_who_it_is_and_opens_nothing(sealed, world):
    key = sealed.install(None)
    r = sealed.redeem(key, sealed.ticket(key, sealed.sign_in("alice")))
    assert r.status_code == 200 and r.json()["userid"] == world.users["alice"] and FIELD not in r.json()


def test_a_key_with_no_scope_leaves_no_session_row(sealed, pool):
    key = sealed.install(None)
    assert sealed.redeem(key, sealed.ticket(key, sealed.sign_in("alice"))).status_code == 200
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.application_sessions WHERE app = :a", a=key["app"]) == 0


def test_a_second_redeem_of_a_ticket_opens_nothing(sealed, pool):
    key = sealed.install("site")
    ticket = sealed.ticket(key, sealed.sign_in("alice"))
    assert FIELD in sealed.redeem(key, ticket).json()
    assert sealed.redeem(key, ticket).status_code == 403
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.application_sessions WHERE app = :a", a=key["app"]) == 1


def test_the_store_holds_only_the_tokens_hash(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    row = opened.row(pool)
    assert bytes(row["token_hash"]) == hashlib.sha256(opened.token.encode()).digest()
    assert opened.token not in repr(row)


def test_the_token_is_32_random_bytes(sealed):
    tokens = {sealed.opened(sealed.site, "alice").token for _ in range(3)}
    assert len(tokens) == 3 and all(len(t) == 43 for t in tokens)


def test_the_session_names_who_and_what_it_was_opened_under(sealed, pool, world):
    opened = sealed.opened(sealed.site, "dana")
    row = opened.row(pool)
    assert (row["user_id"], row["app"], row["api_key_id"]) == (sealed.cast.dana["id"], sealed.site["app"], sealed.site["id"])
    assert bytes(row["session_hash"]) == sessions.hash_cookie(opened.cookie)
    assert sorted(row["teams"]) == sorted((sealed.a, sealed.b))


def test_under_a_team_scope_key_the_reach_is_only_the_keys_team(sealed, pool):
    assert list(sealed.opened(sealed.team, "dana").row(pool)["teams"]) == [sealed.a]


def test_the_opening_is_on_the_identity_row_by_its_id_and_never_its_token(sealed, pool):
    top = _top(pool)
    opened = sealed.opened(sealed.site, "alice")
    rows = _rows_since(pool, top, "application.identity")
    assert len(rows) == 1 and rows[0]["detail"]["app_session"] == opened.row(pool)["id"]
    assert opened.token not in repr(rows)


def test_a_person_may_hold_several_one_for_each_ticket(sealed):
    first, second = sealed.opened(sealed.site, "alice"), sealed.opened(sealed.site, "alice")
    assert first.token != second.token
    assert sealed.read(first.h, "record").status_code == sealed.read(second.h, "record").status_code == 200


def test_a_session_on_a_request_naming_nobody_is_refused(sealed):
    key = sealed.install("site", (IDENTITY, "api:teams.read"))
    opened = sealed.opened(key, "alice")
    plain = sealed.client.get("/api/v2/teams", headers=key["h"])
    assert plain.status_code == 200
    r = sealed.client.get("/api/v2/teams", headers=dict(key["h"], **{SESSION: opened.token}))
    assert r.status_code == 403


def test_the_token_alone_is_nothing(sealed):
    """It stands beside a key. It is not a credential."""
    opened = sealed.opened(sealed.site, "alice")
    assert sealed.client.get(ENTRIES, headers={SESSION: opened.token}).status_code == 401
    assert sealed.client.get(ENTRIES, headers=dict(sealed.world.h("alice"), **{SESSION: opened.token})).status_code == 403


def test_the_token_is_in_no_browser_answer_log_line_or_audit_row(sealed, pool, world, capfd):
    kept = []

    class Keep(logging.Handler):
        def emit(self, record):
            kept.append(record.getMessage())

    handler, root, top = Keep(logging.DEBUG), logging.getLogger(), _top(pool)
    level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        opened = sealed.opened(sealed.site, "alice")
        sealed.read(opened.h, "record")
        browser = sealed.by_cookie(opened.cookie, "GET", "/api/v2/oap/session")
        events = sealed.client.get("/api/v2/oap/audit", headers=world.h("sys")).text
    finally:
        root.removeHandler(handler)
        root.setLevel(level)
    streams = capfd.readouterr()
    digest = hashlib.sha256(opened.token.encode()).hexdigest()
    for text in (browser.text, events, repr(_rows(pool, "id > :t", t=top)), streams.out, streams.err, " ".join(kept)):
        assert opened.token not in text and digest not in text


# ------------------------------------------------------------------------------ what ends a session
def _sign_out(sealed, opened):
    sealed.by_cookie(opened.cookie, "DELETE", "/api/v2/oap/session")


def _single_logout(sealed, opened):
    """What a signed logout request does to the rows, sso.py's own update."""
    sealed.end_platform_session(opened.cookie, "revoked_at = now()")


def _platform_idle(sealed, opened):
    sealed.end_platform_session(opened.cookie, "expires_at = now() - interval '1 second'")


def _key_revoked(sealed, opened):
    with sealed.pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE id = :k", k=opened.key["id"])


def _archived(sealed, opened):
    with sealed.pool.tx() as tx:
        tx.run("UPDATE oap.users SET archived_at = now() WHERE id = :u", u=opened.uid)


def _idle(sealed, opened):
    sealed.age(opened, last_used_at="30 minutes")


def _twelve_hours(sealed, opened):
    sealed.age(opened, opened_at="12 hours")


def _platform_past_idle_limit(sealed, opened):
    """6.2 review P62-07: past the current idle limit, though the stored expires_at (from a longer limit) is still ahead."""
    sealed.end_platform_session(opened.cookie, "last_seen_at = now() - interval '2 hours', expires_at = now() + interval '1 hour'")


def _platform_past_total_limit(sealed, opened):
    """6.2 review P62-07: signed in longer ago than the current total limit, expires_at still ahead."""
    sealed.end_platform_session(opened.cookie, "created_at = now() - interval '13 hours', expires_at = now() + interval '1 hour'")


ENDINGS = (("sign-out", _sign_out), ("single-logout", _single_logout), ("the-platform-sessions-idle-end", _platform_idle),
           ("the-platform-session-past-its-idle-limit", _platform_past_idle_limit),
           ("the-platform-session-past-its-total-limit", _platform_past_total_limit),
           ("the-key-revoked", _key_revoked), ("the-person-archived", _archived), ("30-minutes-with-no-use", _idle),
           ("12-hours-with-steady-use", _twelve_hours))


@pytest.mark.parametrize("name, end", ENDINGS, ids=[e[0] for e in ENDINGS])
def test_each_ending_closes_the_next_read(sealed, pool, name, end):
    key = sealed.install("site")
    opened = sealed.opened(key, "bob")
    assert sealed.read(opened.h, "record").status_code == 200
    end(sealed, opened)
    top = _top(pool)
    try:
        if name == "the-key-revoked":
            assert sealed.read(opened.h, "record").status_code == 401        # a revoked key is no key: the answer it always gets
        else:
            assert _fingerprint(sealed.read(opened.h, "record")) == sealed.closed(opened.h)
        assert _top(pool) == top
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET archived_at = NULL WHERE id = :u", u=opened.uid)


def test_a_session_just_inside_each_limit_still_reads(sealed):
    opened = sealed.opened(sealed.site, "alice")
    sealed.age(opened, last_used_at="29 minutes", opened_at="11 hours 59 minutes")
    assert sealed.read(opened.h, "record").status_code == 200


def test_use_moves_the_last_use_and_nothing_else(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    sealed.age(opened, last_used_at="10 minutes", opened_at="1 hour")
    with pool.tx() as tx:
        # within the 15-minute idle limit: past it the platform session ends the application's (6.2 review P62-07)
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '10 minutes', expires_at = now() + interval '1 hour' WHERE id_hash = :h",
               h=sessions.hash_cookie(opened.cookie))
        before = dict(tx.one("SELECT last_seen_at, expires_at FROM oap.sessions WHERE id_hash = :h", h=sessions.hash_cookie(opened.cookie)))
    was = opened.row(pool)
    assert sealed.read(opened.h, "record").status_code == 200
    now = opened.row(pool)
    assert now["last_used_at"] > was["last_used_at"] and now["opened_at"] == was["opened_at"]
    with pool.tx() as tx:
        assert dict(tx.one("SELECT last_seen_at, expires_at FROM oap.sessions WHERE id_hash = :h", h=sessions.hash_cookie(opened.cookie))) == before


def test_signing_out_of_one_browser_leaves_a_session_opened_from_another(sealed):
    one, other = sealed.opened(sealed.site, "alice"), sealed.opened(sealed.site, "alice")
    _sign_out(sealed, one)
    assert _fingerprint(sealed.read(one.h, "record")) == sealed.closed(one.h)
    assert sealed.read(other.h, "record").status_code == 200


def test_a_membership_removed_stops_that_team_and_one_added_needs_a_new_ticket(sealed, pool, world):
    c = world.teams["C"]
    opened = sealed.opened(sealed.site, "dana")
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=sealed.cast.dana["id"], t=c)
    try:
        h = sealed.named(sealed.site, "dana", c, opened.token)
        assert _fingerprint(sealed.client.get(ENTRIES, headers=h)) == sealed.closed(h)
        with pool.tx() as tx:
            tx.run("UPDATE oap.memberships SET is_archived = true WHERE user_id = :u AND team_id = :t", u=sealed.cast.dana["id"], t=sealed.b)
        h = sealed.named(sealed.site, "dana", sealed.b, opened.token)
        assert sealed.client.get(ENTRIES, headers=h).status_code == 403
        assert sealed.client.get(ENTRIES, headers=sealed.named(sealed.site, "dana", sealed.a, opened.token)).status_code == 200
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=sealed.cast.dana["id"], t=c)
            tx.run("UPDATE oap.memberships SET is_archived = false WHERE user_id = :u AND team_id = :t", u=sealed.cast.dana["id"], t=sealed.b)


def test_the_cleanup_removes_ended_sessions_and_no_open_one(sealed, pool, cfg):
    gone, kept = sealed.opened(sealed.site, "alice"), sealed.opened(sealed.site, "alice")
    sealed.age(gone, last_used_at="31 minutes")
    ctx = runner.WorkerCtx(pool=pool, settings=cfg, store=store_mod.for_settings(cfg), log=logging.getLogger("oap.test"))
    handlers.sessions_cleanup(ctx, None)
    with pool.tx() as tx:
        left = tx.all("SELECT token_hash FROM oap.application_sessions")
    hashes = {bytes(r["token_hash"]) for r in left}
    assert hashlib.sha256(kept.token.encode()).digest() in hashes
    assert hashlib.sha256(gone.token.encode()).digest() not in hashes


# ------------------------------------------------------------------------------ writes on a sealed install
def _create(client, h, eid, item):
    return client.post(ENTRIES, json={"title": "Acted"}, headers=h)


def _add_status(client, h, eid, item):
    return client.post(_status_url("current"), json={"title": _next("Status"), "color": "#112233"}, headers=h)


def _change_status(client, h, eid, item):
    rows = client.get(_status_url("current"), headers=h)
    return client.patch(_status_url("current", rows.json()[0]["id"]), json={"title": _next("Renamed")}, headers=h)


def _tag(client, h, eid, item):
    return client.post("%s/%d/tags" % (ENTRIES, eid), json={"tag": _next("tag")}, headers=h)


def _request_action(client, h, eid, item):
    return _rqa02(client, h, eid, H_BOB[0])


H_BOB = [None]
WRITES = (("create", _create), ("change", _rec04), ("comment", _cmt02), ("attach", _upl02), ("link", _lnk05), ("request", _request_action),
          ("new status", _add_status), ("tag", _tag))
WRITE_IDS = [w[0] for w in WRITES]


def _writable(sealed, world):
    H_BOB[0] = world.users["bob"]
    return sealed.reach.record(_next("Writable"), "admin", ENTRIES, 30, 30)


@pytest.mark.parametrize("route, send", WRITES, ids=WRITE_IDS)
def test_the_table_of_writes_works_for_the_person_themselves(sealed, world, route, send):
    r = send(sealed.client, world.h("admin"), _writable(sealed, world), sealed.item)
    assert r.status_code < 300, r.text


ALONE = [pytest.param(*w, id=w[0]) for w in WRITES]


@pytest.mark.parametrize("route, send", ALONE)
@pytest.mark.parametrize("who", ("signed-in", "does-not-exist"))
def test_a_key_alone_writes_as_nobody(sealed, pool, world, route, send, who):
    eid = _writable(sealed, world)
    h = sealed.named(sealed.site, "admin" if who == "signed-in" else NOBODY)
    top = _top(pool)
    r = send(sealed.client, h, eid, sealed.item)
    assert _fingerprint(r) == sealed.closed(h), r.text
    assert _top(pool) == top


@pytest.mark.parametrize("name, make", BAD_SESSIONS, ids=[b[0] for b in BAD_SESSIONS])
def test_a_bad_session_writes_as_nobody(sealed, pool, world, name, make):
    h = make(sealed)
    top = _top(pool)
    r = sealed.client.post(ENTRIES, json={"title": "Refused"}, headers=h)
    assert _fingerprint(r) == sealed.closed(h), r.text
    assert _top(pool) == top


@pytest.mark.parametrize("route, send", WRITES, ids=WRITE_IDS)
def test_a_write_goes_with_an_open_session_and_its_row_holds_the_id(sealed, pool, world, route, send):
    opened = sealed.opened(sealed.site, "admin")
    eid = _writable(sealed, world)
    top = _top(pool)
    r = send(sealed.client, opened.h, eid, sealed.item)
    assert r.status_code < 300, r.text
    rows = [dict(x) for x in _rows(pool, "id > :t", t=top)]
    assert rows and all((x["detail"] or {}).get("app_session") == opened.row(pool)["id"] for x in rows)


def test_the_setting_is_off_by_default():
    assert not getattr(settings_mod.Settings(), SETTING, False)


def test_the_setting_is_read_from_the_settings_file(tmp_path):
    env = tmp_path / "oap.env"
    env.write_text("OAP_ACT_WRITES_ON_LIVE_SESSION=1\n")
    assert getattr(settings_mod.load(env_file=str(env)), SETTING) is True
    env.write_text("")
    assert getattr(settings_mod.load(env_file=str(env)), SETTING) is False


def _no_package_key(sealed):
    r = sealed.client.post(MAKE_KEY, json={"app": _next("bare"), "scope": "site", "name": "no package", "permissions": list(WRITE_PERMISSIONS + READ_PERMISSIONS)},
                           headers=sealed.cast.keeper["h"])
    assert r.status_code == 201, r.text
    return {"id": r.json()["id"], "key": r.json()["key"], "h": {"Authorization": r.json()["key"]}}


def test_with_the_setting_on_a_write_needs_only_the_live_session(sealed, setting_on):
    r = sealed.client.post(ENTRIES, json={"title": "On a live session"}, headers=sealed.named(_no_package_key(sealed), "alice"))
    assert r.status_code == 201, r.text
    assert sealed.client.post(ENTRIES, json={"title": "No session"}, headers=sealed.named(_no_package_key(sealed), "out", sealed.world.teams["C"])).status_code == 403


def test_with_the_setting_off_a_key_with_no_package_writes_as_nobody(sealed, cfg):
    key = _no_package_key(sealed)
    h = sealed.named(key, "alice")
    assert _fingerprint(sealed.client.post(ENTRIES, json={"title": "Off"}, headers=h)) == sealed.closed(h)


def test_the_setting_has_no_effect_for_an_application_with_a_package(sealed, setting_on, pool):
    h = sealed.named(sealed.site, "alice")
    top = _top(pool)
    assert _fingerprint(sealed.client.post(ENTRIES, json={"title": "Packaged"}, headers=h)) == sealed.closed(h)
    assert _top(pool) == top


def test_the_setting_never_covers_a_read(sealed, setting_on, pool):
    h = sealed.named(_no_package_key(sealed), "alice")
    top = _top(pool)
    for route in ("record", "query", "batch read"):
        assert _fingerprint(sealed.read(h, route)) == sealed.closed(h), route
    assert _top(pool) == top


def test_nothing_in_the_database_or_an_api_turns_the_setting_on(sealed, pool, world):
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('act_writes_on_live_session', '1'), ('OAP_ACT_WRITES_ON_LIVE_SESSION', '1')")
    try:
        sealed.client.patch("/api/v2/config", json={"act_writes_on_live_session": "1"}, headers=world.h("sys"))
        h = sealed.named(_no_package_key(sealed), "alice")
        assert _fingerprint(sealed.client.post(ENTRIES, json={"title": "Still off"}, headers=h)) == sealed.closed(h)
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name IN ('act_writes_on_live_session', 'OAP_ACT_WRITES_ON_LIVE_SESSION')")


# ------------------------------------------------------------------------------ a job's read
JOB_PERMISSIONS = ("api:jobs.write", "api:entries.read", "api:entries.write", "api:teams.write")
JOB_FIELDS = ["id", "title", "team", "category", "category.title", "status", "status.title", "state", "locked", "canwrite_base", "modified_at"]
CLOSED_TO_A_JOB = ("body", "owner.email", "owner.fullname", "tags", "links.items.title")


@pytest.fixture(scope="module")
def job(sealed):
    return sealed.install("site", JOB_PERMISSIONS)


def _job_query(sealed, key, select=None, **more):
    return sealed.client.post(QUERY, json=dict({"from": "entries", "select": select or ["id"], "limit": 1000}, **more), headers=key["h"])


def _ids(answer):
    assert answer.status_code == 200, answer.text
    return [r[0] for r in answer.json()["rows"]]


def test_the_fields_a_job_names_are_the_querys_own(sealed, world):
    """Good names, so a refusal below is about the job and not the spelling."""
    r = sealed.client.post(QUERY, json={"from": "entries", "select": JOB_FIELDS + ["meta:Batch"], "limit": 1}, headers=world.h("alice"))
    assert r.status_code == 200, r.text


def test_a_job_finds_records_at_base_20_and_above_and_not_at_10(sealed, job):
    at = {base: sealed.reach.record(_next("Job's"), "alice", ENTRIES, 10, base) for base in (10, 20, 30)}
    found = _ids(_job_query(sealed, job))
    assert at[20] in found and at[30] in found and at[10] not in found


def test_a_job_reads_every_listed_field_and_an_extra_field_by_name(sealed, job):
    r = _job_query(sealed, job, JOB_FIELDS + ["meta:Batch"])
    assert r.status_code == 200, r.text
    row = dict(zip(r.json()["columns"], next(x for x in r.json()["rows"] if x[0] == sealed.entry)))
    assert row["meta:Batch"] == "B-1"


def test_a_jobs_read_leaves_one_row_naming_no_person(sealed, job, pool):
    top = _top(pool)
    r = _job_query(sealed, job)
    rows = _rows_since(pool, top, "read.job")
    assert len(rows) == 1
    row = rows[0]
    assert (row["actor_kind"], row["api_key_id"], row["application"]) == ("apikey", job["id"], job["app"])
    assert row["detail"]["count"] == len(r.json()["rows"]) and row["detail"]["route"] == AS_RECORDED["query"]
    assert row["actor_user_id"] not in sealed.world.users.values()


def test_a_jobs_read_passes_read_only_mode(sealed, job, read_only):
    assert _job_query(sealed, job).status_code == 200


def test_a_team_scope_job_reads_its_own_team(sealed):
    key = sealed.install("team", JOB_PERMISSIONS)
    theirs = sealed.reach.record(_next("Team B's"), "bea", ENTRIES, 30, 30)
    mine = sealed.reach.record(_next("Team A's"), "alice", ENTRIES, 30, 30)
    found = _ids(_job_query(sealed, key))
    assert mine in found and theirs not in found


def test_a_site_scope_or_unscoped_job_reads_every_team(sealed):
    theirs = sealed.reach.record(_next("Team B's"), "bea", ENTRIES, 30, 30)
    for scope in ("site", None):
        assert theirs in _ids(_job_query(sealed, sealed.install(scope, JOB_PERMISSIONS)))


@pytest.mark.parametrize("field", CLOSED_TO_A_JOB)
def test_a_job_never_reads_a_field_off_its_list(sealed, job, field):
    r = _job_query(sealed, job, ["id", field])
    assert r.status_code == 403
    assert _fingerprint(r) == _fingerprint(_job_query(sealed, job, ["id", "body"]))


@pytest.mark.parametrize("source", ("memberships", "teams", "events"))
def test_a_job_reads_no_other_source(sealed, job, source):
    assert sealed.client.post(QUERY, json={"from": source}, headers=job["h"]).status_code == 403


@pytest.mark.parametrize("field", ("where", "aggregates", "select", "group_by"))
def test_a_query_with_no_list_where_one_goes_is_a_bad_request_and_no_fault(sealed, job, field):
    r = sealed.client.post(QUERY, json={"from": "entries", field: 3}, headers=job["h"])
    assert r.status_code == 400, r.text


@pytest.mark.parametrize("left_out", ("api:jobs.write", "api:entries.read"))
def test_a_job_needs_both_permissions_to_read(sealed, left_out):
    key = sealed.install("site", tuple(p for p in JOB_PERMISSIONS if p != left_out))
    assert _job_query(sealed, key).status_code == 403


def test_a_job_changes_a_status_and_is_answered_only_the_id(sealed, job, pool):
    eid = sealed.reach.record(_next("A status"), "alice", ENTRIES, 10, 20)
    status = sealed.client.get("/api/v2/teams/%d/experiments_status" % sealed.a, headers=sealed.world.h("alice")).json()[0]["id"]
    top = _top(pool)
    r = sealed.client.patch("%s/%d" % (ENTRIES, eid), json={"status": status}, headers=job["h"])
    assert (r.status_code, r.json()) == (200, {"id": eid})
    rows = [dict(x) for x in _rows(pool, "id > :t", t=top)]
    assert rows and {x["application"] for x in rows} == {job["app"]} and not {x["actor_user_id"] for x in rows} & set(sealed.world.users.values())


def test_a_job_adds_a_comment_and_a_status_list_entry(sealed, job):
    eid = sealed.reach.record(_next("A comment"), "alice", ENTRIES, 10, 30)
    assert sealed.client.post("%s/%d/comments" % (ENTRIES, eid), json={"comment": "From a job"}, headers=job["h"]).status_code == 201
    assert sealed.client.post(_status_url(sealed.a), json={"title": _next("Job"), "color": "#112233"}, headers=job["h"]).status_code < 300


@pytest.mark.parametrize("why", ("base-10", "locked"))
def test_a_job_is_told_why_it_cannot_change_a_record(sealed, job, pool, why):
    eid = sealed.reach.record(_next("Refused"), "alice", ENTRIES, 10, 10 if why == "base-10" else 20)
    if why == "locked":
        locked = sealed.client.patch("%s/%d" % (ENTRIES, eid), json={"action": "lock"}, headers=sealed.world.h("alice"))
        assert locked.status_code == 200, locked.text
    status = sealed.client.get("/api/v2/teams/%d/experiments_status" % sealed.a, headers=sealed.world.h("alice")).json()[0]["id"]
    r = sealed.client.patch("%s/%d" % (ENTRIES, eid), json={"status": status}, headers=job["h"])
    assert r.status_code in (403, 423), r.text
    closed = sealed.client.patch("%s/%d" % (ENTRIES, eid), json={"title": "x"}, headers=job["h"])
    assert r.json()["message"] != closed.json()["message"]


def test_a_job_touches_no_other_field_or_route(sealed, job):
    eid = sealed.reach.record(_next("Closed"), "alice", ENTRIES, 10, 30)
    c = sealed.client
    answers = [c.patch("%s/%d" % (ENTRIES, eid), json={"title": "x"}, headers=job["h"]), c.patch("%s/%d" % (ENTRIES, NO_SUCH_ID), json={"title": "x"}, headers=job["h"]),
               c.patch("%s/%d" % (ENTRIES, eid), json={"action": "lock"}, headers=job["h"])]
    assert {r.status_code for r in answers} == {403}
    assert _fingerprint(answers[0]) == _fingerprint(answers[1]) == _fingerprint(answers[2])


def test_a_team_scope_job_answers_for_another_teams_record_as_for_none(sealed):
    key = sealed.install("team", JOB_PERMISSIONS)
    theirs = sealed.reach.record(_next("Team B's"), "bea", ENTRIES, 30, 30)
    c = sealed.client
    a, b = (c.patch("%s/%d" % (ENTRIES, n), json={"status": None}, headers=key["h"]) for n in (theirs, NO_SUCH_ID))
    assert a.status_code == 404 and _fingerprint(a) == _fingerprint(b)


def test_a_jobs_write_is_refused_in_read_only_mode(sealed, job, pool):
    eid = sealed.reach.record(_next("Read only"), "alice", ENTRIES, 10, 30)
    with _read_only(pool):
        r = sealed.client.post("%s/%d/comments" % (ENTRIES, eid), json={"comment": "x"}, headers=job["h"])
    assert (r.status_code, r.json()["message"]) == (403, READ_ONLY)


def test_a_person_named_gets_no_part_of_a_jobs_reach(sealed, job):
    h = sealed.named(job, "alice")
    assert _fingerprint(sealed.client.post(QUERY, json={"from": "entries"}, headers=h)) == sealed.closed(h)


# D.5721 (found 12-23 12:27 PM CST): after a restart the core reopened each person's application session in their FIRST
# team while their platform session stayed in the team they were working in, so the header and the lists named different
# teams. The redeem answer now names the platform session's current team when it is in the reach (else null: #152 T40's
# answer, merged at #142 line 11.1c, always carries the field).
def test_the_redeem_answer_names_the_platform_sessions_current_team(sealed):
    for team in (sealed.a, sealed.b):
        key = sealed.site
        r = sealed.redeem(key, sealed.ticket(key, sealed.sign_in("dana", team)))
        assert r.status_code == 200 and r.json().get("team") == team, r.text


def test_a_current_team_outside_the_reach_is_not_named(sealed):
    key = sealed.team                                              # reach: Team A only
    r = sealed.redeem(key, sealed.ticket(key, sealed.sign_in("dana", sealed.b)))
    assert r.status_code == 200 and list(r.json()["teams"]) == [sealed.a] and r.json().get("team") is None, r.text
