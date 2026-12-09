# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""An application's key acting for a named person, a duplicate's fixed permissions, every outstanding request
across the site and one answer for an area's extra fields, written before the code (Charter 17.5).

This is security-sensitive work. Charter 17.5 wants these written apart from the code that satisfies them.

The shapes below are stated the way the endpoint catalog would state them. Whoever builds them builds these, or
changes this file and says why:

  POST /api/v2/oap/application-keys   {app, scope, name}. 201 {id, key}, Cache-Control: no-store, the key shown once.
                                      Refuses a scope that is not team or site with 400, and a second live key for an
                                      application with a 4xx. Its apikey.create row names app and scope in detail,
                                      however nested, and its application column stays empty: a site administrator's
                                      credential made it.
  oap.key_limits.act_for_scope        Text: team, site, or empty.
  X-OAP-Act-For, X-OAP-Act-Team       The person's user id and the team, as numbers.
  a record.create row, a duplicate    canread_is_immutable and canwrite_is_immutable, each truthy when the source had
                                      that flag and falsy or absent when it did not. duplicate_of stays.
  GET /api/v2/oap/request_actions     scope=site and action. Every answer's requests gain team_id and team_name.
  GET /api/v2/oap/{kind}/extra-fields team is optional. {fields: [{name, types: {type: records}, groups: {name: records},
                                      order: [group id, place], records, filled,
                                      teams: [{id, name, records, filled, choices, values: [{value, records}],
                                      more_values}]}]}
                                      These are the words LabLynx.One's own catalog uses. order is the earliest placing
                                      any record gives the field: its group id, a million when it has none, then its
                                      place in the record's fields sorted by group, position and written order. filled
                                      is a value that is not null, '' or an empty list. values are text, most common
                                      first, ties by lower-cased text. choices are sorted the same way.

What was assumed, because the specification leaves it to the build. Each is a line to change here, with the reason,
if the build decides otherwise:
  * WHICH ROUTES ARE MARKED is the next version of LabLynx.One's specification's to name. These tests need two to
    write through, so they take creating and changing a record, ACTING_WRITES below. The walks hold for any set.
  * THE KEY'S OWN TEAM. The body of the key's route names no team, so a key belongs to the team of the credential
    that made it, as the Host's key does. A team-scope key here is made by a site administrator bound to Team A.
  * NO PERSON NAMED. A scoped key that names nobody is still an application's key. It has only what that application
    was approved for, which for an application with no package is nothing.
  * ONE HEADER ALONE on a scoped key is not stated. It is refused and changes nothing, 400 or 403.
  * A LIVE SESSION is any of the person's sessions, in any team: the team named is checked against memberships.
  * AN ACTING REQUEST DOES NOT KEEP A SESSION ALIVE. Stated nowhere, and it follows from the reason given for the
    live-session rule: a stolen key that moved the expiry on could act for that person forever.
  * SIGNING SHARES A ROUTE. A signature travels on the same PATCH that changes a record, so the mark on that route
    cannot be what closes it. The action is refused whichever way the build does it.
  * 'A site-scope key' means two things in the acceptance text: the application's key with scope site where a person
    is named, and a site administrator's key with site_scope where it is refused. Here they are 'site' and 'sys_site'.

Comparisons on the replicated demo data, the 2.x catalog and the first opening in a browser are not here. The
conformance check says which it answers and which it cannot yet.

Scratch databases only: one for this file from conftest, dropped when it finishes. Nothing here reaches a live
installation.
"""
import json
import os
import re
import threading

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient

from oap import db, settings as settings_mod
from oap.api import deps
from oap.auth import apikeys, sessions
from oap.main import create_app
from oap.records import kinds as K

from area_fields_worked_out import TOP, worked_out
from test_charter_v11_gaps import _application_key, _id, _pages, _rows, _sent_three_ways, _tamper, _top

ACT_FOR, ACT_TEAM = "X-OAP-Act-For", "X-OAP-Act-Team"
MAKE_KEY = "/api/v2/oap/application-keys"
REQUESTS = "/api/v2/oap/request_actions"
VERIFY = "/api/v2/oap/audit/verify"
ENTRIES = "/api/v2/experiments"
READ_ONLY = "This is a read-only preview of LabLynx.One 3.x."
PASSPHRASE = "a long enough passphrase"
WRITE_PERMISSIONS = ("api:entries.write", "api:items.write", "api:templates.write", "api:teams.write")
ACTING_WRITES = (("POST", "/api/v2/{kind}"), ("PATCH", "/api/v2/{kind}/{}"))
CATALOG = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "docs", "design",
                       "endpoints.json")


# ------------------------------------------------------------------------------ the cast
def _person(pool, cfg, name, teams, *, is_sysadmin=False, validated=True, admin=False):
    """A person in these teams, with a key of their own bound to the first."""
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                     "VALUES (:e, :f, 'Test', :v, :s) RETURNING id", e=name + "@example.com", f=name.title(), v=validated,
                     s=is_sysadmin)
        for team in teams:
            tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, :a)", u=uid, t=team, a=admin)
        _kid, key = apikeys.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), uid, teams[0], name, can_write=True)
    return {"id": uid, "h": {"Authorization": key}}


def _sign_in(pool, cfg, uid, team, hours=12):
    with pool.tx() as tx:
        return sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), uid, team, hours=hours)


class Cast:
    """Who these tests need beyond the shared world. dana belongs to Teams A and B. keeper is a site administrator
    bound to Team A, not its admin, and signed in. Everyone a test names has a live session unless it says not."""

    def __init__(self, client, cfg, pool, world):
        self.client, self.cfg, self.pool, self.world = client, cfg, pool, world
        if hasattr(cfg, "act_writes_on_live_session"):        # a key with no package keeps writing on a live session here;
            cfg.act_writes_on_live_session = True             # test_acting_reads.py proves what happens with this off
        a, b = world.teams["A"], world.teams["B"]
        self.a, self.b = a, b
        self.dana = _person(pool, cfg, "dana", (a, b))
        self.keeper = _person(pool, cfg, "keeper", (a,), is_sysadmin=True)
        self.cookies = {}
        for who, team in (("alice", a), ("bob", a), ("admin", a), ("bea", b), ("sys", world.teams["C"])):
            self.cookies[who] = _sign_in(pool, cfg, world.users[who], team)
        self.cookies["dana"] = _sign_in(pool, cfg, self.dana["id"], a)
        self.cookies["keeper"] = _sign_in(pool, cfg, self.keeper["id"], a)
        self._keys = {}

    def key(self, scope):
        """The shared key of this scope, made through the route a site administrator uses."""
        if scope not in self._keys:
            self._keys[scope] = self.make(scope, "shared-" + scope)
        return self._keys[scope]

    def make(self, scope, app, permissions=WRITE_PERMISSIONS):
        r = self.client.post(MAKE_KEY, json={"app": app, "scope": scope, "name": "key of " + app, "permissions": list(permissions)},
                             headers=self.keeper["h"])
        assert r.status_code == 201, r.text
        return {"id": r.json()["id"], "key": r.json()["key"], "app": app, "h": {"Authorization": r.json()["key"]}}

    def uid(self, who):
        return {"dana": self.dana["id"], "keeper": self.keeper["id"]}.get(who) or self.world.users[who]

    def acting(self, key, who, team=None):
        uid = who if isinstance(who, int) else self.uid(who)
        return dict(key["h"], **{ACT_FOR: str(uid), ACT_TEAM: str(self.a if team is None else team)})

    def by_session(self, who, method, url, headers=None, **kw):
        """The request as the person's own browser would send it."""
        c = self.client
        jar = {sessions.COOKIE: self.cookies[who]}
        try:
            token = c.get("/api/v2/oap/session", cookies=jar).json()["csrf_token"]
            return c.request(method, url, cookies=jar, headers=dict(headers or {}, **{"X-CSRF-Token": token}), **kw)
        finally:
            c.cookies.clear()


@pytest.fixture(scope="module")
def cast(client, cfg, pool, world):
    return Cast(client, cfg, pool, world)


def _record(pool, title):
    with pool.tx() as tx:
        return tx.one("SELECT * FROM oap.records WHERE title = :t", t=title)


def _nothing_happened(pool, top, title=None):
    assert _top(pool) == top
    if title:
        assert _record(pool, title) is None


# ------------------------------------------------------------------------------ making the key
def test_a62_the_key_is_answered_once_and_its_making_names_the_application_and_scope(client, world, pool, cast):
    top = _top(pool)
    r = client.post(MAKE_KEY, json={"app": "made-once", "scope": "team", "name": "first"}, headers=cast.keeper["h"])
    assert r.status_code == 201, r.text
    assert set(r.json()) == {"id", "key"} and r.headers["cache-control"] == "no-store"
    text = r.json()["key"]
    with pool.tx() as tx:
        limit = tx.one("SELECT role, app, act_for_scope FROM oap.key_limits WHERE api_key_id = :k", k=r.json()["id"])
        stored = tx.one("SELECT hash FROM oap.api_keys WHERE id = :k", k=r.json()["id"])
    assert limit == {"role": "application", "app": "made-once", "act_for_scope": "team"}
    assert stored["hash"] != text
    rows = [x for x in _rows(pool, "id > :t", t=top) if x["category"] == "apikey.create"]
    assert len(rows) == 1
    leaves = json.dumps(rows[0]["detail"])
    assert "made-once" in leaves and "team" in leaves
    assert rows[0]["application"] is None and rows[0]["actor_user_id"] == cast.keeper["id"]
    assert not any(text in json.dumps(x, default=str) for x in _rows(pool, "id > :t", t=top))
    listed = client.get("/api/v2/oap/apikeys", headers=cast.keeper["h"])
    assert listed.status_code == 200 and text not in listed.text
    assert [k["hash"] for k in listed.json() if k["id"] == r.json()["id"]] == [None]


@pytest.mark.parametrize("who", ("admin", "alice"))
def test_a62_making_the_key_is_for_a_site_administrator(client, world, pool, who):
    top = _top(pool)
    r = client.post(MAKE_KEY, json={"app": "not-mine", "scope": "site", "name": "no"}, headers=world.h(who))
    assert r.status_code == 403, r.text
    assert _top(pool) == top


@pytest.mark.parametrize("body", ({"app": "bad-scope", "scope": "everyone", "name": "n"}, {"app": "bad-scope", "scope": "", "name": "n"},
                                  {"app": "bad-scope", "name": "n"}, {"app": "", "scope": "team", "name": "n"},
                                  {"app": "bad-scope", "scope": "team", "name": ""}))
def test_a62_the_key_is_refused_a_scope_or_name_it_cannot_have(client, pool, cast, body):
    cast.key("team")                                      # the control: the route exists and takes a good request
    top = _top(pool)
    assert client.post(MAKE_KEY, json=body, headers=cast.keeper["h"]).status_code == 400
    assert _top(pool) == top


def test_a62_an_application_has_one_live_key_and_changing_a_scope_means_a_new_one(client, world, pool, cast):
    first = cast.make("team", "one-key")
    r = client.post(MAKE_KEY, json={"app": "one-key", "scope": "site", "name": "wider"}, headers=cast.keeper["h"])
    assert 400 <= r.status_code < 500, r.text
    with pool.tx() as tx:
        assert tx.val("SELECT act_for_scope FROM oap.key_limits WHERE api_key_id = :k", k=first["id"]) == "team"
    assert client.delete("/api/v2/apikeys/%d" % first["id"], headers=cast.keeper["h"]).status_code in (200, 204)
    second = cast.make("site", "one-key")
    assert second["id"] != first["id"]
    assert client.get(ENTRIES, headers=first["h"]).status_code == 401


def test_a62_a_scoped_key_naming_nobody_gets_nothing_by_its_scope(client, pool, cast):
    key = cast.key("site")
    top = _top(pool)
    assert client.post(ENTRIES, json={"title": "As the key itself"}, headers=key["h"]).status_code == 403
    _nothing_happened(pool, top, "As the key itself")


def test_a62_no_key_made_another_way_has_a_scope(pool, cfg, world):
    """A key limited to an application the way the record leaves it names nobody, today and after the migration."""
    app = _application_key(pool, cfg, world.teams["A"], "no-scope-one")
    with pool.tx() as tx:
        columns = {r["column_name"] for r in tx.all("SELECT column_name FROM information_schema.columns "
                                                    "WHERE table_schema = 'oap' AND table_name = 'key_limits'")}
        if "act_for_scope" in columns:
            assert tx.val("SELECT act_for_scope FROM oap.key_limits WHERE api_key_id = :k", k=app["id"]) is None


# ------------------------------------------------------------------------------ acting for someone
@pytest.mark.parametrize("scope, who, team", (("team", "alice", "a"), ("site", "dana", "b"), ("site", "bea", "b")))
def test_a62_a_named_persons_write_reads_back_as_theirs(client, world, pool, cast, scope, who, team):
    key, team = cast.key(scope), getattr(cast, team)
    title = "For %s by %s" % (who, scope)
    r = client.post(ENTRIES, json={"title": title}, headers=cast.acting(key, who, team))
    assert r.status_code == 201, r.text
    row = _record(pool, title)
    assert (row["owner_id"], row["created_by"], row["modified_by"], row["team_id"]) == (cast.uid(who),) * 3 + (team,)
    r = client.patch("%s/%d" % (ENTRIES, row["id"]), json={"title": title + " again"}, headers=cast.acting(key, who, team))
    assert r.status_code == 200, r.text
    assert _record(pool, title + " again")["modified_by"] == cast.uid(who)
    # the person's own key reads it as theirs: nothing about it says the key's account
    own = world.h(who) if who != "dana" else cast.dana["h"]
    got = client.get("%s/%d" % (ENTRIES, row["id"]), headers=own)
    if who == "dana":                                     # her key is bound to Team A and the record is in Team B
        assert got.status_code == 200, got.text
    assert got.json()["userid"] == cast.uid(who)


def test_a62_a_team_scope_key_acts_in_its_own_team_for_someone_in_two(client, pool, cast):
    title = "Dana in the key's team"
    r = client.post(ENTRIES, json={"title": title}, headers=cast.acting(cast.key("team"), "dana", cast.a))
    assert r.status_code == 201, r.text
    assert _record(pool, title)["team_id"] == cast.a


def _answer(r):
    """What a person would see: the status and, for a refusal, its words."""
    return (r.status_code, r.json().get("message") if r.status_code >= 400 else None)


@pytest.mark.parametrize("who, team", (("alice", "a"), ("bob", "a"), ("admin", "a"), ("bea", "b")),
                         ids=("owner", "team-member", "team-admin", "no-access"))
def test_a62_the_same_write_gets_the_same_answer_as_the_persons_session(client, world, pool, cast, who, team):
    """Every base and a change of a field, on a record alice owns. The other team's person
    is the no-access case wherever the base keeps her out."""
    key = cast.key("site")
    seen = []
    for base in (10, 20, 30, 40, 50):
        eid = _id(client.post(ENTRIES, json={"title": "Same answer %s %d" % (who, base)}, headers=world.h("alice")))
        url = "%s/%d" % (ENTRIES, eid)
        assert client.patch(url, json={"canwrite": {"base": base}}, headers=world.h("alice")).status_code == 200
        for body in ({"rating": 1},):
            by_session = cast.by_session(who, "PATCH", url, json=body)
            acted = client.patch(url, json=body, headers=cast.acting(key, who, getattr(cast, team)))
            assert _answer(acted) == _answer(by_session), (who, base, body, acted.text, by_session.text)
            seen.append(acted.status_code)
    if who != "bea":
        assert 200 in seen                                # a person who can write somewhere: the control
    if who not in ("admin", "alice"):
        assert set(seen) - {200}                          # and each is refused somewhere: nothing was simply open


def test_a62_read_only_answers_for_the_person_named(client, pool, world, cast):
    key = cast.key("site")
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
        tx.run("UPDATE oap.users SET write_exempt = true WHERE id = :u", u=world.users["bob"])
    try:
        top = _top(pool)
        r = client.post(ENTRIES, json={"title": "In read-only, alice"}, headers=cast.acting(key, "alice"))
        assert r.status_code == 403 and r.json()["message"] == READ_ONLY, r.text
        _nothing_happened(pool, top, "In read-only, alice")
        r = client.post(ENTRIES, json={"title": "In read-only, bob"}, headers=cast.acting(key, "bob"))     # exempt in person, and not through a key
        assert r.status_code == 403 and r.json()["message"] == READ_ONLY, r.text
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")
            tx.run("UPDATE oap.users SET write_exempt = false WHERE id = :u", u=world.users["bob"])


def test_a62_a_key_that_cannot_write_writes_nothing_for_anyone(client, pool, cast):
    key = cast.make("site", "read-only-key")
    with pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET can_write = false WHERE id = :k", k=key["id"])
    top = _top(pool)
    r = client.post(ENTRIES, json={"title": "Past can_write"}, headers=cast.acting(key, "alice"))
    assert r.status_code == 403, r.text
    _nothing_happened(pool, top, "Past can_write")


# ------------------------------------------------------------------------------ refusals
def _credential(client, cfg, pool, world, cast, which):
    """A sender for a credential that may never name anyone. The write is one each could otherwise make, so a build
    that ignored the headers would make it."""
    if which == "session":
        return lambda method, url, headers, **kw: cast.by_session("alice", method, url, headers=headers, **kw)
    if which in ("alice", "sys"):
        h = world.h(which)
    elif which == "sys_site":
        with pool.tx() as tx:
            _k, text = apikeys.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["sys"], world.teams["C"],
                                      "writes across teams", can_write=True, site_scope=True)
        h = {"Authorization": text}
    elif which == "host":
        made = client.post("/api/v2/oap/host/keys", json={"name": "host for a refusal"}, headers=cast.keeper["h"])
        assert made.status_code == 201, made.text
        h = {"Authorization": made.json()["key"]}
    else:
        h = _application_key(pool, cfg, world.teams["A"], "no-scope-" + os.urandom(3).hex())["h"]
    return lambda method, url, headers, **kw: client.request(method, url, headers=dict(h, **headers), **kw)


HEADERS = ("both", "person", "team")
MAY_NOT_ACT = [(which, sent) for which in ("alice", "sys", "sys_site", "session", "app-no-scope", "host") for sent in HEADERS]


@pytest.mark.parametrize("which, sent", MAY_NOT_ACT)
def test_a63_a_credential_that_may_not_act_is_refused_and_never_ignored(client, cfg, pool, world, cast, which, sent):
    """Above all a person's own key, a site administrator's included, trying to act for someone else."""
    send = _credential(client, cfg, pool, world, cast, which)
    bob = str(world.users["bob"])
    headers = {"both": {ACT_FOR: bob, ACT_TEAM: str(cast.a)}, "person": {ACT_FOR: bob}, "team": {ACT_TEAM: str(cast.a)}}[sent]
    eid = _id(client.post(ENTRIES, json={"title": "Read while refused"}, headers=world.h("alice")))
    title = "As bob, by %s, %s" % (which, sent)
    top = _top(pool)
    r = send("POST", ENTRIES, headers, json={"title": title})
    assert r.status_code == 403, r.text
    _nothing_happened(pool, top, title)
    assert send("GET", "%s/%d" % (ENTRIES, eid), headers).status_code == 403
    _nothing_happened(pool, top)


def _fingerprint(r):
    """Everything an answer says, apart from the request id. The id is the one thing allowed to differ."""
    rid = r.headers.get("x-request-id", "")
    body = r.content.replace(rid.encode(), b"") if rid else r.content
    return r.status_code, body, tuple(sorted((k.lower(), v) for k, v in r.headers.items() if k.lower() not in ("x-request-id", "date")))


def test_a63_every_refusal_of_who_was_named_is_one_identical_answer(client, cfg, pool, world, cast):
    a, b = cast.a, cast.b
    team, site = cast.key("team"), cast.key("site")
    gone, kept_out = _person(pool, cfg, "gone", (a,))["id"], _person(pool, cfg, "kept", (a,))["id"]
    archived, deleted = _person(pool, cfg, "archived", (a,))["id"], _person(pool, cfg, "deleted", (a,))["id"]
    unvalidated = _person(pool, cfg, "unvalidated", (a,), validated=False)["id"]
    left = _person(pool, cfg, "left", (a,))["id"]
    expired, revoked = _person(pool, cfg, "expired", (a,))["id"], _person(pool, cfg, "revoked", (a,))["id"]
    application = _application_key(pool, cfg, a, "named-account")["user"]
    host = client.post("/api/v2/oap/host/keys", json={"name": "named host"}, headers=cast.keeper["h"])
    assert host.status_code == 201, host.text
    with pool.tx() as tx:
        host_account = tx.val("SELECT user_id FROM oap.api_keys WHERE id = :k", k=host.json()["id"])
    for uid in (archived, deleted, unvalidated, left, application, host_account, kept_out, revoked):
        _sign_in(pool, cfg, uid, a)
    _sign_in(pool, cfg, expired, a, hours=-1)
    ended = _sign_in(pool, cfg, revoked, a)
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET archived_at = now() WHERE id = :u", u=archived)
        tx.run("UPDATE oap.users SET deleted_at = now() WHERE id = :u", u=deleted)
        tx.run("UPDATE oap.memberships SET is_archived = true WHERE user_id = :u", u=left)
        tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE user_id = :u", u=revoked)
        assert ended
        no_such = tx.val("SELECT max(id) + 1000 FROM oap.users")
    cases = {"another team's member, by a team key": (team, "bea", b),
             "another team's member, named in the key's team": (team, "bea", a),
             "a person of two teams, in the one outside the key's": (team, "dana", b),
             "no such person": (site, no_such, a), "no such person, by a team key": (team, no_such, a),
             "archived": (site, archived, a), "deleted": (site, deleted, a), "not validated": (site, unvalidated, a),
             "an application's account": (site, application, a), "the Host's account": (site, host_account, a),
             "no session": (site, gone, a), "a session that expired": (site, expired, a),
             "a session that was revoked": (site, revoked, a),
             "a team the person does not belong to": (site, "alice", b),
             "a membership that ended": (site, left, a),
             "no such team": (site, "alice", no_such)}
    assert client.post(ENTRIES, json={"title": "The control, before"}, headers=cast.acting(site, "alice")).status_code == 201
    top = _top(pool)
    answers = {}
    for name, (key, who, in_team) in cases.items():
        title = "Refused: " + name
        r = client.post(ENTRIES, json={"title": title}, headers=cast.acting(key, who, in_team))
        assert r.status_code == 403, (name, r.text)
        _nothing_happened(pool, top, title)
        answers[name] = _fingerprint(r)
    first = next(iter(answers.values()))
    assert {k: v for k, v in answers.items() if v != first} == {}
    assert client.post(ENTRIES, json={"title": "The control, after"}, headers=cast.acting(site, "alice")).status_code == 201


@pytest.mark.parametrize("past", ["idle", "total"])
def test_p62_07_a_session_past_its_idle_or_total_limit_names_nobody(client, cfg, pool, world, cast, past):
    """6.2 review P62-07: acting counts a person's session only while sessions.resolve would: not revoked, not past
    expires_at, and within the CURRENT idle and total limits. A stored expires_at from before a limit was shortened
    does not keep it open."""
    a, site = cast.a, cast.key("site")
    who = _person(pool, cfg, "p6207" + past, (a,))["id"]
    _sign_in(pool, cfg, who, a)                                   # expires_at 12 hours on, as an older limit left it
    assert client.post(ENTRIES, json={"title": "P62-07 control " + past},
                       headers=cast.acting(site, who, a)).status_code == 201
    with pool.tx() as tx:
        if past == "idle":            # no activity for longer than the idle limit (15 minutes by default)
            tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '2 hours' WHERE user_id = :u", u=who)
        else:                         # signed in longer ago than the total limit (12 hours by default)
            tx.run("UPDATE oap.sessions SET created_at = now() - interval '13 hours', last_seen_at = now() "
                   "WHERE user_id = :u", u=who)
    top = _top(pool)
    r = client.post(ENTRIES, json={"title": "P62-07 refused " + past}, headers=cast.acting(site, who, a))
    assert r.status_code == 403, r.text
    _nothing_happened(pool, top, "P62-07 refused " + past)


def test_a63_a_revoked_key_answers_401(client, pool, cast):
    key = cast.make("site", "revoked-key")
    assert client.post(ENTRIES, json={"title": "Before revoking"}, headers=cast.acting(key, "alice")).status_code == 201
    assert client.delete("/api/v2/apikeys/%d" % key["id"], headers=cast.keeper["h"]).status_code in (200, 204)
    top = _top(pool)
    assert client.post(ENTRIES, json={"title": "After revoking"}, headers=cast.acting(key, "alice")).status_code == 401
    _nothing_happened(pool, top, "After revoking")


@pytest.mark.parametrize("value", ("abc", "1.5", "1e3", "1;2", "1 OR 1=1", "0x10"))
@pytest.mark.parametrize("header", (ACT_FOR, ACT_TEAM))
def test_a63_a_value_that_is_not_a_number_answers_400(client, pool, cast, header, value):
    key = cast.key("site")
    title = "Not a number %s %s" % (header, value)
    top = _top(pool)
    r = client.post(ENTRIES, json={"title": title}, headers=dict(cast.acting(key, "alice"), **{header: value}))
    assert r.status_code == 400, r.text
    _nothing_happened(pool, top, title)


@pytest.mark.parametrize("sent", (ACT_FOR, ACT_TEAM))
def test_a63_one_header_alone_on_a_scoped_key_is_refused(client, pool, cast, sent):
    key = cast.key("site")
    h = dict(key["h"], **{sent: str(cast.a if sent == ACT_TEAM else cast.uid("alice"))})
    top = _top(pool)
    r = client.post(ENTRIES, json={"title": "One header " + sent}, headers=h)
    assert r.status_code in (400, 403), r.text
    _nothing_happened(pool, top, "One header " + sent)


def test_a63_acting_does_not_keep_a_session_alive(client, cfg, pool, world, cast):
    person = _person(pool, cfg, "fading", (cast.a,))
    cookie = _sign_in(pool, cfg, person["id"], cast.a)
    h = sessions.hash_cookie(cookie)
    with pool.tx() as tx:
        # still within the 15-minute idle limit: past it the session names nobody (6.2 review P62-07)
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '10 minutes', expires_at = now() + interval '1 hour' "
               "WHERE id_hash = :h", h=h)
        before = tx.one("SELECT expires_at, last_seen_at FROM oap.sessions WHERE id_hash = :h", h=h)
    r = client.post(ENTRIES, json={"title": "While it fades"}, headers=cast.acting(cast.key("site"), person["id"]))
    assert r.status_code == 201, r.text
    with pool.tx() as tx:
        assert tx.one("SELECT expires_at, last_seen_at FROM oap.sessions WHERE id_hash = :h", h=h) == before


# ------------------------------------------------------------------------------ what acting can reach
def _catalog():
    if not os.path.isfile(CATALOG):
        pytest.skip("the endpoint catalog is a design record, kept out of the published tree")
    with open(CATALOG, encoding="utf-8") as fh:
        return json.load(fh)


def _norm(path):
    path = re.sub(r"\{(\w+):\w+\}", r"{\1}", path)
    path = re.sub(r"\b(?:experiments|items)_links\b", "{links}", path)
    return re.sub(r"\{(?!kind\}|lookup\}|links\})\w+\}", "{}", path)


def _marked():
    return {(m.upper(), _norm(e["path"])) for e in _catalog() if e.get("act_for") is True
            for m in re.split(r"[ /|,]+", e["method"]) if m}


def _may_not_carry_the_mark(entry):
    """No signing route, no key or signature-key route, no session route, no site-administrator route, no audit route."""
    family, path = entry["id"].rsplit("-", 1)[0], entry["path"]
    perm = entry["perm"].strip().lower()
    return (family in ("KEY", "SGK", "PKG", "IDP", "CFG") or "/sig_keys" in path or path.endswith("/oap/session")
            or "/oap/audit" in path or "application-keys" in path or perm.startswith("sysadmin"))


def test_a64_the_mark_is_on_the_routes_acting_writes_through_and_on_nothing_it_may_not_be():
    entries = _catalog()
    marked = [e for e in entries if e.get("act_for") is True]
    assert {(e["method"], _norm(e["path"])) for e in marked} >= set(ACTING_WRITES)
    assert [e["id"] for e in marked if _may_not_carry_the_mark(e)] == []
    assert all(e.get("act_for") in (True, False, None) for e in entries)


def _concrete(path):
    """A URL a route answers: its convertors take their own names and every other parameter a number."""
    values = {"kind": "experiments", "ownkind": "entries", "links": "experiments_links", "lookup": sorted(K.LOOKUPS)[0],
              "ownlookup": sorted(K.OWN_LOOKUPS)[0]}

    def one(m):
        return values.get(m.group(2)) or "1"
    return re.sub(r"\{(\w+)(?::(\w+))?\}", one, path)


def _routes(app):
    def walk(routes):
        for r in routes:
            inner = getattr(r, "original_router", None)
            if inner is not None:
                yield from walk(inner.routes)
            else:
                yield r
    for r in walk(app.routes):
        dependant = getattr(r, "dependant", None)
        if dependant is not None and any(d.call is deps.ctx for d in dependant.dependencies):
            for method in sorted((r.methods or set()) - {"HEAD", "OPTIONS"}):
                yield method, r.path


def test_a64_every_route_not_marked_refuses_an_acting_request_including_one_added_now(client, pool, world, cast):
    app = client.app
    calls = []

    def added(c=Depends(deps.ctx)):
        calls.append(c.principal.user_id)
        return {"ok": True}

    app.add_api_route("/api/v2/oap/added-in-this-test", added, methods=["GET"])
    from oap.audit import access     # a read route is also closed until it names its kind of access (#103 R107 (9))
    access.ROUTES["GET /api/v2/oap/added-in-this-test"] = (access.NONE, None)
    try:
        assert client.get("/api/v2/oap/added-in-this-test", headers=world.h("alice")).status_code == 200
        key = cast.key("site")
        marked = _marked()
        assert marked
        h = cast.acting(key, "alice")
        top = _top(pool)
        walked, answers = 0, {}
        for method, path in _routes(app):
            if (method, _norm(path)) in marked:
                continue
            walked += 1
            answers[(method, path)] = client.request(method, _concrete(path), headers=h).status_code
        assert ("GET", "/api/v2/oap/added-in-this-test") in answers and walked > 100
        assert {k: v for k, v in answers.items() if v != 403} == {}
        assert _top(pool) == top and calls == [world.users["alice"]]
    finally:
        access.ROUTES.pop("GET /api/v2/oap/added-in-this-test", None)
        app.router.routes[:] = [r for r in app.router.routes if getattr(r, "path", "") != "/api/v2/oap/added-in-this-test"]


def test_a64_acting_for_a_site_administrator_carries_none_of_their_powers(client, world, pool, cast):
    key = cast.key("site")
    eid = _id(client.post(ENTRIES, json={"title": "Alice's, to lock"}, headers=world.h("alice")))
    url = "%s/%d" % (ENTRIES, eid)
    h = cast.acting(key, "keeper")
    # the person can write as themselves through the key at all, or the refusals below prove nothing
    assert client.post(ENTRIES, json={"title": "As keeper"}, headers=h).status_code == 201
    for own, method, path, params in (("own", "GET", REQUESTS, {"scope": "site"}), ("own", "GET", "/api/v2/oap/apikeys", None),
                                      ("own", "PATCH", "/api/v2/oap/write-policy", None)):
        assert client.request(method, path, params=params, headers=h, json={} if method == "PATCH" else None).status_code == 403, path
    top = _top(pool)
    r = client.patch(url, json={"action": "forcelock"}, headers=h)       # a site administrator's power, not a member's
    assert r.status_code == 403, r.text
    assert _top(pool) == top
    assert client.get(url, headers=world.h("alice")).json()["locked"] == 0
    assert client.patch(url, json={"action": "forcelock"}, headers=cast.keeper["h"]).status_code == 403   # nor in person: keeper is not this team's admin
    assert client.patch(url, json={"action": "forcelock"}, headers=world.h("admin")).status_code == 200   # the team's admin may
    assert client.patch(url, json={"action": "forceunlock"}, headers=world.h("admin")).status_code == 200


def test_a64_a_signature_stays_the_persons_own_act(client, cfg, pool, world, cast):
    """Signing travels on the route that changes a record, so holding the person's real passphrase changes nothing."""
    person = _person(pool, cfg, "signer", (cast.a,))
    _sign_in(pool, cfg, person["id"], cast.a)
    r = client.post("/api/v2/users/me/sig_keys", json={"action": "create", "passphrase": PASSPHRASE}, headers=person["h"])
    assert r.status_code in (200, 201), r.text
    eid = _id(client.post(ENTRIES, json={"title": "To be signed"}, headers=person["h"]))
    url = "%s/%d" % (ENTRIES, eid)
    h = cast.acting(cast.key("site"), person["id"])
    assert client.patch(url, json={"rating": 2}, headers=h).status_code == 200        # the route is open to the key
    top = _top(pool)
    r = client.patch(url, json={"action": "sign", "passphrase": PASSPHRASE, "meaning": 20}, headers=h)
    assert r.status_code == 403, r.text
    assert _top(pool) == top
    with pool.tx() as tx:
        assert tx.val("SELECT signature_count FROM oap.records WHERE kind_id = 1 AND id = :i", i=eid) == 0
    r = client.patch(url, json={"action": "sign", "passphrase": PASSPHRASE, "meaning": 20}, headers=person["h"])
    assert r.status_code == 200, r.text                   # the person, in person


def test_a64_two_named_people_each_get_their_own_allowance_from_one_key(cfg, world, pool, cast):
    key = cast.key("site")
    limited = settings_mod.Settings(**{**cfg.__dict__, "rate_burst": 60, "rate_sustained": 20})
    with TestClient(create_app(limited)) as client:
        limiter = client.app.state.limiter
        stopped = limiter.clock()
        limiter.clock = lambda: stopped                    # one second, however long this machine takes
        for n, who in enumerate(("alice", "bob")):
            h = cast.acting(key, who)
            codes = [client.post(ENTRIES, json={"title": "Allowance %d" % n}, headers=h).status_code for _ in range(61)]
            assert codes[:60] == [201] * 60, (who, codes)
            assert codes[60] == 429, who


# ------------------------------------------------------------------------------ what the row says
def test_a65_each_row_names_the_person_the_key_the_application_and_the_team(client, pool, world, cast):
    key = cast.key("site")
    h = cast.acting(key, "dana", cast.b)
    eid = _id(client.post(ENTRIES, json={"title": "Who wrote it"}, headers=h))
    assert client.patch("%s/%d" % (ENTRIES, eid), json={"title": "Who wrote it, changed"}, headers=h).status_code == 200
    rows = _rows(pool, "kind_id = 1 AND record_id = :r", r=eid)
    assert {r["category"] for r in rows} >= {"record.create", "record.update"}
    assert {(r["actor_kind"], r["actor_user_id"], r["api_key_id"], r["application"], r["team_id"]) for r in rows} == {
        ("apikey", cast.dana["id"], key["id"], key["app"], cast.b)}
    row = _record(pool, "Who wrote it, changed")
    assert (row["owner_id"], row["modified_by"]) == (cast.dana["id"], cast.dana["id"])


def test_a65_the_audit_log_finds_the_row_by_key_and_for_the_person(client, pool, world, cast):
    key = cast.key("site")
    eid = _id(client.post(ENTRIES, json={"title": "Found by key"}, headers=cast.acting(key, "dana", cast.b)))
    ids = {r["id"] for r in _rows(pool, "kind_id = 1 AND record_id = :r", r=eid)}
    assert ids
    assert ids <= {e["id"] for e in _pages(client, world.h("sys"), api_key_id=key["id"])}
    mine = {e["id"]: e for e in _pages(client, cast.dana["h"], actor=cast.dana["id"])}
    assert ids <= set(mine)
    assert {mine[i]["fullname"] for i in ids} == {"Dana Test"}
    assert {mine[i]["application"] for i in ids} == {key["app"]}


@pytest.mark.parametrize("way", ("header", "parameter", "body"))
def test_a65_nothing_in_a_request_changes_the_application(client, pool, world, cast, way):
    key, other = cast.key("site"), cast.key("team")
    top = _top(pool)
    r = _sent_three_ways(client, ENTRIES, {"title": "Claims another " + way}, cast.acting(key, "alice"), way, other["app"])
    assert r.status_code in (201, 400, 403), r.text       # 400: /experiments refuses a field it does not know; 403: an acting create's list
    if r.status_code == 201:
        rows = _rows(pool, "id > :t", t=top)
        assert rows and {x["application"] for x in rows} == {key["app"]}


def test_a65_altering_the_person_on_a_row_is_named_by_the_chain(client, cfg, world, pool, cast):
    eid = _id(client.post(ENTRIES, json={"title": "Chained"}, headers=cast.acting(cast.key("site"), "alice")))
    row = _rows(pool, "kind_id = 1 AND record_id = :r", r=eid)[0]
    assert row["actor_user_id"] == world.users["alice"]
    con = db.connect(cfg.db_params())
    try:
        h = world.h("sys")
        assert client.get(VERIFY, headers=h).json()["ok"] is True
        _tamper(con, "UPDATE oap.audit_events SET actor_user_id = :a WHERE id = :i", a=world.users["bob"], i=row["id"])
        try:
            res = client.get(VERIFY, headers=h).json()
            assert res["ok"] is False and res["first_bad_id"] == row["id"], res
        finally:
            _tamper(con, "UPDATE oap.audit_events SET actor_user_id = :a WHERE id = :i", a=world.users["alice"], i=row["id"])
        assert client.get(VERIFY, headers=h).json()["ok"] is True
    finally:
        con.close()


# ------------------------------------------------------------------------------ a duplicate's fixed permissions
KIND_ID = {"experiments": 1, "items": 2}
FLAGGED = ((True, False), (False, True), (True, True), (False, False))


def _flagged(client, world, pool, kind, read, write):
    rid = _id(client.post("/api/v2/%s" % kind, json={"title": "Fixed source"}, headers=world.h("alice")))
    with pool.tx() as tx:                                 # no API sets them: replication brings them
        tx.run("UPDATE oap.records SET canread_is_immutable = :r, canwrite_is_immutable = :w, canread_base = 30 "
               "WHERE kind_id = :k AND id = :i", r=read, w=write, k=KIND_ID[kind], i=rid)
    return rid


def _duplicate(client, world, kind, rid, who="alice"):
    return _id(client.post("/api/v2/%s/%d" % (kind, rid), json={"action": "duplicate"}, headers=world.h(who)))


@pytest.mark.parametrize("kind", tuple(KIND_ID))
@pytest.mark.parametrize("read, write", FLAGGED)
def test_a67_a_duplicate_shows_its_sources_flags_and_its_row_says_so(client, world, pool, kind, read, write):
    src = _flagged(client, world, pool, kind, read, write)
    new = _duplicate(client, world, kind, src)
    got = client.get("/api/v2/%s/%d" % (kind, new), headers=world.h("alice")).json()
    assert (got["canread_is_immutable"], got["canwrite_is_immutable"]) == (int(read), int(write))
    rows = _rows(pool, "category = 'record.create' AND kind_id = :k AND record_id = :r", k=KIND_ID[kind], r=new)
    assert len(rows) == 1
    detail = rows[0]["detail"] or {}
    assert (bool(detail.get("canread_is_immutable")), bool(detail.get("canwrite_is_immutable"))) == (read, write)
    assert detail["duplicate_of"]["id"] == src


@pytest.mark.parametrize("kind", tuple(KIND_ID))
def test_a67_a_member_is_refused_a_flagged_permission_on_the_duplicate_and_an_admins_change_is_recorded(client, world, pool, kind):
    new = _duplicate(client, world, kind, _flagged(client, world, pool, kind, True, True))
    url = "/api/v2/%s/%d" % (kind, new)
    before = client.get(url, headers=world.h("admin")).json()["canread"]
    assert client.patch(url, json={"canread": {"base": 40}}, headers=world.h("alice")).status_code == 403
    assert client.get(url, headers=world.h("admin")).json()["canread"] == before
    top = _top(pool)
    assert client.patch(url, json={"canread": {"base": 40}}, headers=world.h("admin")).status_code == 200
    row = [r for r in _rows(pool, "id > :t", t=top) if r["target"] == "canread"]
    assert len(row) == 1 and row[0]["actor_user_id"] == world.users["admin"]
    assert json.loads(row[0]["new_value"])["base"] == 40 and json.loads(row[0]["old_value"])["base"] != 40


# ------------------------------------------------------------------------------ every outstanding request
@pytest.fixture(scope="module")
def outstanding(client, world, pool, cast):
    """More open requests than the other modes' 1,000 stop at, on records in three teams and of two kinds, some closed,
    a few for the site administrator so 'their own' is a real, smaller list."""
    h = world.h
    recs = [("experiments", client.post(ENTRIES, json={"title": "Asked in " + who}, headers=h(who))) for who in ("alice", "bea", "out")]
    recs.append(("items", client.post("/api/v2/items", json={"title": "Asked of a resource"}, headers=h("admin"))))
    ids = [(kind, _id(r)) for kind, r in recs]
    with pool.tx() as tx:
        rids = [tx.val("SELECT rid FROM oap.records WHERE kind_id = :k AND id = :i", k=KIND_ID[kind], i=i) for kind, i in ids]
        tx.run("INSERT INTO oap.users (email, firstname, lastname, validated) "
               "SELECT 'asked' || g || '@example.com', 'Asked', g::text, true FROM generate_series(1, 80) g")
        people = [r["id"] for r in tx.all("SELECT id FROM oap.users WHERE firstname = 'Asked' ORDER BY id")]
        tx.run("INSERT INTO oap.request_actions (rid, requester_id, target_user_id, action) "
               "SELECT r, :q, u, a FROM unnest(CAST(:rids AS bigint[])) r, unnest(CAST(:people AS int[])) u, "
               "unnest(CAST(ARRAY[10, 20, 30, 40, 50] AS int[])) a", q=world.users["alice"], rids=rids, people=people)
        tx.run("INSERT INTO oap.request_actions (rid, requester_id, target_user_id, action) VALUES "
               "(:a, :s, :b, 40), (:b2, :al, :s, 40), (:b2, :al, :s, 20)", a=rids[0], b2=rids[1], s=world.users["sys"],
               b=world.users["bob"], al=world.users["alice"])
        tx.run("UPDATE oap.request_actions SET state = 2 + (id % 2), done_at = now() "
               "WHERE id % 7 = 0 AND target_user_id = ANY(CAST(:people AS int[]))", people=people)
    return {"rids": rids, "people": people}


def _facts(pool, where="TRUE", **params):
    """The requests as the tables hold them, by id: their team and the fields a filter reads."""
    with pool.tx() as tx:
        rows = tx.all("SELECT ra.id, ra.action, ra.state, ra.target_user_id, ra.requester_id, r.kind_id, r.team_id, t.name "
                      "FROM oap.request_actions ra JOIN oap.records r ON r.rid = ra.rid JOIN oap.teams t ON t.id = r.team_id "
                      "WHERE " + where, **params)
    return {r["id"]: r for r in rows}


def _sent_by(world, cast, who):
    if who == "sys-session":
        return lambda params: cast.by_session("sys", "GET", REQUESTS, params=params)
    return lambda params: cast.client.get(REQUESTS, params=params, headers=world.h(who))


@pytest.mark.parametrize("who", ("sys-session", "sys", "sys_site"))
def test_a68_a_site_administrator_gets_every_open_request_with_its_team(world, pool, cast, outstanding, who):
    want = _facts(pool, "ra.state = 1")
    assert len(want) > 1000 and len({r["team_id"] for r in want.values()}) >= 3
    r = _sent_by(world, cast, who)({"scope": "site"})
    assert r.status_code == 200, r.text
    got = r.json()
    assert len(got) == len(want) and {x["id"] for x in got} == set(want)
    for x in got:
        assert (x["team_id"], x["team_name"]) == (want[x["id"]]["team_id"], want[x["id"]]["name"])


@pytest.mark.parametrize("params, where", (
    ({"state": "2"}, "ra.state = 2"),
    ({"state": "all"}, "TRUE"),
    ({"action": "40"}, "ra.state = 1 AND ra.action = 40"),
    ({"kind": "items"}, "ra.state = 1 AND r.kind_id = 2"),
    ({"kind": "experiments", "action": "20"}, "ra.state = 1 AND r.kind_id = 1 AND ra.action = 20"),
), ids=("state", "every-state", "action", "kind", "kind-and-action"))
def test_a68_a_filter_narrows_the_whole_list(world, pool, outstanding, cast, params, where):
    r = cast.client.get(REQUESTS, params=dict(params, scope="site"), headers=world.h("sys"))
    assert r.status_code == 200, r.text
    assert sorted(x["id"] for x in r.json()) == sorted(_facts(pool, where))


def test_a68_both_person_filters_narrow_the_whole_list(world, pool, cast, outstanding):
    h = world.h("sys")
    someone = outstanding["people"][3]
    r = cast.client.get(REQUESTS, params={"scope": "site", "target_userid": someone}, headers=h)
    assert sorted(x["id"] for x in r.json()) == sorted(_facts(pool, "ra.state = 1 AND ra.target_user_id = :u", u=someone))
    r = cast.client.get(REQUESTS, params={"scope": "site", "requester_userid": world.users["alice"], "action": "20"}, headers=h)
    want = _facts(pool, "ra.state = 1 AND ra.requester_id = :u AND ra.action = 20", u=world.users["alice"])
    assert len(want) > 1 and sorted(x["id"] for x in r.json()) == sorted(want)


def test_a68_the_action_filter_works_with_no_scope_too(world, pool, cast, outstanding):
    r = cast.client.get(REQUESTS, params={"action": "40"}, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    uid = world.users["sys"]
    assert {x["id"] for x in r.json()} == set(_facts(pool, "ra.state = 1 AND ra.action = 40 AND (ra.target_user_id = :u OR ra.requester_id = :u)", u=uid))


@pytest.mark.parametrize("params", ({"action": "99"}, {"action": "99", "scope": "site"}, {"action": "sign"}))
def test_a68_an_action_the_request_route_does_not_accept_answers_400(world, cast, outstanding, params):
    assert cast.client.get(REQUESTS, params=params, headers=world.h("sys")).status_code == 400


REFUSED_SITE = ["admin", "alice", "acting", "application", "host"]


@pytest.mark.parametrize("who", REFUSED_SITE)
def test_a68_anyone_else_gets_403_and_never_a_shorter_list(client, cfg, world, pool, cast, outstanding, who):
    if who == "acting":
        h = cast.acting(cast.key("site"), "alice")
    elif who == "application":
        h = _application_key(pool, cfg, cast.a, "asks-for-all-" + os.urandom(3).hex())["h"]
    elif who == "host":
        made = client.post("/api/v2/oap/host/keys", json={"name": "asks for all"}, headers=cast.keeper["h"])
        h = {"Authorization": made.json()["key"]}
    else:
        h = world.h(who)
    assert client.get(REQUESTS, params={"scope": "site"}, headers=h).status_code == 403


def test_a68_with_no_scope_a_site_administrator_still_gets_only_their_own(world, pool, cast, outstanding):
    r = cast.client.get(REQUESTS, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    uid = world.users["sys"]
    want = _facts(pool, "ra.state = 1 AND (ra.target_user_id = :u OR ra.requester_id = :u)", u=uid)
    assert want and {x["id"] for x in r.json()} == set(want)


@pytest.mark.parametrize("who, params", (("alice", None), ("sys", {"target_userid": "me"}), ("alice", {"requester_userid": "me"})))
def test_a68_every_answer_gains_the_team_of_the_requests_record(world, pool, cast, outstanding, who, params):
    got = cast.client.get(REQUESTS, params=params, headers=world.h(who)).json()
    assert got
    want = _facts(pool, "TRUE")
    for x in got:
        assert (x["team_id"], x["team_name"]) == (want[x["id"]]["team_id"], want[x["id"]]["name"])


ON_A_RECORD = {"id", "created_at", "requester_userid", "target_userid", "entity_id", "action", "state", "entity_page", "kind",
               "entity_title", "done_at", "requester_firstname", "requester_lastname", "requester_fullname", "target_firstname",
               "target_lastname", "target_fullname"}


def test_a68_the_list_on_one_record_keeps_its_shape(client, world, pool, outstanding):
    """It mirrors 2.x, and it shares the code that shapes the list across records, which is what gains a team."""
    with pool.tx() as tx:
        eid = tx.val("SELECT id FROM oap.records WHERE rid = :r", r=outstanding["rids"][0])
    got = client.get("%s/%d/request_actions" % (ENTRIES, eid), headers=world.h("alice")).json()
    assert got and all(set(x) == ON_A_RECORD for x in got)


# ------------------------------------------------------------------------------ an area's extra fields
AREAS = {"entries": ("experiments", 1), "items": ("items", 2), "entries_templates": ("experiments_templates", 3),
         "items_types": ("items_types", 4)}
FIELDS = "/api/v2/oap/%s/extra-fields"


def _doc(**fields):
    """A record's metadata. Each field is (type, value, group, position, options)."""
    out = {"lablynx": {"extra_fields_groups": [{"id": 1, "name": "Chemistry"}, {"id": 2, "name": "Run"}]}, "extra_fields": {}}
    for name, (kind, value, group, position, options) in fields.items():
        f = {"type": kind, "value": value}
        if group is not None:
            f["group_id"] = group
        if position is not None:
            f["position"] = position
        if options:
            f["options"] = options
        out["extra_fields"][name] = f
    return out


SEEDED = (
    # (who, metadata, what becomes of it)
    ("alice", _doc(pH=("text", "7", 1, 2, None), Lot=("text", "L1", 2, 1, None),
                   Mode=("select", "Fast", 2, 2, ["Fast", "Slow", "Never picked"])), None),
    ("bob", _doc(pH=("text", "7", 1, 2, None), Lot=("text", "", 2, 1, None), Mode=("select", None, 2, 2, ["Fast", "Slow"])), None),
    ("admin", _doc(pH=("number", "8", 1, 1, None), Lot=("text", [], None, None, None)), None),
    ("bea", _doc(pH=("text", "9", 2, 5, None), Mode=("select", "Other", 1, 9, ["Other"]), Temp=("number", "20", None, 3, None)), None),
    ("bea", _doc(pH=("text", "9", 2, 5, None)), None),
    ("alice", _doc(Archived=("text", "archived-value", None, None, None)), "archive"),
    ("alice", _doc(Deleted=("text", "deleted-value", None, None, None)), "delete"),
    ("bob", _doc(Secret=("text", "hidden-value", 1, 1, None), pH=("text", "hidden-pH", 1, 1, None)), "private"),
    ("alice", {}, None),
    ("alice", None, None),
)


@pytest.fixture(scope="module")
def area(client, world, pool):
    """The same records in each of the four kinds, each written the way replication leaves it."""
    made = {}
    for own, (path, kind_id) in AREAS.items():
        for n, (who, doc, fate) in enumerate(SEEDED):
            maker = "admin" if kind_id > 2 else who               # a template is a team admin's to make
            rid = _id(client.post("/api/v2/" + path, json={"title": "Area %s %d" % (own, n)}, headers=world.h(maker)))
            state = {"archive": 2, "delete": 3}.get(fate, 1)
            with pool.tx() as tx:
                tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb), state = :s, canread_base = :b, owner_id = :o, "
                       "team_id = :t WHERE kind_id = :k AND id = :i", m=db.jsonb(doc), s=state, b=10 if fate == "private" else 30,
                       o=world.users[who], t=world.teams["B" if who == "bea" else "A"], k=kind_id, i=rid)
            made.setdefault(own, []).append(rid)
    return made


def _every_record(client, pool, own, h):
    """Every record of the area the caller may read, through the read that answers record by record."""
    kind_id = AREAS[own][1]
    with pool.tx() as tx:
        ids = [r["id"] for r in tx.all("SELECT id FROM oap.records WHERE kind_id = :k ORDER BY id", k=kind_id)]
    out = []
    for at in range(0, len(ids), 1000):
        r = client.post("/api/v2/oap/%s/batch-read" % own, json={"ids": ids[at:at + 1000], "fields": ["id", "team", "state", "metadata"]},
                        headers=h)
        assert r.status_code == 200, r.text
        out += r.json()["records"]
    return [x for x in out if x["state"] == 1]


def _answer_fields(r):
    assert r.status_code == 200, r.text
    fields = sorted(r.json()["fields"], key=lambda e: e["name"])
    for e in fields:
        e["teams"] = sorted(e["teams"], key=lambda t: t["id"])
    return fields


def _names(pool):
    with pool.tx() as tx:
        return {t["id"]: t["name"] for t in tx.all("SELECT id, name FROM oap.teams")}


@pytest.mark.parametrize("own", tuple(AREAS))
@pytest.mark.parametrize("who", ("sys_site", "alice", "bob", "admin", "bea"))
def test_a69_the_answer_equals_what_every_record_holds(client, world, pool, area, own, who):
    h = world.h(who)
    want = worked_out(_every_record(client, pool, own, h), _names(pool))
    assert want
    got = _answer_fields(client.get(FIELDS % own, headers=h))
    assert [e["name"] for e in got] == [e["name"] for e in want]
    assert got == want


@pytest.mark.parametrize("own", tuple(AREAS))
def test_a69_a_team_narrows_the_answer_to_that_team(client, world, pool, area, own):
    h, b = world.h("sys_site"), world.teams["B"]
    want = worked_out(_every_record(client, pool, own, h), _names(pool), team=b)
    assert want and {t["id"] for e in want for t in e["teams"]} == {b}
    assert _answer_fields(client.get(FIELDS % own, params={"team": b}, headers=h)) == want


@pytest.mark.parametrize("own", tuple(AREAS))
def test_a69_nothing_shows_from_a_record_the_caller_cannot_read(client, world, area, own):
    def text(who, **params):
        r = client.get(FIELDS % own, params=params, headers=world.h(who))
        assert r.status_code == 200, r.text
        return r.text

    everyone = text("sys_site")
    assert "Secret" in everyone and "hidden-value" in everyone     # the control: a site-scope key reads all of them
    for gone in ("archived-value", "deleted-value", "Archived", "Deleted"):
        assert gone not in everyone
    assert "hidden-value" in text("bob")                            # the owner
    for who in ("alice", "bea"):
        answer = text(who)
        for hidden in ("Secret", "hidden-value", "hidden-pH"):
            assert hidden not in answer, who


def test_a69_a_team_the_caller_cannot_read_shows_nothing(client, world, area):
    r = client.get(FIELDS % "entries", params={"team": world.teams["B"]}, headers=world.h("alice"))
    assert r.status_code in (200, 403), r.text
    assert "Temp" not in r.text and "Other" not in r.text


def test_a69_a_long_list_is_cut_at_the_most_common_and_says_so_with_every_record_counted(client, world, pool, area):
    """Past the limit in one team, and the commonest value first seen after it. The other team's list is not cut."""
    h, alice = world.h("sys_site"), world.h("alice")
    extra = TOP + 3
    with pool.tx() as tx:
        ids = []
        for n in range(extra + 2):
            who = world.users["alice"]
            value = "common-last" if n >= extra else "value-%04d" % n
            rid = client.post(ENTRIES, json={"title": "Long list %d" % n}, headers=alice)
            ids.append(_id(rid))
            tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb), owner_id = :o WHERE kind_id = 1 AND id = :i",
                   m=db.jsonb(_doc(Long=("text", value, None, None, None))), o=who, i=ids[-1])
    bea = _id(client.post(ENTRIES, json={"title": "Short list"}, headers=world.h("bea")))
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb) WHERE kind_id = 1 AND id = :i",
               m=db.jsonb(_doc(Long=("text", "only-one", None, None, None))), i=bea)
    field = next(e for e in _answer_fields(client.get(FIELDS % "entries", headers=h)) if e["name"] == "Long")
    assert field["records"] == extra + 3 and field["filled"] == extra + 3
    teams = {t["id"]: t for t in field["teams"]}
    a, b = teams[world.teams["A"]], teams[world.teams["B"]]
    assert a["records"] == extra + 2 and len(a["values"]) == TOP and a["more_values"] is True
    assert a["values"][0] == {"value": "common-last", "records": 2}
    assert b["values"] == [{"value": "only-one", "records": 1}] and b["more_values"] is False


class _Statements:
    """Every statement this process sends, the way the database sees them. The credential's own reads are the same
    on every route, so they are taken off by measuring a request that stops straight after them."""

    def __init__(self, monkeypatch):
        self.seen, self.lock = [], threading.Lock()
        real = db.pgn.Connection.run
        counter = self

        def run(con, sql, *a, **k):
            with counter.lock:
                counter.seen.append(" ".join(sql.split()))
            return real(con, sql, *a, **k)
        monkeypatch.setattr(db.pgn.Connection, "run", run)
        # a statement with values is prepared once per connection and run by name; each such run counts too
        real_named = db.pgn.PreparedStatement.run

        def run_named(ps, *a, **k):
            with counter.lock:
                counter.seen.append(" ".join(ps.statement.split()))
            return real_named(ps, *a, **k)
        monkeypatch.setattr(db.pgn.PreparedStatement, "run", run_named)

    def of(self, fn):
        with self.lock:
            self.seen = []
        fn()
        with self.lock:
            return list(self.seen)


def _beyond(statements, baseline):
    left = list(statements)
    for s in baseline:
        if s in left:
            left.remove(s)
    # the access entry every answer of records leaves (#103 R107) is counted apart: the property is the reads an answer makes
    entry = ("SELECT pg_advisory_xact_lock", "SELECT oap.audit_append", "INSERT INTO oap.access_index",
             "SELECT rid, team_id FROM oap.records WHERE kind_id")
    return [s for s in left if s.split()[0].upper() not in ("BEGIN", "COMMIT", "ROLLBACK", "SET", "START")
            and not s.startswith(entry)]


@pytest.mark.parametrize("own", tuple(AREAS))
def test_a69_one_database_read_serves_a_call_however_many_records_or_teams(client, world, area, own, monkeypatch):
    h = world.h("sys_site")
    counted = _Statements(monkeypatch)
    baseline = counted.of(lambda: client.get(REQUESTS, params={"state": "not-a-number"}, headers=h))
    assert baseline                                       # the credential's own reads are in there
    got = counted.of(lambda: client.get(FIELDS % own, headers=h))
    assert len(_beyond(got, baseline)) == 1, _beyond(got, baseline)
    one_team = counted.of(lambda: client.get(FIELDS % own, params={"team": world.teams["B"]}, headers=h))
    assert len(_beyond(one_team, baseline)) == 1, _beyond(one_team, baseline)


def test_a69_an_unknown_kind_is_not_an_area(client, world):
    assert client.get(FIELDS % "entries", headers=world.h("alice")).status_code == 200
    for name in ("experiments", "records", "1"):
        assert client.get(FIELDS % name, headers=world.h("alice")).status_code in (400, 404)
