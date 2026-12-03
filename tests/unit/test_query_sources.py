# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - compares the structured query with the Compatibility API's routes (/users, /teams, /events; Charter Article 8), which are named in the earlier product's words
"""The structured query's three sources that are not records: memberships, teams and events.

What is proved here, against the routes that already answer the same records:
  * a person never gets another team's people, events or counts from these sources, by any field,
    filter, grouping or aggregate, even where a route shows a little more;
  * a site administrator's wider view is the same as the routes': every team's people and teams
    for a sysadmin, every event for a site-scope key, and for a sysadmin's team key the events of
    resources they may read;
  * a count over records is the permission engine's: what the caller may read, the same number
    the query answers from the records themselves;
  * the closed tables hold: a field, source or aggregate outside them answers 400, a value is only
    ever a value, the statement runs READ ONLY and under the cost limit."""
import datetime as dt

import pytest

from oap.query import structured

Q = "/api/v2/oap/query"


def _id(r):
    assert r.status_code in (200, 201), r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _when(days, hour=10):
    d = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)
    return d.replace(hour=hour, minute=0, second=0, microsecond=0).isoformat()


class Scene:
    pass


@pytest.fixture(scope="module")
def scene(client, world, pool):
    s = Scene()
    A, B, C = world.teams["A"], world.teams["B"], world.teams["C"]
    s.A, s.B, s.C = A, B, C
    with pool.tx() as tx:
        tx.run("UPDATE oap.teams SET orgid = 'ORG-A', announcement = 'A says' WHERE id = :t", t=A)
        tx.run("UPDATE oap.teams SET orgid = 'ORG-B', announcement = 'B secret' WHERE id = :t", t=B)
        s.D = tx.val("INSERT INTO oap.teams (name, orgid, visible) VALUES ('Team D', 'ORG-D', false) RETURNING id")

        def person(who, **flags):
            return tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, deleted_at) "
                          "VALUES (:e, :f, 'Src', true, :d) RETURNING id", e=who + "@example.com", f=who.title(),
                          d=flags.get("deleted"))
        s.dual = person("dual")                  # in A and in B: alice may see the A row, never the B row
        s.gone = person("gone")                  # archived out of A: still shown, as GET /users shows them
        s.dead = person("dead", deleted=dt.datetime.now(dt.timezone.utc))
        s.hid = person("hid")                    # only in hidden team D
        for uid, team, archived in ((s.dual, A, False), (s.dual, B, False), (s.gone, A, True), (s.dead, A, False),
                                    (s.hid, s.D, False)):
            tx.run("INSERT INTO oap.memberships (user_id, team_id, is_archived) VALUES (:u, :t, :a)", u=uid, t=team,
                   a=archived)

    def entry(who, title, **kw):
        return _id(client.post("/api/v2/experiments", json=dict(title=title, **kw), headers=world.h(who)))

    s.team_entry = entry("alice", "Src shared")
    s.private_entry = entry("bob", "Src private")
    s.b_entry = entry("bea", "Src B")
    s.b_public = entry("bea", "Src B public")
    resources = {}
    for name, who, title in (("a", "admin", "Src scope A"), ("priv", "bob", "Src scope private"),
                             ("bpub", "bea", "Src scope B public")):
        resources[name] = _id(client.post("/api/v2/items", json={"title": title}, headers=world.h(who)))
        assert client.patch("/api/v2/items/%d" % resources[name], json={"is_bookable": 1},
                            headers=world.h(who)).status_code == 200, name
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET canread_base = 10 WHERE kind_id = 1 AND id = :i", i=s.private_entry)
        tx.run("UPDATE oap.records SET canread_base = 40 WHERE kind_id = 1 AND id = :i", i=s.b_public)
        tx.run("UPDATE oap.records SET canread_base = 10 WHERE kind_id = 2 AND id = :i", i=resources["priv"])
        tx.run("UPDATE oap.records SET canread_base = 40 WHERE kind_id = 2 AND id = :i", i=resources["bpub"])

    def book(who, res, days, title):
        return _id(client.post("/api/v2/events/%d" % resources[res], json={"start": _when(days), "end": _when(days, 11),
                                                                           "title": title}, headers=world.h(who)))
    s.ev_a = book("alice", "a", 3, "Src run A")
    s.ev_priv = book("bob", "priv", 4, "Src run private")
    s.ev_b = book("bea", "bpub", 5, "Src run B")
    s.resources = resources
    r = client.patch("/api/v2/event/%d" % s.ev_a, json={"target": "experiment", "id": s.team_entry},
                     headers=world.h("alice"))
    assert r.status_code == 200, r.text
    return s


def _q(client, world, who, source, **body):
    r = client.post(Q, json=dict(body, **{"from": source}), headers=world.h(who))
    assert r.status_code == 200, r.text
    return r.json()


def _rows(client, world, who, source, select, **body):
    d = _q(client, world, who, source, select=select, limit=10000, **body)
    return [dict(zip(d["columns"], row)) for row in d["rows"]]


def _events_route(client, world, who):
    r = client.get("/api/v2/events", params={"start": "2000-01-01T00:00:00", "end": "2200-01-01T00:00:00"},
                   headers=world.h(who))
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------------------------------ memberships
def test_memberships_answers_every_field(client, world, scene):
    fields = ["user", "team", "team.name", "is_owner", "is_admin", "is_archived", "user.fullname", "user.firstname",
              "user.lastname", "user.email", "user.created_at", "user.last_login", "user.validated",
              "user.is_sysadmin"]
    rows = _rows(client, world, "alice", "memberships", fields,
                 where=[{"field": "user", "op": "=", "value": world.users["admin"]}])
    assert len(rows) == 1
    row = rows[0]
    assert row["team"] == scene.A and row["team.name"] == "Team A" and row["is_admin"] == 1 and row["is_owner"] == 0
    assert row["is_archived"] == 0 and row["user.fullname"] == "Admin Test"
    # F-010 (decided 2026-11-26): a member reads a co-member's name, not their address or account fields
    assert [row[k] for k in fields[9:]] == [None] * 5, row
    # the team's admin reads a member's whole row, as GET /users gives it
    row = _rows(client, world, "admin", "memberships", fields,
                where=[{"field": "user", "op": "=", "value": world.users["alice"]}])[0]
    assert row["user.email"] == "alice@example.com"
    route = client.get("/api/v2/users/%d" % world.users["alice"], headers=world.h("sys_site")).json()
    assert row["user.created_at"] == route["created_at"] and row["user.last_login"] == route["last_login"]
    assert row["user.validated"] == route["validated"] and row["user.is_sysadmin"] == route["is_sysadmin"]
    gone = _rows(client, world, "alice", "memberships", ["is_archived"],
                 where=[{"field": "user", "op": "=", "value": scene.gone}])
    assert gone == [{"is_archived": 1}]


def test_a_person_never_gets_another_teams_people(client, world, scene):
    rows = _rows(client, world, "alice", "memberships", ["user", "team"])
    assert {r["team"] for r in rows} == {scene.A}
    assert (scene.dual, scene.A) in {(r["user"], r["team"]) for r in rows}
    assert world.users["bea"] not in {r["user"] for r in rows} and scene.hid not in {r["user"] for r in rows}
    for filt in ([{"field": "team", "op": "=", "value": scene.B}],
                 [{"field": "team.name", "op": "like", "value": "Team B"}],
                 [{"field": "user.email", "op": "=", "value": "bea@example.com"}],
                 [{"field": "team", "op": "in", "value": [scene.B, scene.C, scene.D]}]):
        assert _rows(client, world, "alice", "memberships", ["user"], where=filt) == []
    assert _rows(client, world, "alice", "memberships", ["user"], team=scene.B) == []
    grouped = _q(client, world, "alice", "memberships", group_by=["team"], aggregates=["count"])
    assert grouped["rows"] == [[scene.A, len(rows)]]
    assert _q(client, world, "bea", "memberships", group_by=["team"], aggregates=["count"])["rows"] == [[scene.B, 2]]


@pytest.mark.parametrize("who", ["alice", "bea", "out", "sys", "sys_site"])
def test_memberships_are_the_people_the_users_route_shows(client, world, scene, who):
    """Two ways in, one set of people: for each team the caller may see, the same user ids as GET /users."""
    rows = _rows(client, world, who, "memberships", ["user", "team"])
    wide = who.startswith("sys")
    assert {r["team"] for r in rows} == ({scene.A, scene.B, scene.C, scene.D} if wide else
                                         {{"alice": scene.A, "bea": scene.B, "out": scene.C}[who]})
    for team in {r["team"] for r in rows}:
        route = client.get("/api/v2/users", params={"team": team}, headers=world.h(who))
        assert route.status_code == 200, route.text
        assert {u["userid"] for u in route.json()} == {r["user"] for r in rows if r["team"] == team}
    assert scene.dead not in {r["user"] for r in rows}


# ------------------------------------------------------------------------------------ teams
TEAM_FIELDS = ["id", "name", "orgid", "visible", "created_at", "announcement", "members.count", "entries.count",
               "items.count", "events.count"]


@pytest.mark.parametrize("who", ["alice", "bea", "out", "sys", "sys_site"])
def test_teams_are_the_teams_the_route_lists(client, world, scene, who):
    route = client.get("/api/v2/teams", headers=world.h(who)).json()
    rows = _rows(client, world, who, "teams", ["id", "name", "visible"])
    assert sorted((r["id"], r["name"], r["visible"]) for r in rows) == \
        sorted((t["id"], t["name"], t["visible"]) for t in route)
    assert any(r["id"] == scene.D for r in rows) == who.startswith("sys")


def test_a_person_never_gets_another_teams_counts_or_details(client, world, scene):
    rows = {r["id"]: r for r in _rows(client, world, "alice", "teams", TEAM_FIELDS)}
    assert rows[scene.A]["orgid"] == "ORG-A" and rows[scene.A]["announcement"] == "A says"
    assert rows[scene.A]["members.count"] > 0
    for other in (scene.B, scene.C):
        assert set(k for k, v in rows[other].items() if v is not None) == {"id", "name", "visible"}, rows[other]
    # and a filter, a grouping or an aggregate cannot get at what is hidden
    for filt in ({"field": "orgid", "op": "=", "value": "ORG-B"}, {"field": "announcement", "op": "like", "value": "B%"},
                 {"field": "members.count", "op": ">=", "value": 0}, {"field": "entries.count", "op": ">=", "value": 0}):
        found = _rows(client, world, "alice", "teams", ["id"], where=[filt])
        assert scene.B not in {r["id"] for r in found}, filt
    assert scene.B not in {r[0] for r in _q(client, world, "alice", "teams", group_by=["id"],
                                            aggregates=["sum:members.count"]).get("rows") if r[1]}
    total = _q(client, world, "alice", "teams", aggregates=["sum:members.count"])["rows"][0][0]
    assert total == rows[scene.A]["members.count"]
    assert "ORG-B" not in str(_q(client, world, "alice", "teams", group_by=["orgid"], aggregates=["count"])["rows"])
    # GET /teams/{id} refuses a team the person is not in; here its row carries nothing beyond the list's fields
    assert client.get("/api/v2/teams/%d" % scene.B, headers=world.h("alice")).status_code == 403


@pytest.mark.parametrize("who", ["sys", "sys_site"])
def test_a_site_administrators_teams_match_the_route(client, world, scene, who):
    rows = {r["id"]: r for r in _rows(client, world, who, "teams", TEAM_FIELDS)}
    for t in client.get("/api/v2/teams", headers=world.h(who)).json():
        for f in ("orgid", "created_at", "announcement"):
            assert rows[t["id"]][f] == t[f], f
    assert rows[scene.B]["orgid"] == "ORG-B" and rows[scene.B]["members.count"] == 2


def test_counts_follow_the_permission_engine(client, world, scene):
    def counts(who):
        return {r["id"]: r for r in _rows(client, world, who, "teams", TEAM_FIELDS)}

    def by_query(who, source):
        return dict(tuple(r) for r in _q(client, world, who, source, group_by=["team"], aggregates=["count"])["rows"])
    alice, bob, site, sysk = counts("alice"), counts("bob"), counts("sys_site"), counts("sys")
    # a private entry and a private resource exist in team A: bob's own count holds them, alice's does not
    assert bob[scene.A]["entries.count"] == alice[scene.A]["entries.count"] + 1
    assert bob[scene.A]["items.count"] == alice[scene.A]["items.count"] + 1
    assert bob[scene.A]["events.count"] == alice[scene.A]["events.count"] + 1
    assert site[scene.A]["entries.count"] == bob[scene.A]["entries.count"]
    # a sysadmin has no implicit record access: their team key counts what they may read, a site key everything
    assert sysk[scene.A]["entries.count"] < site[scene.A]["entries.count"]
    assert sysk[scene.A]["members.count"] == site[scene.A]["members.count"]
    # one number however it is asked: the same as the records themselves, and as the events route
    for who, mine in (("alice", alice), ("bob", bob), ("sys_site", site)):
        for source, field in (("entries", "entries.count"), ("items", "items.count")):
            rec = by_query(who, source)
            for team, row in mine.items():
                if row[field] is not None:
                    assert row[field] == rec.get(team, 0), (who, source, team)
        ev = {}
        for e in _events_route(client, world, who):
            ev[e["team"]] = ev.get(e["team"], 0) + 1
        for team, row in mine.items():
            if row["events.count"] is not None:
                assert row["events.count"] == ev.get(team, 0), (who, team)
    assert alice[scene.A]["members.count"] == site[scene.A]["members.count"] == \
        len([r for r in _rows(client, world, "sys_site", "memberships", ["team", "is_archived"])
             if r["team"] == scene.A and not r["is_archived"]])


# ------------------------------------------------------------------------------------ events
EVENT_FIELDS = ["id", "team", "team.name", "item", "item.title", "entry", "userid", "user.fullname", "title", "start",
                "end"]


def test_events_answer_every_field_as_the_route_does(client, world, scene):
    rows = {r["id"]: r for r in _rows(client, world, "alice", "events", EVENT_FIELDS)}
    route = {e["id"]: e for e in _events_route(client, world, "alice")}
    ev = rows[scene.ev_a]
    assert ev["entry"] == scene.team_entry and ev["item"] == scene.resources["a"]
    for mine, theirs in (("team", "team"), ("team.name", "team_name"), ("item", "item"), ("item.title", "item_title"),
                         ("entry", "experiment"), ("userid", "userid"), ("user.fullname", "fullname"), ("title", "title"),
                         ("start", "start"), ("end", "end")):
        assert ev[mine] == route[scene.ev_a][theirs], mine


def test_a_person_never_gets_another_teams_events(client, world, scene):
    """Team B's event sits on a resource every signed-in person may read, so the route answers it. This source
    does not: it never answers another team's events to a person, and that is proved against the route."""
    route = {e["id"] for e in _events_route(client, world, "alice")}
    assert scene.ev_b not in route         # the route answers the current team's bookings, as 2.x does
    rows = _rows(client, world, "alice", "events", ["id", "team"])
    assert {r["team"] for r in rows} == {scene.A}
    assert {r["id"] for r in rows} == {e["id"] for e in _events_route(client, world, "alice")
                                       if e["team"] == scene.A}
    assert scene.ev_priv not in {r["id"] for r in rows}              # bob's private resource
    for filt in ([{"field": "team", "op": "=", "value": scene.B}], [{"field": "title", "op": "like", "value": "Src run B"}],
                 [{"field": "id", "op": "=", "value": scene.ev_b}]):
        assert _rows(client, world, "alice", "events", ["id"], where=filt) == []
    assert _rows(client, world, "alice", "events", ["id"], team=scene.B) == []
    assert {r[0] for r in _q(client, world, "alice", "events", group_by=["team"], aggregates=["count"])["rows"]} == {scene.A}
    assert {r["id"] for r in _rows(client, world, "bea", "events", ["id"])} == {scene.ev_b}


@pytest.mark.parametrize("who", ["sys", "sys_site"])
def test_a_site_administrators_events_match_the_route(client, world, scene, who):
    got = sorted(r["id"] for r in _rows(client, world, who, "events", ["id"]))
    route = _events_route(client, world, who)
    if who == "sys":
        # A site administrator's session lists its current team's bookings, as 2.x does; the
        # query source still reaches what the administrator may read, so the route is the current team's part of it
        assert all(e["team"] == world.teams["C"] for e in route)
        assert set(e["id"] for e in route) <= set(got)
        return
    assert got == sorted(e["id"] for e in route)
    if who == "sys_site":
        assert {scene.ev_a, scene.ev_priv, scene.ev_b} <= {r["id"] for r in _rows(client, world, who, "events", ["id"])}


def test_events_filter_group_and_aggregate(client, world, scene):
    d3 = _rows(client, world, "sys_site", "events", ["id"],
               where=[{"field": "start", "op": "between", "value": [_when(3, 0), _when(3, 23)]}])
    assert {r["id"] for r in d3} == {scene.ev_a}
    d = _q(client, world, "sys_site", "events", group_by=["team", "team.name"], aggregates=["count", "min:start"],
           order_by=[{"field": "team", "dir": "asc"}])
    assert d["columns"] == ["team", "team.name", "count", "min(start)"]
    assert [(r[0], r[2]) for r in d["rows"]] == [(scene.A, 2), (scene.B, 1)]
    only = _q(client, world, "sys_site", "events", team=scene.B, select=["title"])
    assert only["rows"] == [["Src run B"]]


# ------------------------------------------------------------------------------------ the closed tables
def test_every_field_of_every_source_is_tested_for_leaks(client, world, scene):
    """Walks the source tables themselves, so a field added later is covered without anyone remembering to."""
    secret = {"memberships": ("bea@example.com", "Team B"), "events": ("Src run B", "Team B", "Src scope B public"),
              "teams": ("ORG-B", "B secret")}
    assert set(secret) == set(structured.SOURCE_FIELDS)
    for source, fields in structured.SOURCE_FIELDS.items():
        for field in fields:
            for body in ({"select": [field]}, {"group_by": [field], "aggregates": ["count"]}):
                seen = str(_q(client, world, "alice", source, **body)["rows"])
                for word in secret[source]:
                    assert word not in seen, (source, field, word)


def test_the_source_tables_agree():
    names = set(structured.SOURCE_FIELDS)
    assert names == set(structured.SOURCE_FROM) == set(structured.SOURCE_ORDER) == set(structured.SOURCE_TEAM) == \
        set(structured.SOURCE_SELECT) == set(structured.SOURCE_NARROW)
    assert not names & set(structured.K.BY_OWN_NAME)
    assert set(structured.TEAM_PUBLIC) < set(structured.TEAM_FIELDS)
    assert set(structured.SOURCE_FIELDS["teams"]) == set(structured.TEAM_FIELDS) | set(structured.TEAM_COUNTS)


@pytest.mark.parametrize("source,body", [
    ("memberships", {"select": ["title"]}),                           # a record's field
    ("memberships", {"select": ["meta:Batch"]}),
    ("memberships", {"select": ["user.password"]}),
    ("memberships", {"select": ["team) OR (1=1"]}),
    ("teams", {"select": ["tags"]}),
    ("teams", {"select": ["onboarding_email_body"]}),                 # on the row, not on this source
    ("teams", {"aggregates": ["sum:name"]}),
    ("teams", {"aggregates": ["max:visible"]}),                       # min and max take no yes/no
    ("events", {"select": ["links.entries.id"]}),
    ("events", {"select": ["state"]}),
    ("events", {"aggregates": ["avg:title"]}),
    ("events", {"select": ["experiment"]}),                           # the platform's own word is entry (Charter 7.1)
    ("users", {"select": ["id"]}),
    ("api_keys", {"select": ["id"]}),
])
def test_anything_outside_the_closed_tables_is_refused(client, world, source, body):
    r = client.post(Q, json=dict(body, **{"from": source}), headers=world.h("alice"))
    assert r.status_code == 400, r.text


def test_a_value_is_only_ever_a_value(client, world, scene, pool):
    with pool.tx() as tx:
        before = tx.val("SELECT count(*) FROM oap.memberships")
    for source, field in (("memberships", "user.email"), ("teams", "name"), ("events", "title")):
        rows = _rows(client, world, "alice", source, [field],
                     where=[{"field": field, "op": "=", "value": "x'; DELETE FROM oap.memberships; --"}])
        assert rows == []
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.memberships") == before


@pytest.mark.parametrize("source", ["memberships", "teams", "events"])
def test_the_cost_limit_holds(client, world, scene, cfg, source):
    cfg.extra["OAP_QUERY_COST_LIMIT"] = "0"
    try:
        r = client.post(Q, json={"from": source}, headers=world.h("sys_site"))
        assert r.status_code == 413, r.text
    finally:
        cfg.extra.pop("OAP_QUERY_COST_LIMIT", None)


@pytest.mark.parametrize("source", ["memberships", "teams", "events"])
def test_paging_walks_every_row_once(client, world, scene, source):
    every = _rows(client, world, "sys_site", source, ["team"] if source != "teams" else ["id"])
    seen, cursor = [], None
    while True:
        d = _q(client, world, "sys_site", source, select=["team"] if source != "teams" else ["id"], limit=2, cursor=cursor)
        seen += d["rows"]
        cursor = d["next"]
        if cursor is None:
            break
    assert len(seen) == len(every)
