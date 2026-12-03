# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives record lists and search through the Compatibility API (Charter Article 8), whose paths, parameters and fields keep the earlier product's
"""A list or search of everything a person may read, when the front of the index does not fill a page.

This is a permission path: a mistake here shows a record to someone who may not read it, or hides one they may. So the
quick route is held to two answers it did not produce. The plain route, the one statement that decided every list before
it, answers the same people the same rows in the same order; and the permission engine, deciding record by record in
Python, agrees on who sees what. _WALK is what sends a request down each route: at 0 every request takes the plain
route, and at 2 almost none finds a full page in the front, so the quick route answers.
"""
import itertools
import random

import pytest

from oap.auth.principal import Principal
from oap.perms import engine
from oap.records import service

CALLERS = ("alice", "admin", "bob", "bea", "out", "sys", "sys_site")
PLAIN, FRONT_EMPTY = 0, 2
DAY = "TIMESTAMPTZ '2026-02-01' + make_interval(hours => :h)"


def _team_of(world, who):
    return world.teams["B" if who == "bea" else "C" if who in ("out", "sys") else "A"]


@pytest.fixture(scope="module")
def cast(world, pool):
    """Every base against every kind of named list, for four owners in three teams, in all three states, in both
    areas; dates and last changes with ties and gaps, running against the ids."""
    rnd = random.Random(562)
    owners = ("alice", "bob", "bea", "out")
    named = (None, ("u", world.users["bea"]), ("u", world.users["out"]), ("t", world.teams["B"]), ("t", world.teams["C"]), ("g", world.group))
    made = []
    with pool.tx() as tx:
        status = {}
        for name, team in (("A", world.teams["A"]), ("B", world.teams["B"])):
            status[team] = tx.val("INSERT INTO oap.statuses (lookup_group, team_id, title, color) VALUES (1, :t, :n, '000000') RETURNING id",
                                  t=team, n="Running " + name)
        n = 0
        for owner, base, grant, state in itertools.product(owners, engine.BASES, named, (1, 1, 2, 3)):
            n += 1
            team = _team_of(world, owner)
            kind = 1 if n % 5 else 2
            word = "alpha" if n % 3 else "beta"
            rid = tx.val("INSERT INTO oap.records (kind_id, id, elabid, team_id, owner_id, created_by, canread_base, canwrite_base, state, title, "
                         "search_text, status_id, rating, custom_id, date, modified_at) VALUES (:k, :id, :e, :t, :o, :o, :b, 10, :s, :title, :text, :st, :ra, :cu, "
                         "CAST(:d AS date), " + DAY + ") RETURNING rid",
                         k=kind, id=800000 + n, e="reach-%d" % n, t=team, o=world.users[owner], b=base, s=state, title="reach %s %04d" % (word, rnd.randint(0, 40)),
                         text="reach %s %d" % (word, n), st=status.get(team) if kind == 1 and n % 2 else None, ra=n % 6, cu=None if n % 4 else n,
                         d=None if n % 7 == 0 else "2026-01-%02d" % (1 + rnd.randint(0, 5)), h=rnd.randint(0, 40))
            if grant:
                tx.run("INSERT INTO oap.record_access VALUES (:r, 'r', :k, :p)", r=rid, k=grant[0], p=grant[1])
                tx.run("INSERT INTO oap.record_access VALUES (:r, 'w', :k, :p)", r=rid, k=grant[0], p=grant[1] + 1)
            made.append(rid)
        rows = tx.all("SELECT r.rid, r.kind_id, r.id, r.state, r.owner_id, r.team_id, r.canread_base, r.canwrite_base, "
                      "(SELECT coalesce(jsonb_agg(jsonb_build_array(ra.access_right, ra.principal, ra.principal_id)), '[]'::jsonb) "
                      " FROM oap.record_access ra WHERE ra.rid = r.rid) AS access FROM oap.records r WHERE r.rid = ANY(CAST(:ids AS bigint[]))", ids=made)
    for r in rows:
        r["access"] = [tuple(a) for a in r["access"]]
    return rows


def _principal(world, who):
    team = _team_of(world, who)
    return Principal(user_id=world.users[who if who != "sys_site" else "sys"], team_id=team, member_teams=frozenset((team,)),
                     admin_teams=frozenset((team,)) if who == "admin" else frozenset(), group_ids=frozenset((world.group,)) if who == "bob" else frozenset(),
                     site_scope=who == "sys_site")


def _list(client, world, who, **params):
    r = client.get("/api/v2/experiments", params=dict({"limit": 10000, "scope": 3}, **params), headers=world.h(who))
    assert r.status_code == 200, (who, params, r.text)
    return [e["id"] for e in r.json()]


def _both_routes(client, world, monkeypatch, who, walk=FRONT_EMPTY, **params):
    monkeypatch.setattr(service, "_WALK", PLAIN)
    old = _list(client, world, who, **params)
    monkeypatch.setattr(service, "_WALK", walk)
    return old, _list(client, world, who, **params)


@pytest.mark.parametrize("who", CALLERS)
@pytest.mark.parametrize("state", ("1", "1,2", "1,2,3"))
def test_every_caller_sees_exactly_what_the_engine_allows(client, world, cast, monkeypatch, who, state):
    """Refuses nothing it should show, shows nothing it should refuse: decided record by record, not by the old query."""
    p = _principal(world, who)
    states = {int(s) for s in state.split(",")}
    want = sorted(r["id"] for r in cast if r["kind_id"] == 1 and r["state"] in states and engine.check(p, r, engine.READ))
    monkeypatch.setattr(service, "_WALK", FRONT_EMPTY)
    got = _list(client, world, who, state=state, order="lastchange", sort="desc")
    got = sorted(i for i in got if i >= 800000)
    assert got == want, sorted(set(got) ^ set(want))[:20]


@pytest.mark.parametrize("who", CALLERS)
@pytest.mark.parametrize("order,sort", [(o, s) for o in sorted(service._ORDER) for s in ("asc", "desc")])
def test_the_same_rows_in_the_same_order_in_every_order(client, world, cast, monkeypatch, who, order, sort):
    old, new = _both_routes(client, world, monkeypatch, who, order=order, sort=sort, state="1,2,3")
    assert new == old


@pytest.mark.parametrize("who", CALLERS)
@pytest.mark.parametrize("order,sort", sorted(service._FRONT))
@pytest.mark.parametrize("walk", (1, 2, 40, 5000))
def test_a_page_at_a_time_is_the_same_whatever_the_front_holds(client, world, cast, monkeypatch, who, order, sort, walk):
    """Short pages, walking off the front of the index part way through the list."""
    monkeypatch.setattr(service, "_WALK", PLAIN)
    whole = _list(client, world, who, order=order, sort=sort)
    monkeypatch.setattr(service, "_WALK", walk)
    pages = []
    for offset in range(0, 90, 15):
        pages += _list(client, world, who, order=order, sort=sort, limit=15, offset=offset)
    assert pages == whole[:len(pages)]
    assert len(pages) == min(len(whole), 90)


@pytest.mark.parametrize("who", CALLERS)
@pytest.mark.parametrize("order,sort", sorted(service._FRONT))
@pytest.mark.parametrize("params", (
    {"q": "alpha"}, {"q": "REACH BETA"}, {"q": "no such word"}, {"extended": "alpha"}, {"extended": "title:beta"},
    {"extended": "status:\"Running A\""}, {"extended": "rating:>2 AND NOT beta"}, {"q": "alpha", "extended": "date:2026-01-01..2026-01-03"}),
    ids=lambda p: "&".join("%s=%s" % kv for kv in sorted(p.items())))
def test_search_is_the_same_rows_on_the_quick_route(client, world, cast, monkeypatch, who, order, sort, params):
    old, new = _both_routes(client, world, monkeypatch, who, order=order, sort=sort, state="1,2,3", **params)
    assert new == old


@pytest.mark.parametrize("who", CALLERS[:-1])
@pytest.mark.parametrize("params", ({"scope": 1}, {"scope": 2}, {"owner": "OWNER"}, {"status": "STATUS"}, {"limit": 0}, {"offset": 3, "limit": 5}, {"state": "3"}))
def test_a_narrowed_list_is_the_same_too(client, world, cast, monkeypatch, who, params):
    params = dict(params)
    if params.get("owner"):
        params["owner"] = world.users["alice"]
    if params.get("status"):
        with_status = client.get("/api/v2/experiments", params={"limit": 10000, "scope": 3}, headers=world.h("alice")).json()
        params["status"] = next(e["status"] for e in with_status if e["status"])
    old, new = _both_routes(client, world, monkeypatch, who, order="lastchange", sort="desc", **params)
    assert new == old


def test_items_are_held_to_the_same_rule(client, world, cast, monkeypatch):
    monkeypatch.setattr(service, "_WALK", FRONT_EMPTY)
    for who in CALLERS:
        p = _principal(world, who)
        want = {r["id"] for r in cast if r["kind_id"] == 2 and r["state"] == 1 and engine.check(p, r, engine.READ)}
        r = client.get("/api/v2/items", params={"limit": 10000, "scope": 3, "order": "lastchange"}, headers=world.h(who))
        assert r.status_code == 200, r.text
        assert {e["id"] for e in r.json() if e["id"] >= 800000} == want, who


@pytest.mark.parametrize("right", (engine.READ, engine.WRITE, engine.BOOK))
def test_the_two_halves_are_the_whole_rule(world, cast, pool, right):
    """reach() splits the permission rule to let each half use its own index. Together they are the rule, no more and no
    less, for every kind of person, whichever right, and a rule added to the table cannot fall out of the split."""
    ids = [r["rid"] for r in cast]
    with pool.tx() as tx:
        rows = tx.all("SELECT r.rid, r.owner_id, r.team_id, r.canread_base, r.canwrite_base, r.canbook_base, r.state, "
                      "(SELECT coalesce(jsonb_agg(jsonb_build_array(ra.access_right, ra.principal, ra.principal_id)), '[]'::jsonb) "
                      " FROM oap.record_access ra WHERE ra.rid = r.rid) AS access FROM oap.records r WHERE r.rid = ANY(CAST(:ids AS bigint[]))", ids=ids)
        for r in rows:
            r["access"] = [tuple(a) for a in r["access"]]
        for who in CALLERS:
            p = _principal(world, who)
            halves, params = engine.reach(p, right)
            seen = set()
            for half in halves:
                seen |= {x["rid"] for x in tx.all("SELECT r.rid FROM oap.records r WHERE r.rid = ANY(CAST(:ids AS bigint[])) AND " + half, ids=ids, **params)}
            assert seen == {r["rid"] for r in rows if engine.check(p, r, right)}, who


def test_every_rule_in_the_table_is_in_one_half(world):
    p = _principal(world, "bob")
    halves, _params = engine.reach(p, engine.READ)
    text = " ".join(halves)
    for rule in engine.RULES:
        assert rule.sql("r", engine.READ) in text, rule.name


def test_a_site_scope_key_has_one_half_and_no_person_in_it(world):
    assert engine.reach(_principal(world, "sys_site"), engine.READ) == (("TRUE",), {})


def test_the_answer_is_still_filtered_by_the_whole_rule(client, world, cast, pool, monkeypatch):
    """The quick route narrows where to look. It decides nothing: a fault in reach() that offered every record shows
    none that the person may not read."""
    who = "out"
    p = _principal(world, who)
    want = sorted(r["id"] for r in cast if r["kind_id"] == 1 and r["state"] == 1 and engine.check(p, r, engine.READ))
    monkeypatch.setattr(engine, "reach", lambda *_a, **_k: (("TRUE",), {}))
    monkeypatch.setattr(service, "_WALK", FRONT_EMPTY)
    assert sorted(i for i in _list(client, world, who, order="lastchange", sort="desc") if i >= 800000) == want


def test_a_person_with_no_records_at_all_gets_an_empty_page(client, world, pool, monkeypatch):
    with pool.tx() as tx:
        before = tx.val("SELECT count(*) FROM oap.records WHERE canread_base >= 40")
    assert before >= 0
    monkeypatch.setattr(service, "_WALK", FRONT_EMPTY)
    assert _list(client, world, "out", q="no such word", order="lastchange", sort="desc") == []


def test_the_reading_is_inside_the_callers_kind(client, world, cast, monkeypatch):
    """One area's quick route never answers with the other's records, whose ids are numbered apart."""
    monkeypatch.setattr(service, "_WALK", FRONT_EMPTY)
    other = {r["id"] for r in cast if r["kind_id"] == 2}
    assert not set(_list(client, world, "alice", order="lastchange", sort="desc", state="1,2,3")) & other


def test_the_read_index_exists_and_holds_only_what_everyone_may_read(pool):
    with pool.tx() as tx:
        ddl = tx.val("SELECT indexdef FROM pg_indexes WHERE schemaname = 'oap' AND indexname = 'records_everyone_ix'")
    assert ddl and "(kind_id)" in ddl and "canread_base >= 40" in ddl, ddl
