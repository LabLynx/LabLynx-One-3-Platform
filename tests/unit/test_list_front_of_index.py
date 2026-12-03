# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives record lists through the Compatibility API (Charter Article 8), whose paths and parameters keep the earlier product's
"""A search tries the front of the index, then works from what it matches. Which of the two answers never shows: for
every caller, order and page the rows are the ones the plain query gives."""
import pytest

from oap.auth.principal import Principal
from oap.records import kinds, service


def _id(r):
    return int(r.headers["Location"].rstrip("/").rsplit("/", 1)[1])


@pytest.fixture(scope="module")
def mixed(client, world, pool):
    """Team A's records in bob's and alice's names, one in four holding a word, some undated, dates and changes tied."""
    made = []
    for n in range(24):
        who = "bob" if n % 3 else "alice"
        title = "front %s %d" % ("needle" if n % 4 == 0 else "hay", n)
        rid = _id(client.post("/api/v2/experiments", json={"title": title}, headers=world.h(who)))
        with pool.tx() as tx:
            tx.run("UPDATE oap.records SET date = CAST(:d AS date), modified_at = TIMESTAMPTZ '2026-06-01' + make_interval(days => :m) "
                   "WHERE kind_id = 1 AND id = :i", d=None if n % 7 == 0 else "2026-0%d-01" % (1 + n % 3), m=n % 5, i=rid)
        made.append(rid)
    return made


def _rows(client, world, who, params):
    r = client.get("/api/v2/experiments", params=params, headers=world.h(who))
    assert r.status_code == 200, r.text
    return [e["id"] for e in r.json()]


CASES = [dict(order=o, sort=s, scope=3, limit=lim, offset=off, **q)
         for o, s in (("date", "desc"), ("date", "asc"), ("lastchange", "desc"))
         for lim, off in ((5, 0), (5, 5), (2, 3))
         for q in ({"q": "hay"}, {"q": "needle"}, {"q": "no such word"})]


@pytest.mark.parametrize("who", ["alice", "bea", "out", "sys_site"])
@pytest.mark.parametrize("walk", [10, 14])
def test_both_ways_give_the_plain_query_s_rows(client, world, mixed, monkeypatch, who, walk):
    with monkeypatch.context() as plain:
        plain.setattr(service, "_FRONT", {})
        want = [_rows(client, world, who, dict(c)) for c in CASES]
    monkeypatch.setattr(service, "_WALK", walk)                         # a short front, so both ways are taken
    for case, rows in zip(CASES, want):
        assert _rows(client, world, who, dict(case)) == rows, case


def test_a_full_page_at_the_front_stops_there_and_a_short_one_does_not(client, world, mixed, monkeypatch):
    seen = []
    real, real_text = service._sql, service._text_head

    def spy(full=False, front=None):
        seen.append(front is not None)
        return real(full, front)

    def spy_text(order_sql, front=None):                                # a list that is not a search is read as text
        seen.append(front is not None)
        return real_text(order_sql, front)
    monkeypatch.setattr(service, "_sql", spy)
    monkeypatch.setattr(service, "_text_head", spy_text)
    monkeypatch.setattr(service, "_WALK", 10)
    case = {"order": "lastchange", "sort": "desc", "scope": 3, "limit": 3, "q": "hay"}
    _rows(client, world, "alice", case)                                 # three of the first ten hold the word
    assert seen == [True]
    seen.clear()
    _rows(client, world, "alice", dict(case, q="no such word"))         # the front holds no page, so the second way runs
    assert seen == [True, False]
    seen.clear()
    _rows(client, world, "alice", {"order": "lastchange", "sort": "desc", "scope": 3, "limit": 3})
    assert seen == [False]                                              # a list with no search is the plain query


def test_the_planner_setting_ends_with_the_list(world, pool, mixed, monkeypatch):
    monkeypatch.setattr(service, "_WALK", 1)
    p = Principal(user_id=world.users["alice"], team_id=world.teams["A"], member_teams=frozenset([world.teams["A"]]))
    with pool.tx() as tx:
        before = (tx.val("SELECT current_setting('enable_indexscan')"), tx.val("SELECT current_setting('jit')"))
        service.list_records(tx, p, kinds.get("experiments"), {"limit": "1", "order": "date", "q": "needle"})
        assert tx.val("SELECT current_setting('enable_indexscan')") == before[0]
        assert tx.val("SELECT current_setting('jit')") == before[1]
        nestloop = tx.val("SELECT current_setting('enable_nestloop')")
        for q in ({}, {"limit": "1", "order": "date"}, {"limit": "5000"}):   # read as text: jit off, and a long list joins whole
            service.list_records(tx, p, kinds.get("experiments"), q, as_text=True)
            assert tx.val("SELECT current_setting('enable_indexscan')") == before[0]
            assert tx.val("SELECT current_setting('jit')") == before[1]
            assert tx.val("SELECT current_setting('enable_nestloop')") == nestloop
