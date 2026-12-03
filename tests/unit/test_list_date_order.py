# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives record lists through the Compatibility API (Charter Article 8), whose paths and parameters keep the earlier product's
"""A list in date order or by last change is served by an index, and the indexes change nothing about the
order: most recent first, undated records last, and records of one date by id."""
import pytest


def _id(r):
    return int(r.headers["Location"].rstrip("/").rsplit("/", 1)[1])


@pytest.fixture(scope="module")
def dated(client, world, pool):
    """Ties, gaps and undated records, with dates that run against the ids."""
    dates = ["2026-03-01", None, "2026-05-01", "2026-03-01", None, "2026-01-01", "2026-03-01", "2026-05-01"]
    h = world.h("alice")
    out = []
    for n, date in enumerate(dates):
        rid = _id(client.post("/api/v2/experiments", json={"title": "dated %d" % n}, headers=h))
        with pool.tx() as tx:
            tx.run("UPDATE oap.records SET date = CAST(:d AS date) WHERE kind_id = 1 AND id = :i", d=date, i=rid)
        out.append((date, rid))
    return out


def _listed(client, world, sort):
    r = client.get("/api/v2/experiments", params={"order": "date", "sort": sort, "limit": 100, "scope": 1},
                   headers=world.h("alice"))
    assert r.status_code == 200, r.text
    return [e["id"] for e in r.json()]


def test_newest_first_undated_last_and_a_date_by_id(client, world, dated):
    dates = sorted({d for d, _i in dated if d}, reverse=True)
    want = [i for d in dates for i in sorted((i for x, i in dated if x == d), reverse=True)]
    want += sorted((i for x, i in dated if x is None), reverse=True)
    assert _listed(client, world, "desc") == want


def test_oldest_first_undated_still_last(client, world, dated):
    dates = sorted({d for d, _i in dated if d})
    want = [i for d in dates for i in sorted(i for x, i in dated if x == d)]
    want += sorted(i for x, i in dated if x is None)
    assert _listed(client, world, "asc") == want


def test_a_saved_order_of_last_change_is_newest_change_first(client, world, pool, dated):
    h = world.h("alice")
    ids = [i for _d, i in dated]
    with pool.tx() as tx:
        for n, i in enumerate(ids):                        # one tie, so id has to break it
            tx.run("UPDATE oap.records SET modified_at = TIMESTAMPTZ '2026-06-01' + make_interval(days => :n) "
                   "WHERE kind_id = 1 AND id = :i", n=min(n, 3), i=i)
    r = client.get("/api/v2/experiments", params={"order": "lastchange", "sort": "desc", "limit": 100, "scope": 2}, headers=h)
    assert r.status_code == 200, r.text
    assert [e["id"] for e in r.json() if e["id"] in ids] == sorted(ids[3:], reverse=True) + ids[2::-1]


# The default a person's list opens with: their team, by last change. Every account carried from 2.x has that saved.
@pytest.mark.parametrize("order,where,index", [
    ("r.date DESC NULLS LAST, r.id DESC", "", "records_date_id_desc_ix"),
    ("r.date ASC NULLS LAST, r.id ASC", "", "records_date_id_asc_ix"),
    ("r.modified_at DESC NULLS LAST, r.id DESC", "", "records_changed_ix"),
    ("r.modified_at DESC NULLS LAST, r.id DESC", "AND r.team_id = 1", "records_team_changed_ix"),
])
def test_an_index_gives_the_order_with_no_sort_step(pool, dated, order, where, index):
    sql = ("EXPLAIN SELECT r.rid FROM oap.records r WHERE r.kind_id = 1 %s AND r.state = ANY(CAST('{1}' AS int[])) "
           "ORDER BY %s LIMIT 30" % (where, order))
    with pool.tx() as tx:
        tx.run("SET LOCAL enable_seqscan = off")
        plan = "\n".join(r["QUERY PLAN"] for r in tx.all(sql))
    assert index in plan, plan
    assert "Sort" not in plan, plan
