# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A grouped count (POST /api/v2/oap/query with group_by and a count) asked for a person counts only the records that
person may read, and leaves no trace of the others: no group, no count, no figure that only a record they may not read
could have produced. This is the form Core's dashboard totals need (SE5). Two keys, same team, same question: the one that
may read every record and the one that may read some."""
import json
import time

import pytest

Q = "/api/v2/oap/query"
ENTRIES = "/api/v2/experiments"


@pytest.fixture(scope="module")
def grouped(client, world):
    """Alice's records (readable by her team), and bob's records, of which some are private to bob (canread base 10)."""
    made = {"open": [], "private": []}

    def make(who, title, rating, private=False):
        r = client.post(ENTRIES, json={"title": title, "rating": rating}, headers=world.h(who))
        assert r.status_code == 201, r.text
        eid = int(r.headers["location"].rsplit("/", 1)[-1])
        if private:
            assert client.patch("%s/%d" % (ENTRIES, eid), json={"canread": {"base": 10}}, headers=world.h(who)).status_code == 200
        made["private" if private else "open"].append((eid, rating))
        return eid
    for i in range(3):
        make("alice", "G open %d" % i, 2)
    make("bob", "G bob open", 3)
    for i in range(4):
        make("bob", "G bob private %d" % i, 5, private=True)           # rating 5 exists ONLY in records alice may not read
    return made


def _count(client, world, who, **more):
    body = {"from": "entries", "group_by": ["rating"], "aggregates": ["count"], "order_by": ["rating"],
            "where": [{"field": "team", "op": "in", "value": [world.teams["A"]]}, {"field": "title", "op": "like", "value": "G %"}],
            "limit": 10000}
    body.update(more)
    r = client.post(Q, json=body, headers=world.h(who))
    assert r.status_code == 200, r.text
    return r.json()


def test_a_person_counts_only_what_they_may_read(client, world, grouped):
    mine = {row[0]: row[1] for row in _count(client, world, "alice")["rows"]}
    assert mine == {2: 3, 3: 1}                                      # no rating 5, no count of 4 hidden records
    owner = {row[0]: row[1] for row in _count(client, world, "bob")["rows"]}
    assert owner == {2: 3, 3: 1, 5: 4}                               # the owner sees his own


def test_no_trace_of_records_they_may_not_read(client, world, grouped):
    for more in ({}, {"group_by": ["owner.fullname"], "order_by": ["owner.fullname"]},
                 {"group_by": ["status.title", "rating"], "order_by": ["rating"]}):
        d = _count(client, world, "alice", **more)
        assert sum(row[-1] for row in d["rows"]) == 4                # the 4 she may read, never the 8 there are
        assert "Bob" not in [v for row in d["rows"] for v in row[:-1]] or more.get("group_by") == ["owner.fullname"]
        assert 5 not in [v for row in d["rows"] for v in row[:-1]]
    figures = _count(client, world, "alice", group_by=[], order_by=[], aggregates=["count", "max:rating", "sum:rating"])
    assert figures["rows"] == [[4, 3, 9]]                            # the private records' 5s are in no figure
    only_hidden = _count(client, world, "alice", where=[{"field": "title", "op": "like", "value": "G bob private%"}])
    assert only_hidden["rows"] == []                                 # no row at all, not a row of 0


def test_a_total_with_no_grouping_counts_only_readable(client, world, grouped):
    d = _count(client, world, "alice", group_by=[], order_by=[])
    assert d["rows"] == [[4]]


def test_grouped_count_is_not_slower_than_reading_the_records(client, world, pool, cfg):
    """1,000 records the person may read, 200 more that they may not. The old count read every readable record and counted
    here; the grouped count answers in one statement."""
    import oap.records.kinds as K
    kind = K.BY_OWN_NAME["entries"]
    with pool.tx() as tx:
        for n in range(1200):
            tx.run("INSERT INTO oap.records (kind_id, id, elabid, team_id, owner_id, created_by, title, rating, state, canread_base, canwrite_base) "
                   "VALUES (:k, :id, :e, :t, :o, :o, :ti, :ra, 1, :cr, 20)", k=kind.id, id=900000 + n, e="gc-%d" % n,
                   t=world.teams["A"], o=world.users["bob"], ti="T%d" % n, ra=n % 5 + 1, cr=30 if n < 1000 else 10)
    body = {"from": "entries", "group_by": ["rating"], "aggregates": ["count"], "where": [{"field": "title", "op": "like", "value": "T%"}], "limit": 10000}
    read_body = {"from": "entries", "select": ["id", "rating"], "order_by": ["id"], "limit": 10000,
                 "where": [{"field": "title", "op": "like", "value": "T%"}]}

    def grouped_once():
        t0 = time.perf_counter()
        d = client.post(Q, json=body, headers=world.h("alice")).json()
        return time.perf_counter() - t0, d

    def read_once():
        t0 = time.perf_counter()
        rows = client.post(Q, json=read_body, headers=world.h("alice")).json()["rows"]
        counted = {}
        for _id, ra in rows:
            counted[ra] = counted.get(ra, 0) + 1
        return time.perf_counter() - t0, counted

    # Each way is timed by its fastest of seven rounds, the two taken in turn after one warm-up each, so a busy server
    # slows both alike instead of whichever ran second (the timing alone failed about one run in three on a loaded host,
    # line 5.Z 2026-12-20). The claim is unchanged: the grouped count is faster than reading the records and counting.
    grouped_once(), read_once()
    grouped_s = read_s = float("inf")
    for _ in range(7):
        g, d = grouped_once()
        r, counted = read_once()
        grouped_s, read_s = min(grouped_s, g), min(read_s, r)
    assert {r[0]: r[1] for r in d["rows"]} == counted and sum(counted.values()) == 1000
    print("TIMING grouped %.4fs, read-and-count %.4fs" % (grouped_s, read_s))
    assert grouped_s < read_s


def test_a_person_counts_a_big_team_too(client, world, pool):
    """200,000 records in the team, one in five private to their owner. The person's count used to plan at over three times
    the cost limit and answer 413 (the site key's count, with no permission filter, ran at once). It now answers, with
    the same figures as the person's own list of the records, and the private fifth is in no group."""
    import oap.records.kinds as K
    kind = K.BY_OWN_NAME["entries"]
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.records (kind_id, id, elabid, team_id, owner_id, created_by, title, rating, state, canread_base, canwrite_base) "
               "SELECT :k, 2000000 + g, 'big-' || g, :t, :o, :o, 'P' || g, g % 5 + 1, 1, CASE WHEN g % 5 = 0 THEN 10 ELSE 30 END, 20 "
               "FROM generate_series(1, 200000) g", k=kind.id, t=world.teams["A"], o=world.users["bob"])
        tx.run("ANALYZE oap.records")
    body = {"from": "entries", "group_by": ["rating"], "aggregates": ["count"], "order_by": ["rating"], "limit": 10000,
            "where": [{"field": "team", "op": "in", "value": [world.teams["A"]]}, {"field": "title", "op": "like", "value": "P%"}]}
    r = client.post(Q, json=body, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    assert r.json()["rows"] == [[2, 40000], [3, 40000], [4, 40000], [5, 40000]]      # rating 1 is the private fifth
    assert client.post(Q, json=body, headers=world.h("sys_site")).json()["rows"][0] == [1, 40000]   # the site key still sees all
    owner = client.post(Q, json=body, headers=world.h("bob")).json()
    assert [row[1] for row in owner["rows"]] == [40000] * 5                         # the owner counts his own too
