# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
# TARGETS: a scratch Platform on a private PostgreSQL server
"""D.3145: a team of 20,000 to 26,000 records could not be purged (X-20 answered with an error after the web server's
two minutes), so its people and the team were left.

Cause, found on a private PostgreSQL: six references to a record had no index (drafts and pins, whose indexes start
with the person; a scheduled event's experiment and linked item; a procurement request; a correction's replacement).
Removing each record read each of those tables whole, so a purge took time in proportion to records times rows:
2,000 records 1.6 s, 5,000 9.1 s, 10,000 28 s. Migration 0043 adds the indexes; 26,000 entries and 6,500 items, each with
a draft and a pin and a quarter with a booking, then took 10.7 s.

  INDEXED  Every foreign key onto a record's rid has an index that starts with that column, so removing a record never
           reads a whole table (this is what failed before 0043: six had none).
  PURGED   A team with records, drafts, pins and bookings is purged in one request: every record, draft and pin goes, a
           booking of a removed item goes with it, and another team's booking that named a removed experiment stays
           with no experiment."""


def _id(r):
    assert r.status_code in (200, 201), r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def test_every_reference_to_a_record_is_indexed(pool):
    with pool.tx() as tx:
        rows = tx.all("""
          SELECT c.conrelid::regclass::text AS tbl, a.attname AS col,
                 EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.conrelid AND i.indkey[0] = c.conkey[1]) AS indexed
            FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
           WHERE c.contype = 'f' AND c.confrelid = 'oap.records'::regclass""")
    # 3.0.3 (0050, app storage, D.5805): the nine references of the carried app tables (bookings, events, containers,
    # compounds on a record, procurement requests, pins, signing requests) are now app records; see the next test
    assert len(rows) >= 15
    assert [(r["tbl"], r["col"]) for r in rows if not r["indexed"]] == []


STORE_RECORD_REFERENCES = (("events", "resource_rid"), ("events", "experiment_rid"), ("events", "item_link_rid"),
                           ("record_containers", "rid"), ("record_compounds", "rid"), ("procurement_requests", "rid"),
                           ("pins", "rid"), ("request_actions", "rid"))


def test_every_app_record_reference_to_a_record_is_indexed(pool):
    """The same rule for the references now held in app storage: each has an index on its field, so removing a record
    (which removes or empties them, migration 0050) never reads the whole store; bookings use the key index."""
    with pool.tx() as tx:
        defs = [r["indexdef"] for r in tx.all("SELECT indexdef FROM pg_indexes WHERE schemaname = 'oap' "
                                              "AND tablename = 'app_records'")]
    for coll, field in STORE_RECORD_REFERENCES:
        assert any("'%s'" % field in d and "'%s'" % coll in d for d in defs), (coll, field)
    assert any("(app, collection, key)" in d for d in defs)


def test_a_team_with_drafts_pins_and_bookings_is_purged_in_one_request(client, world, pool):
    h = world.h("sys")
    tid = _id(client.post("/api/v2/teams", json={"name": "D3145 large"}, headers=h))
    other = _id(client.post("/api/v2/teams", json={"name": "D3145 other"}, headers=h))
    u = world.users["sys"]
    n = 3000
    with pool.tx() as tx:
        for kind, day, count in ((1, "20261206", n), (2, "20261207", n // 4)):
            tx.run("INSERT INTO oap.records (kind_id, id, elabid, team_id, owner_id, created_by, title) "
                   "SELECT :k, 4000000 + g, :d || '-' || lpad(g::text, 40, '0'), :t, :u, :u, 'D3145 ' || g "
                   "FROM generate_series(1, :n) g", k=kind, d=day, t=tid, u=u, n=count)
        tx.run("INSERT INTO oap.records (kind_id, id, elabid, team_id, owner_id, created_by, title) "
               "VALUES (2, 4900001, '20261208-' || lpad('1', 40, '0'), :t, :u, :u, 'D3145 kept item')", t=other, u=u)
        tx.run("INSERT INTO oap.drafts (user_id, rid, content) SELECT :u, rid, '{}' FROM oap.records WHERE team_id = :t",
               u=u, t=tid)
        tx.run("INSERT INTO oap.pins (user_id, rid) SELECT :u, rid FROM oap.records WHERE team_id = :t", u=u, t=tid)
        tx.run("INSERT INTO oap.events (team_id, resource_rid, start_at, end_at, user_id, experiment_rid) "
               "SELECT :t, i.rid, now() + make_interval(hours => i.g::int), now() + make_interval(hours => i.g::int, mins => 30), :u, e.rid "
               "FROM (SELECT rid, row_number() OVER (ORDER BY rid) g FROM oap.records WHERE team_id = :t AND kind_id = 2) i "
               "JOIN (SELECT rid, row_number() OVER (ORDER BY rid) g FROM oap.records WHERE team_id = :t AND kind_id = 1) e USING (g)",
               t=tid, u=u)
        kept = tx.val("SELECT rid FROM oap.records WHERE team_id = :t", t=other)
        first = tx.val("SELECT min(rid) FROM oap.records WHERE team_id = :t AND kind_id = 1", t=tid)
        tx.run("INSERT INTO oap.events (team_id, resource_rid, start_at, end_at, user_id, experiment_rid) "
               "VALUES (:t, :r, now(), now() + interval '1 hour', :u, :e)", t=other, r=kept, u=u, e=first)
    client.patch("/api/v2/config", json={"allow_purge": "1"}, headers=h)
    try:
        r = client.post("/api/v2/oap/teams/%d/purge" % tid, headers=h,
                        json={"kinds": ["entries", "items", "entries_templates", "items_types"], "confirm": "D3145 large"})
    finally:
        client.patch("/api/v2/config", json={"allow_purge": "0"}, headers=h)
    assert r.status_code == 200, r.text
    assert r.json() == {"removed": {"entries": n, "entries_templates": 0, "items": n // 4, "items_types": 0}}
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.records WHERE team_id = :t", t=tid) == 0
        assert tx.val("SELECT count(*) FROM oap.drafts d JOIN oap.records r ON r.rid = d.rid WHERE r.team_id = :t", t=tid) == 0
        assert tx.val("SELECT count(*) FROM oap.events WHERE team_id = :t", t=tid) == 0
        assert tx.val("SELECT experiment_rid FROM oap.events WHERE team_id = :t", t=other) is None
        assert tx.val("SELECT count(*) FROM oap.records WHERE rid = :r", r=kept) == 1
