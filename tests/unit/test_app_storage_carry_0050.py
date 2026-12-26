# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server
"""Migration 0050 carries the fourteen app tables into app storage (3.0.3, D.5805; specification R8, acceptance A7).

A scratch database is migrated to 0049 (the Teams-launch level), and every one of the fourteen tables (LabPortal's
labportal_requests, labportal_messages, lab_staff; the core app's resource_booking, events, storage_units, record_containers,
compounds, record_compounds, procurement_requests, todo_items, favorite_tags, pins, request_actions) is given rows,
including empty, null, JSON, decimal, time and fixed-width values. Then 0050 runs:

  * every table's rows, read whole before, are read back identical after (same columns, same values, same count), now
    served by the same-named view over oap.app_records, and the store holds exactly that many records of each collection;
  * each carried table left one app_storage.carried audit row with its row count and fingerprint;
  * each carried record has its own first audit entry (app_record.carried, the store's record kind, its new number)
    naming its old table, its old key and the md5 of its old row, one for every row the old table had, and the audit
    chain still verifies (plan line 11.2e);
  * the old tables are gone (each name is now a view) and new rows written through a view land in the store with new ids;
  * a planted fault, a carried value changed or a row lost on the way in, stops the upgrade: the database stays at 0049
    with every old table and every row as it was.
Each test makes and drops its own scratch database."""
import os
import shutil

import pytest

from oap import db
from oap.audit import verify as audit_verify
from oap.db import migrate, scratch

TABLES = ("labportal_requests", "labportal_messages", "lab_staff", "resource_booking", "events", "storage_units",
          "record_containers", "compounds", "record_compounds", "procurement_requests", "todo_items", "favorite_tags",
          "pins", "request_actions")
APPS = {"labportal_requests": "labportal", "labportal_messages": "labportal", "lab_staff": "labportal"}


def _at(tmp_path, upto):
    d = tmp_path / ("at_%04d" % upto)
    shutil.copytree(migrate.MIGRATIONS_DIR, d)
    for f in migrate.files():
        if f["version"] > upto:
            os.remove(d / os.path.basename(f["path"]))
    return d


def _seed(con):
    """Rows in every one of the fourteen tables, as a site in use has them."""
    run = con.run
    u1 = run("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) VALUES ('owner@example.org', 'Lab', "
             "'Owner', true, true) RETURNING id")[0][0]
    u2 = run("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES ('client@example.org', 'Client', 'Person', "
             "true) RETURNING id")[0][0]
    t1 = run("INSERT INTO oap.teams (name) VALUES ('Carry lab team') RETURNING id")[0][0]
    t2 = run("INSERT INTO oap.teams (name) VALUES ('Carry client team') RETURNING id")[0][0]
    for u, t in ((u1, t1), (u1, t2), (u2, t2)):
        run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, true)", u=u, t=t)
    run("INSERT INTO oap.records (kind_id, id, elabid, team_id, owner_id, created_by, title) "
        "SELECT CASE WHEN g % 2 = 0 THEN 2 ELSE 1 END, 7000 + g, '20261225-' || lpad(g::text, 40, '0'), "
        "CASE WHEN g <= 10 THEN CAST(:t1 AS integer) ELSE CAST(:t2 AS integer) END, :u, :u, 'Carry ' || g FROM generate_series(1, 20) g", t1=t1, t2=t2, u=u1)
    items = [r[0] for r in run("SELECT rid FROM oap.records WHERE kind_id = 2 ORDER BY rid")]
    entries = [r[0] for r in run("SELECT rid FROM oap.records WHERE kind_id = 1 ORDER BY rid")]
    lab = run("INSERT INTO oap.labs (owner_id, name, web_name) VALUES (:u, 'Carry Lab', 'carry-lab') RETURNING id", u=u1)[0][0]
    run("INSERT INTO oap.lab_staff (lab_id, user_id) VALUES (:l, :u1), (:l, :u2)", l=lab, u1=u1, u2=u2)
    for n in range(1, 6):
        req = run("INSERT INTO oap.labportal_requests (lab_id, team_id, rid, title, order_type, form, status, created_by, due_on, "
                  "results) VALUES (:l, :t, :r, :ti, 'general', CAST(:f AS jsonb), :s, :u, CASE WHEN CAST(:n AS integer) % 2 = 0 THEN DATE "
                  "'2027-01-15' END, CASE WHEN CAST(:n AS integer) = 3 THEN CAST('[{\"name\": \"pH\", \"value\": \"7.1\"}]' AS jsonb) END) "
                  "RETURNING id", l=lab, t=t2, r=entries[n], ti="Request %d µg" % n,
                  f='{"sample": "S-%d", "nested": {"a": [1, 2.50, null]}}' % n,
                  s=("submitted", "in_progress", "completed", "cancelled", "awaiting_client")[n - 1], u=u2, n=n)[0][0]
        for m in range(n):
            run("INSERT INTO oap.labportal_messages (request_id, author_id, from_staff, body) VALUES (:r, :a, :s, :b)",
                r=req, a=u1 if m % 2 else u2, s=bool(m % 2), b="Message %d on %d" % (m, req))
    for rid in items:
        run("INSERT INTO oap.resource_booking (rid, is_bookable, book_max_minutes, booking_hourly_rate_notax, booking_window_days) "
            "VALUES (:r, true, 90, 12.50, 7)", r=rid)
    for i, rid in enumerate(items):
        run("INSERT INTO oap.events (team_id, resource_rid, start_at, end_at, title, user_id, experiment_rid) "
            "VALUES ((SELECT team_id FROM oap.records WHERE rid = :r), :r, TIMESTAMPTZ '2026-12-26 09:00:00.123456+00' + "
            "make_interval(hours => CAST(:i AS integer)), TIMESTAMPTZ '2026-12-26 10:30:00+00' + make_interval(hours => CAST(:i AS integer)), "
            "CASE WHEN CAST(:i AS integer) % 2 = 0 THEN 'Booking ' || CAST(:i AS text) END, :u, :e)", r=rid, i=i, u=u1, e=entries[i] if i % 3 else None)
    top = run("INSERT INTO oap.storage_units (name) VALUES ('Freezer A') RETURNING id")[0][0]
    shelf = run("INSERT INTO oap.storage_units (name, parent_id) VALUES ('Shelf 1', :p) RETURNING id", p=top)[0][0]
    for i, rid in enumerate(items[:6]):
        run("INSERT INTO oap.record_containers (rid, storage_unit_id, qty_stored, qty_unit) VALUES (:r, :s, :q, :u)",
            r=rid, s=shelf if i % 2 else top, q=1.25 * i, u="mL" if i % 2 else "•")
    comps = []
    for i in range(4):
        comps.append(run("INSERT INTO oap.compounds (team_id, user_id, name, molecular_weight, cas_number, inchi_key, "
                         "identifiers, hazards, created_by, modified_by) VALUES (:t, :u, :n, :w, :c, :k, CAST(:ids AS jsonb), "
                         "CAST(:hz AS jsonb), :u, :u) RETURNING id", t=t1, u=u1, n="Compound %d" % i, w=18.02 + i,
                         c="7732-18-%d" % i if i else None, k=("A" * 14 + "-" + "B" * 10 + "-N") if i % 2 else None,
                         ids='{"chebi_id": "CHEBI:%d"}' % i, hz='{"is_corrosive": %s}' % ("true" if i else "false"))[0][0])
    for i, rid in enumerate(entries[:4]):
        run("INSERT INTO oap.record_compounds (rid, compound_id) VALUES (:r, :c)", r=rid, c=comps[i])
    for i, rid in enumerate(items[:3]):
        run("INSERT INTO oap.procurement_requests (team_id, requester_id, rid, qty_ordered, body, quote, state) "
            "VALUES ((SELECT team_id FROM oap.records WHERE rid = :r), :u, :r, :q, :b, :qu, :s)",
            r=rid, u=u2, q=i + 1, b="Order %d" % i if i else None, qu=100 * i if i else None, s=10 + 10 * i)
    for i in range(5):
        run("INSERT INTO oap.todo_items (user_id, body, ordering) VALUES (:u, :b, :o)", u=u1 if i < 3 else u2,
            b="To do %d" % i, o=i if i % 2 else None)
    tags = [run("INSERT INTO oap.tags (team_id, tag) VALUES (:t, :g) RETURNING id", t=t1, g="carry-%d" % i)[0][0]
            for i in range(3)]
    for tg in tags:
        run("INSERT INTO oap.favorite_tags (user_id, tag_id) VALUES (:u, :t)", u=u1, t=tg)
    for rid in entries[:5] + items[:2]:
        run("INSERT INTO oap.pins (user_id, rid) VALUES (:u, :r)", u=u1, r=rid)
    for i, rid in enumerate(entries[:4]):
        run("INSERT INTO oap.request_actions (rid, requester_id, target_user_id, action, state, done_at) "
            "VALUES (:r, :a, :b, :x, :s, CAST(:d AS timestamptz))",
            r=rid, a=u1, b=u2, x=(10, 20, 40, 50)[i], s=(1, 2, 3, 1)[i], d="2026-12-25 16:52:00+00" if i == 1 else None)


def _whole(con, table):
    cols = [r[0] for r in con.run("SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('oap.%s') AND attnum > 0 "
                                  "AND NOT attisdropped ORDER BY attnum" % table)]
    rows = con.run("SELECT * FROM oap.%s" % table)
    return cols, sorted((tuple(r) for r in rows), key=repr)


def _counts(con):
    return {t: con.run("SELECT count(*) FROM oap.%s" % t)[0][0] for t in TABLES}


@pytest.fixture
def at_0049(base_params, tmp_path):
    with scratch.scratch(base_params, suffix="c0050_%d" % os.getpid(), migrated=False) as name:
        p = scratch.params_for(base_params, name)
        migrate.migrate(p, str(_at(tmp_path, 49)), log=lambda *_: None)
        con = db.connect(p)
        try:
            con.run("BEGIN")
            _seed(con)
            con.run("COMMIT")
            before = {t: _whole(con, t) for t in TABLES}
            md5s = {t: sorted(r[0] for r in con.run("SELECT md5(to_jsonb(x)::text) FROM oap.%s x" % t)) for t in TABLES}
        finally:
            con.close()
        yield p, before, md5s


def test_the_fourteen_tables_are_carried_and_counted_equal(at_0049):
    p, before, _md5s = at_0049
    assert all(len(rows) > 0 for _cols, rows in before.values()), {t: len(r) for t, (_c, r) in before.items()}
    applied = migrate.migrate(p, log=lambda *_: None)
    assert 50 in applied
    con = db.connect(p)
    try:
        for t in TABLES:
            assert con.run("SELECT relkind FROM pg_class WHERE oid = to_regclass('oap.%s')" % t)[0][0] == "v", t
            after = _whole(con, t)
            assert after[0] == before[t][0], (t, "columns")
            assert len(after[1]) == len(before[t][1]), (t, "count")
            assert after[1] == before[t][1], (t, "values")
            app = APPS.get(t, "lablynx-one")
            assert con.run("SELECT count(*) FROM oap.app_records WHERE app = :a AND collection = :c", a=app, c=t)[0][0] == \
                len(before[t][1]), t
        carried = {r[0]: r[1] for r in con.run(
            "SELECT detail->>'collection', (detail->>'rows')::int FROM oap.audit_events WHERE category = 'app_storage.carried'")}
        assert carried == {t: len(before[t][1]) for t in TABLES}
        print("carried, rows before = rows after:", {t: len(before[t][1]) for t in TABLES})
        # the views write into the store: a new to-do item gets an id past every carried one, a removal keeps the record
        top = con.run("SELECT max(id) FROM oap.todo_items")[0][0]
        user = con.run("SELECT min(user_id) FROM oap.todo_items")[0][0]
        new = con.run("INSERT INTO oap.todo_items (user_id, body) VALUES (:u, 'after the upgrade') RETURNING id", u=user)[0][0]
        assert new > top
        assert con.run("SELECT scope, key FROM oap.app_records WHERE collection = 'todo_items' AND key = :k",
                       k=str(new))[0] == ["user", str(new)]
        con.run("DELETE FROM oap.todo_items WHERE id = :i", i=new)
        assert con.row_count == 1
        assert con.run("SELECT count(*) FROM oap.todo_items WHERE id = :i", i=new)[0][0] == 0
        assert con.run("SELECT removed FROM oap.app_records WHERE collection = 'todo_items' AND key = :k", k=str(new))[0][0]
        # a removed record takes its bookings and pins with it, as the old references did
        rid = con.run("SELECT resource_rid FROM oap.events ORDER BY id LIMIT 1")[0][0]
        con.run("DELETE FROM oap.records WHERE rid = :r", r=rid)
        assert con.run("SELECT count(*) FROM oap.events WHERE resource_rid = :r", r=rid)[0][0] == 0
        assert con.run("SELECT count(*) FROM oap.resource_booking WHERE rid = :r", r=rid)[0][0] == 0
        assert con.run("SELECT count(*) FROM oap.pins WHERE rid = :r", r=rid)[0][0] == 0
    finally:
        con.close()
    assert migrate.migrate(p, log=lambda *_: None) == []          # a second run changes nothing


PLANTS = {
    "a carried value changed": "UPDATE oap.app_records SET content = jsonb_set(content, '{body}', '\"changed\"') "
                               "WHERE collection = 'todo_items' AND id = (SELECT min(id) FROM oap.app_records "
                               "WHERE collection = 'todo_items');",
    "a row lost on the way in": "UPDATE oap.app_records SET removed = true WHERE collection = 'pins' AND id = "
                                "(SELECT min(id) FROM oap.app_records WHERE collection = 'pins');",
}


@pytest.mark.parametrize("fault", sorted(PLANTS))
def test_a_planted_mismatch_stops_the_upgrade_with_nothing_changed(at_0049, tmp_path, fault):
    p, before, _md5s = at_0049
    planted = tmp_path / "planted"
    shutil.copytree(migrate.MIGRATIONS_DIR, planted)
    path = planted / "0050_app_records.sql"
    sql = path.read_text(encoding="utf-8")
    marker = "        -- The view: the old table's columns, in order, with their types, read from the record's content.\n"
    assert sql.count(marker) == 1
    path.write_text(sql.replace(marker, "        " + PLANTS[fault] + "\n" + marker), encoding="utf-8")
    with pytest.raises(Exception) as caught:
        migrate.migrate(p, str(planted), log=lambda *_: None)
    assert "carry-over stopped and nothing was changed" in str(caught.value)
    con = db.connect(p)
    try:
        assert con.run("SELECT max(version) FROM oap.schema_migrations")[0][0] == 49
        assert con.run("SELECT to_regclass('oap.app_records')")[0][0] is None
        for t in TABLES:
            assert con.run("SELECT relkind FROM pg_class WHERE oid = to_regclass('oap.%s')" % t)[0][0] == "r", t
            assert _whole(con, t) == before[t], t
    finally:
        con.close()


def test_each_carried_record_has_its_own_first_audit_entry(at_0049):
    """Plan line 11.2e: every carried record's history starts with an entry pointing back to its old table and row."""
    p, before, md5s = at_0049
    migrate.migrate(p, log=lambda *_: None)
    con = db.connect(p)
    try:
        total = 0
        for t in TABLES:
            app = APPS.get(t, "lablynx-one")
            recs = con.run("SELECT id, team_id, key, md5(content::text) FROM oap.app_records WHERE app = :a AND collection = :c "
                           "ORDER BY id", a=app, c=t)
            entries = con.run(
                "SELECT record_id, team_id, kind_id, target, detail->>'from_table', detail->>'from_key', "
                "detail->>'from_row_md5', (detail->>'record')::bigint, detail->>'app', detail->>'collection', actor_kind "
                "FROM oap.audit_events WHERE category = 'app_record.carried' AND detail->>'collection' = :c ORDER BY id", c=t)
            assert len(entries) == len(recs) == len(before[t][1]), (t, len(entries), len(recs))
            by_rec = {e[0]: e for e in entries}
            assert len(by_rec) == len(entries), (t, "one entry per record")
            for rid, team, key, h in recs:
                e = by_rec[rid]
                assert e[1:] == [team, 90, "app_record", "oap." + t, key, h, rid, app, t, "migration"], (t, rid, e)
            # the old rows, hashed before the upgrade, are exactly the rows the entries point back to
            assert sorted(e[6] for e in entries) == md5s[t], t
            # and each entry is the first of the record's history (kind 90, its number)
            firsts = con.run("SELECT DISTINCT ON (record_id) record_id, category FROM oap.audit_events WHERE kind_id = 90 "
                             "AND record_id = ANY(CAST(:i AS int[])) ORDER BY record_id, id", i=[r[0] for r in recs])
            assert all(f[1] == "app_record.carried" for f in firsts) and len(firsts) == len(recs), t
            total += len(entries)
        print("carried records, each with its own first audit entry:", total)
        assert audit_verify.verify(db.Tx(con))["ok"]
    finally:
        con.close()
