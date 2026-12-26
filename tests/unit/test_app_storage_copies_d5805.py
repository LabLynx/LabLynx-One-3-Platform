# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server
"""Shared app storage (3.0.3, D.5805, specification R10, acceptance A9): everything that copies records copies the store.

A team with app records (made, changed, removed and restored through the API, so each has audit history) is carried by:

  1  the audit copy and its comparison: the app records' audit rows are in the chain the outside copy anchors; the
     comparison passes, every app record audit row is at or below the copied checkpoint, and an app record audit row
     changed by the database owner afterwards makes the comparison fail;
  2  a team export (oap/appstore/teamcopy.py): every record of the team with its audit history, imported into an empty
     team, counted and fingerprinted equal; a tampered export and an import into a team with records are refused;
  3  the Teams-to-Enterprise account export: the same export imported into a second, separate installation (its own
     scratch database, people matched by email), counted and fingerprinted equal, each record carrying its source
     history; a person missing there refuses the whole import with nothing changed;
  4  a backup and restore (the update's own backup:NAME and restore-clean): records and their audit rows changed after
     the backup come back exactly as they were, counted equal and with equal sums.

Scratch databases only; nothing here reaches a live installation."""
import hashlib
import os
import types

import pytest

from oap import cli, db
from oap import platform_step as P
from oap import update_set as U
from oap.appstore import store as S
from oap.appstore import teamcopy as T
from oap.audit import compare, copier, verify as V
from oap.audit import writer as audit
from oap.auth import apikeys
from oap.db import scratch
from oap.packages import record as R

APP, COLL, COLL2 = "copy-notes", "samples", "batches"
BASE = "/api/v2/apps/%s/collections/%s"


@pytest.fixture(scope="module")
def made(client, cfg, pool, world):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        R.make_acting_key(tx, audit.Actor(kind="system"), types.SimpleNamespace(user_id=world.users["sys"], team_id=world.teams["C"]),
                          pepper, {"app": APP, "scope": "site", "name": "copies test",
                                   "permissions": [S.permission(c, w) for c in (COLL, COLL2) for w in ("read", "write")]})
    a, b = world.teams["A"], world.teams["B"]
    ids = []
    for i in range(6):
        coll = COLL if i % 2 == 0 else COLL2
        who = "alice" if i % 3 else "bob"
        r = client.post((BASE % (APP, coll)) + "/records", params={"team": a}, headers=world.h(who),
                        json={"content": {"name": "S-%d" % i, "n": i, "note": "ünïcode %d" % i}, "key": "K-%d" % i})
        assert r.status_code == 201, r.text
        ids.append((coll, r.json()["id"]))
    coll, rid = ids[0]
    u = (BASE % (APP, coll)) + "/records/%d" % rid
    assert client.patch(u, params={"team": a}, headers=world.h("alice"), json={"content": {"name": "S-0", "n": 100}, "version": 1}).status_code == 200
    coll, rid = ids[1]
    u = (BASE % (APP, coll)) + "/records/%d" % rid
    assert client.delete(u, params={"team": a, "version": 1}, headers=world.h("alice")).status_code == 200
    coll, rid = ids[2]
    u = (BASE % (APP, coll)) + "/records/%d" % rid
    assert client.delete(u, params={"team": a, "version": 1}, headers=world.h("bob")).status_code == 200
    assert client.post(u + "/restore", params={"team": a}, headers=world.h("bob"), json={"version": 2}).status_code == 200
    # team B has its own, which no copy of team A may carry
    r = client.post((BASE % (APP, COLL)) + "/records", params={"team": b}, headers=world.h("bea"), json={"content": {"name": "B-1"}})
    assert r.status_code == 201
    return {"a": a, "b": b, "ids": [i for _, i in ids], "b_id": r.json()["id"]}


def _store_sums(params):
    """Counts and sums of the store and of its audit rows."""
    con = db.connect(params)
    try:
        rec = con.run("SELECT count(*), coalesce(string_agg(md5(x::text), ',' ORDER BY id), '') FROM oap.app_records x")[0]
        aud = con.run("SELECT count(*), coalesce(string_agg(encode(hash, 'hex'), ',' ORDER BY id), '') FROM oap.audit_events "
                      "WHERE kind_id = %d" % S.APP_RECORD_KIND)[0]
    finally:
        con.close()
    return {"records": rec[0], "records_sum": hashlib.sha256(rec[1].encode()).hexdigest(),
            "audit": aud[0], "audit_sum": hashlib.sha256(aud[1].encode()).hexdigest()}


# ------------------------------------------------------------------------------------------- 1 the audit copy
def test_1_the_audit_copy_and_its_comparison_carry_the_app_records_history(cfg, pool, made):
    with pool.tx(readonly=True) as tx:
        res = V.verify(tx)
    with pool.tx() as tx:
        V.checkpoint(tx, res)
    copier.copy_pending(pool, cfg.audit_copy_place)
    ans = compare.whole(pool, cfg.audit_copy_place)
    assert ans["checks"]["chain"] == "pass" and ans["checks"]["copies_match"] == "pass", ans
    with pool.tx(readonly=True) as tx:
        upto = tx.val("SELECT max(upto_id) FROM oap.audit_checkpoints")
        n_all = tx.val("SELECT count(*) FROM oap.audit_events WHERE kind_id = :k AND category LIKE 'app_record.%'", k=S.APP_RECORD_KIND)
        n_copied = tx.val("SELECT count(*) FROM oap.audit_events WHERE kind_id = :k AND category LIKE 'app_record.%' AND id <= :u",
                          k=S.APP_RECORD_KIND, u=upto)
        writes = tx.val("SELECT count(*) FROM oap.audit_events WHERE kind_id = :k AND category IN "
                        "('app_record.create', 'app_record.change', 'app_record.remove', 'app_record.restore') "
                        "AND record_id = ANY(CAST(:i AS int[]))", k=S.APP_RECORD_KIND, i=made["ids"])
    assert writes == 6 + 1 + 1 + 2                      # six made, one changed, one removed, one removed and restored
    assert n_all == n_copied and n_all >= writes          # every app record audit row is under the copied checkpoint
    # the database owner changing an app record's audit row is found by the comparison
    with pool.tx() as tx:
        tx.run("ALTER TABLE oap.audit_events DISABLE TRIGGER USER")
        tx.run("UPDATE oap.audit_events SET detail = jsonb_set(detail, '{version}', '99') WHERE id = (SELECT min(id) FROM "
               "oap.audit_events WHERE kind_id = :k AND category = 'app_record.change')", k=S.APP_RECORD_KIND)
        tx.run("ALTER TABLE oap.audit_events ENABLE TRIGGER USER")
    try:
        bad = compare.whole(pool, cfg.audit_copy_place)
        assert bad["result"] == "FAIL" and bad["checks"]["chain"] == "fail", bad
    finally:
        with pool.tx() as tx:
            tx.run("ALTER TABLE oap.audit_events DISABLE TRIGGER USER")
            tx.run("UPDATE oap.audit_events SET detail = jsonb_set(detail, '{version}', '2') WHERE id = (SELECT min(id) FROM "
                   "oap.audit_events WHERE kind_id = :k AND category = 'app_record.change')", k=S.APP_RECORD_KIND)
            tx.run("ALTER TABLE oap.audit_events ENABLE TRIGGER USER")
    assert compare.whole(pool, cfg.audit_copy_place)["checks"]["chain"] == "pass"


# ------------------------------------------------------------------------------------------- 2 a team export
def test_2_a_team_export_carries_every_record_with_its_history_counted_equal(pool, world, made):
    with pool.tx(readonly=True) as tx:
        bundle = T.team_bundle(tx, made["a"])
    got = {r["source_id"] for r in bundle["records"]}
    assert set(made["ids"]) <= got and made["b_id"] not in got
    assert bundle["count"] == len(bundle["records"]) == sum(bundle["counts"].values())
    by_id = {r["source_id"]: r for r in bundle["records"]}
    assert [h["category"] for h in by_id[made["ids"][0]]["history"]] == ["app_record.create", "app_record.change"]
    assert [h["category"] for h in by_id[made["ids"][2]]["history"]][-2:] == ["app_record.remove", "app_record.restore"]
    assert by_id[made["ids"][1]]["removed"] is True       # removed records travel, marked
    assert by_id[made["ids"][0]]["history"][1]["detail"]["changes"]["n"] == [0, 100]
    # into an empty team of this installation
    with pool.tx() as tx:
        team = tx.val("INSERT INTO oap.teams (name) VALUES ('Copy of A') RETURNING id")
    with pool.tx() as tx:
        ans = T.import_bundle(tx, audit.Actor(kind="system"), bundle, team)
    assert ans["count"] == bundle["count"] and ans["fingerprint"] == bundle["fingerprint"] and ans["counts"] == bundle["counts"]
    assert ans["history_rows"] == bundle["history_rows"] > 0
    with pool.tx(readonly=True) as tx:
        again = T.team_bundle(tx, team)
        imported = tx.all("SELECT detail FROM oap.audit_events WHERE category = 'app_record.import' AND team_id = :t", t=team)
    assert again["fingerprint"] == bundle["fingerprint"] and again["count"] == bundle["count"]
    assert len(imported) == bundle["count"]
    assert sum(len(r["detail"]["history"]) for r in imported) == bundle["history_rows"]
    # a second import into the same team, and a tampered export, are refused with nothing changed
    with pytest.raises(Exception, match="already has app records"):
        with pool.tx() as tx:
            T.import_bundle(tx, audit.Actor(kind="system"), bundle, team)
    tampered = dict(bundle, records=[dict(bundle["records"][0], content={"name": "changed"})] + bundle["records"][1:])
    with pool.tx() as tx:
        empty = tx.val("INSERT INTO oap.teams (name) VALUES ('Empty') RETURNING id")
    with pytest.raises(Exception, match="does not match"):
        with pool.tx() as tx:
            T.import_bundle(tx, audit.Actor(kind="system"), tampered, empty)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.app_records WHERE team_id = :t", t=empty) == 0


# ------------------------------------------------------------------------------- 3 Teams-to-Enterprise export
@pytest.fixture
def enterprise(base_params, tmp_path):
    """A second, separate installation: its own scratch database at the same migration level."""
    with scratch.scratch(base_params, suffix="ent_%d" % os.getpid()) as name:
        params = scratch.params_for(base_params, name)
        p = db.Pool(params, size=2)
        try:
            yield p
        finally:
            p.close()


def test_3_the_teams_to_enterprise_export_lands_counted_equal_in_another_installation(pool, world, made, enterprise):
    with pool.tx(readonly=True) as tx:
        bundle = T.team_bundle(tx, made["a"])
        people = tx.all("SELECT email, firstname, lastname FROM oap.users WHERE id = ANY(CAST(:i AS int[]))",
                        i=[world.users["alice"], world.users["bob"]])
    with enterprise.tx() as tx:
        team = tx.val("INSERT INTO oap.teams (name) VALUES ('Moved from Teams') RETURNING id")
    # first with one person not yet moved: refused, nothing changed
    with enterprise.tx() as tx:
        tx.run("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, :f, :l, true)", **{
            "e": people[0]["email"], "f": people[0]["firstname"], "l": people[0]["lastname"]})
    with pytest.raises(Exception, match="not in this installation"):
        with enterprise.tx() as tx:
            T.import_bundle(tx, audit.Actor(kind="system"), bundle, team)
    with enterprise.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.app_records") == 0
    with enterprise.tx() as tx:
        for person in people[1:]:
            tx.run("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, :f, :l, true)",
                   e=person["email"], f=person["firstname"], l=person["lastname"])
    with enterprise.tx() as tx:
        ans = T.import_bundle(tx, audit.Actor(kind="system"), bundle, team)
    assert ans["count"] == bundle["count"] and ans["fingerprint"] == bundle["fingerprint"]
    with enterprise.tx(readonly=True) as tx:
        moved = T.team_bundle(tx, team)
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'app_record.import'") == bundle["count"]
        hist = tx.val("SELECT sum(jsonb_array_length(detail->'history')) FROM oap.audit_events WHERE category = 'app_record.import'")
    assert moved["counts"] == bundle["counts"] and moved["fingerprint"] == bundle["fingerprint"]
    assert hist == bundle["history_rows"]
    # the people are this installation's own, matched by email
    src = {r["source_id"]: r["created_by"] for r in bundle["records"]}
    assert sorted(set(src.values())) == sorted(p["email"] for p in people)


# ------------------------------------------------------------------------------------------- 4 backup and restore
@pytest.fixture
def folders(tmp_path):
    shared, keep = tmp_path / "shared", tmp_path / "keep"
    shared.mkdir()
    keep.mkdir(mode=0o700)
    os.chmod(keep, 0o700)
    return str(shared), str(keep)


def test_4_a_backup_and_restore_bring_back_the_app_records_and_their_history(client, cfg, pool, world, made, folders):
    shared, keep = folders
    params = cfg.db_params()
    before = _store_sums(params)
    assert before["records"] >= 7 and before["audit"] >= 10
    P.backup(params, keep, "store.db", shared)
    # after the backup: one record added, one changed, one removed, each with its audit rows
    a = made["a"]
    r = client.post((BASE % (APP, COLL)) + "/records", params={"team": a}, headers=world.h("alice"), json={"content": {"name": "after"}})
    assert r.status_code == 201
    u = (BASE % (APP, COLL)) + "/records/%d" % made["ids"][4]
    v = client.get(u, params={"team": a}, headers=world.h("alice")).json()["version"]
    assert client.patch(u, params={"team": a}, headers=world.h("alice"), json={"content": {"name": "x"}, "version": v}).status_code == 200
    after = _store_sums(params)
    assert after["records"] == before["records"] + 1 and after["audit"] > before["audit"]
    assert after["records_sum"] != before["records_sum"]
    pool.close()                                   # the restore drops and puts back the schema
    U.restore_clean(params, keep, "store.db", shared)
    assert _store_sums(params) == before


def test_5_the_server_commands_export_and_import_a_team(cfg, base_params, world, made, enterprise, tmp_path, capsys):
    """oap app-records-export / app-records-import: the commands an administrator runs for a team export and a move."""
    out = str(tmp_path / "team-a.json")
    assert cli.app_records_command(cfg, types.SimpleNamespace(cmd="app-records-export", team=made["a"], out=out)) == 0
    exported = __import__("json").loads(capsys.readouterr().out)
    assert os.stat(out).st_mode & 0o077 == 0 and exported["count"] >= 6
    con = db.connect(cfg.db_params())
    try:
        emails = [r[0] for r in con.run("SELECT email FROM oap.users WHERE id IN (%d, %d)" % (world.users["alice"], world.users["bob"]))]
    finally:
        con.close()
    with enterprise.tx() as tx:
        team = tx.val("INSERT INTO oap.teams (name) VALUES ('By command') RETURNING id")
        for e in emails:
            tx.run("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, 'x', 'y', true)", e=e)
    ent = types.SimpleNamespace(db_params=lambda: enterprise.params)
    assert cli.app_records_command(ent, types.SimpleNamespace(cmd="app-records-import", team=team, infile=out)) == 0
    imported = __import__("json").loads(capsys.readouterr().out)
    assert imported["count"] == exported["count"] and imported["fingerprint"] == exported["fingerprint"]
    # a second import into the same team is refused, and says so
    assert cli.app_records_command(ent, types.SimpleNamespace(cmd="app-records-import", team=team, infile=out)) == 1
    assert "refused" in capsys.readouterr().out
