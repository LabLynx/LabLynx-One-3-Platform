# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The one safe update procedure, end to end and offline (release item 5.6; #111 R11, R12, R13, R14, R26, R45, R67 (2),
(4), (5), R68 (1) to (12); #103 R44, R90 (e); change C24).

Two versions of the Platform are made from this tree (tests/unit/stack_update_world.py): 1.0.0 as it is, and 1.0.1-test
with a data change (migration 0044 adds a table, a column and rows). They run for real: the API under uvicorn answering
/readyz, the worker, and a small application with its own data folder, on a scratch database of the run's private
PostgreSQL cluster and scratch folders. The procedure is host/oap_host/stack_update.py, the same code the Swarm driver
runs; only the acts on services and volumes are the stand-in's.

The tests run in order on one installation, as an installation lives: every refusal first (nothing changes), then three
planted failures that must each be undone exactly (the database sums at the backup moment equal the sums after the
restore, table by table and the schema; the file store and the application's data folder are byte-for-byte what they
were), a restart in the middle of a change, a restore that fails and stays closed until it can be finished, then the
update that works, then an application's update that fails and is undone, and the one that works. Every step is in the
update's journal and every outcome in the lasting record.

Set OAP_UPDATE_PROOF_DIR to keep the journals, records and checksums of the run."""
import hashlib
import json
import os
import shutil

import pytest

from oap import db
from oap import platform_step as S
from oap import update_set as U
from oap.db import scratch
import stack_update_world as W
from oap_host import stack_update as SU

pytestmark = pytest.mark.skipif(shutil.which("psql", path="/usr/lib/postgresql/18/bin:" + os.environ.get("PATH", "")) is None,
                                reason="the clean restore needs psql")


@pytest.fixture(scope="module")
def world(base_params, tmp_path_factory):
    with scratch.scratch(base_params, suffix="su_%d" % os.getpid()) as name:
        params = scratch.params_for(base_params, name)
        sock = os.path.dirname(params["unix_sock"])
        url = "postgresql://%s@/%s?host=%s" % (params["user"], name, sock)
        w = W.World(str(tmp_path_factory.mktemp("stackupd")), params, url)
        w.settings()
        w.v100 = w.make_version("1.0.0")
        w.v101 = w.make_version("1.0.1-test", [("0044_update_test.sql", W.MIGRATION_0044)])
        w.v101_bad = w.make_version("1.0.1-test", [("0044_update_test.sql", W.MIGRATION_0044)], planted_start=True, readyz_fails=True)
        w.v101_badmig = w.make_version("1.0.1-badmig", [("0044_update_test.sql", W.MIGRATION_0044),
                                                         ("0045_planted_failure.sql", W.MIGRATION_0045_FAILS)])
        w.notes1, w.notes2, w.notes2_bad = w.make_app("1.0.0"), w.make_app("2.0.0"), w.make_app("2.0.0", fail=True)
        assert w.cli(w.v100, "init-pepper").returncode == 0
        r = w.cli(w.v100, "migrate")
        assert r.returncode == 0, r.stdout + r.stderr
        seed(w)
        d = W.LocalDriver(w)
        for svc, img in (("api", w.v100), ("worker", w.v100), ("notes", w.notes1)):
            assert d.start(svc, img), open(os.path.join(w.base, "run", svc + ".log")).read()
        assert d.health("api")[0], open(os.path.join(w.base, "run", "api.log")).read()[-2000:]
        try:
            yield w
        finally:
            w.stop_all()
            keep_proof(w)


def seed(w):
    con = db.connect(w.params)
    try:
        for n in ("Chemistry", "Microbiology", "Stability"):
            con.run("INSERT INTO oap.teams (name) VALUES (:n)", n=n)
        con.run("SELECT oap.audit_append(CAST('{\"actor_kind\": \"system\", \"category\": \"test.seed\"}' AS jsonb))")
    finally:
        con.close()
    files = os.path.join(w.base, "files")
    for i in range(5):
        data = ("blob %d " % i).encode() * (500 * (i + 1))
        h = hashlib.sha256(data).hexdigest()
        os.makedirs(os.path.join(files, h[:2], h[2:4]), exist_ok=True)
        with open(os.path.join(files, h[:2], h[2:4], h), "wb") as fh:
            fh.write(data)
    with open(os.path.join(w.base, "apps-data", "notes", "notes.txt"), "w") as fh:
        fh.write("first note\nsecond note\n")


PROOF = []


def keep_proof(w):
    out = os.environ.get("OAP_UPDATE_PROOF_DIR")
    if not out:
        return
    os.makedirs(out, exist_ok=True)
    shutil.copytree(os.path.join(w.base, "state"), os.path.join(out, "state"), dirs_exist_ok=True)
    with open(os.path.join(out, "checksums.json"), "w") as fh:
        json.dump(PROOF, fh, indent=1)


def plan(w, uid, to_api, to_notes=None, version="1.0.1-test", frm=None, **extra):
    d = W.LocalDriver(w)
    now = frm or d.running()
    to = dict(now, api=to_api, worker=to_api)
    if to_notes:
        to["notes"] = to_notes
    p = {"update_id": uid, "approved_by": "John Jones (test)", "downtime_notice": "LabLynx.One is being updated. "
         "It will be back within 30 minutes.", "starting_versions": ["1.0.0"],
         "from": {"version": extra.pop("from_version", "1.0.0"), "images": now},
         "to": {"version": version, "images": to}, "folders": ["notes"]}
    p.update(extra)
    return p


def snapshot(w):
    """What must come back exactly: every table's rows and the schema, the file store, the application's data."""
    return {"db": U.db_sums(w.params), "files": W.tree_digest(os.path.join(w.base, "files")),
            "notes": W.tree_digest(os.path.join(w.base, "apps-data", "notes"))}


def journal(w, uid):
    with open(os.path.join(w.base, "state", "updates", uid, "journal.jsonl")) as fh:
        return [json.loads(x) for x in fh]


def records(w):
    with open(os.path.join(w.base, "state", "records.jsonl")) as fh:
        return [json.loads(x) for x in fh]


# What the running platform changes by itself while an update is refused (its worker's schedule, jobs and the write
# lock's clock); nothing an update step writes.
RUNNING = {"job_schedules", "jobs", "write_lock"}


def audit_entries(w, uid, result=None):
    """The update's entries in the platform's own audit log (R14, R68 (12)), oldest first."""
    con = db.connect(w.params)
    try:
        rows = con.run("SELECT category, detail FROM oap.audit_events WHERE category IN ('package.update', "
                       "'package.rollback') AND detail->>'update_id' = :u ORDER BY id", u=uid)
    finally:
        con.close()
    out = [dict(json.loads(d) if isinstance(d, str) else d, category=c) for c, d in rows]
    return [r for r in out if result is None or r["result"] == result]


def table_diff(a, b):
    return sorted(t for t in set(a["tables"]) | set(b["tables"]) if a["tables"].get(t) != b["tables"].get(t))


def assert_open_on(w, api, notes):
    d = W.LocalDriver(w)
    now = d.running()
    assert now["api"] == api and now["worker"] == api and now["notes"] == notes
    assert d.health("api")[0] and d.health("notes")[0]
    assert not os.path.exists(os.path.join(w.base, "routes", "maintenance.html"))
    assert U.read_only_state(w.params) is False
    con = db.connect(w.params)
    try:
        assert con.run("SELECT count(*) FROM oap.site_config WHERE name = :n", n=S.UPDATE_HOLD)[0][0] == 0
    finally:
        con.close()


def undone_exactly(w, uid, before, why_word, driver):
    """The update was undone exactly. Taken independently with everything stopped, just before the earlier version
    starts again: every table's rows and the whole schema equal the backup set's moment, and the file store and the
    application's data folder are byte for byte the set's, which are what they were before the update began."""
    st = json.load(open(os.path.join(w.base, "state", "updates", uid, "state.json")))
    s = st["set"]
    rows = journal(w, uid)
    assert [r for r in rows if r["step"] == "rb:restore:db" and r["event"] == "done"], rows
    restored = driver.snapshots[-1]
    assert restored["db"] == s["db_sums"], table_diff(restored["db"], s["db_sums"])
    assert restored["files"] == s["parts"]["files"]["tree_sha256"] == before["files"]
    assert restored["notes"] == s["parts"]["notes"]["tree_sha256"] == before["notes"]
    assert s["db_sums"]["schema"] == before["db"]["schema"] == snapshot(w)["db"]["schema"]
    rec = records(w)[-1]
    assert rec["update_id"] == uid and rec["result"] == "rolled_back" and why_word in rec["reason"]
    PROOF.append({"update": uid, "result": "rolled_back", "reason": rec["reason"],
                  "before_update": {"files": before["files"], "notes": before["notes"], "schema": before["db"]["schema"]},
                  "backup_set": {"db_sums": s["db_sums"], "files": s["parts"]["files"]["tree_sha256"],
                                 "notes": s["parts"]["notes"]["tree_sha256"],
                                 "parts_sha256": {k: v["sha256"] for k, v in s["parts"].items()}},
                  "after_restore": restored, "db_identical": restored["db"] == s["db_sums"]})


# ------------------------------------------------------------------------------------------------- refusals
@pytest.mark.parametrize("change, word", [
    (lambda p: p.update(from_version_override="0.3.1"), "not a supported starting version"),
    (lambda p: p["from"]["images"].update(api="local/oap-api@sha256:" + "0" * 64), "not the starting state"),
    (lambda p: p["to"]["images"].update(api="local/oap-api:latest"), "not named by digest"),
    (lambda p: p.update(approved_by=""), "no approval"),
    (lambda p: p.update(downtime_notice=""), "planned downtime"),
    (lambda p: p["to"].update(version="0.9.0"), "does not come after"),
    (lambda p: (p["from"]["images"].update(host="local/host@sha256:" + "4" * 64),
                p["to"]["images"].update(host="local/host@sha256:" + "5" * 64)), "Host is updated first"),
])
def test_an_update_that_cannot_be_checked_is_refused_and_nothing_changes(world, change, word):
    before = snapshot(world)
    p = plan(world, "refused-1", world.v101)
    change(p)
    if p.pop("from_version_override", None):
        p["from"]["version"] = "0.3.1"
    u = SU.Update(W.LocalDriver(world), os.path.join(world.base, "state"), log=lambda *_: None)
    assert u.run(p) == 2
    rec = records(world)[-1]
    assert rec["result"] == "refused" and any(word in r for r in rec["reasons"]), rec
    # nothing changed but the refusal's own entry in the audit log (R67 (5), R14), sent once
    after = snapshot(world)
    assert "audit_events" in table_diff(after["db"], before["db"])
    assert set(table_diff(after["db"], before["db"])) <= {"audit_events"} | RUNNING
    assert {k: v for k, v in after.items() if k != "db"} == {k: v for k, v in before.items() if k != "db"}
    assert after["db"]["schema"] == before["db"]["schema"]
    entries = audit_entries(world, "refused-1", "refused")
    assert entries and entries[-1]["reasons"] == rec["reasons"] and entries[-1]["app"] == "lablynx-oap"
    assert not os.listdir(os.path.join(world.base, "state", "outbox"))
    assert_open_on(world, world.v100, world.notes1)
    assert not os.path.exists(os.path.join(world.base, "state", "updates", "refused-1"))


# ------------------------------------------------------------------------------------------- planted failures
def test_a_new_version_that_fails_its_health_check_is_undone_exactly(world):
    """1.0.1-bad applies 0044 (a table, a column, rows), then at its start adds a file to the store, deletes a blob and
    overwrites another, and never becomes ready."""
    before = snapshot(world)
    d = W.LocalDriver(world)
    u = SU.Update(d, os.path.join(world.base, "state"), log=lambda *_: None)
    assert u.run(plan(world, "u-bad-health", world.v101_bad)) == 1
    undone_exactly(world, "u-bad-health", before, "health check", d)
    steps = [(r["step"], r["event"]) for r in journal(world, "u-bad-health")]
    for s in ("read_only_was", "read_only_on", "maintenance_on", "stop:worker", "stop:api", "closed", "backup:db",
              "db_sums", "backup:files", "backup:notes", "set_complete", "migrate", "start:api"):
        assert (s, "done") in steps, s
    assert ("check:health:api", "failed") in steps
    assert not os.path.exists(os.path.join(world.base, "files", "added-by-bad-version"))
    con = db.connect(world.params)
    try:
        assert con.run("SELECT to_regclass('oap.update_test_marker')")[0][0] is None
    finally:
        con.close()
    assert_open_on(world, world.v100, world.notes1)


def test_a_data_change_that_fails_part_way_is_undone_exactly(world):
    before = snapshot(world)
    d = W.LocalDriver(world)
    u = SU.Update(d, os.path.join(world.base, "state"), log=lambda *_: None)
    assert u.run(plan(world, "u-bad-migration", world.v101_badmig, version="1.0.1-badmig")) == 1
    undone_exactly(world, "u-bad-migration", before, "data change", d)
    assert_open_on(world, world.v100, world.notes1)


def test_a_restart_in_the_middle_of_the_change_is_undone_on_resume(world):
    before = snapshot(world)
    state = os.path.join(world.base, "state")
    u = SU.Update(W.LocalDriver(world, crash_after=("start", "api")), state, log=lambda *_: None)
    with pytest.raises(KeyboardInterrupt):
        u.run(plan(world, "u-crash", world.v101))
    # the host restarts: the update is open, half changed, and still closed
    assert open(os.path.join(state, "open")).read() == "u-crash"
    assert os.path.exists(os.path.join(world.base, "routes", "maintenance.html"))
    assert U.read_only_state(world.params) is True
    d = W.LocalDriver(world)
    assert SU.Update(d, state, log=lambda *_: None).resume() == 1
    undone_exactly(world, "u-crash", before, "restart", d)
    assert_open_on(world, world.v100, world.notes1)


def test_a_restore_that_fails_keeps_everything_closed_until_it_can_finish(world):
    before = snapshot(world)
    state = os.path.join(world.base, "state")
    d = W.LocalDriver(world, fail_restore=True)
    u = SU.Update(d, state, log=lambda *_: None)
    assert u.run(plan(world, "u-restore-fails", world.v101_bad)) == 3
    # R68 (9): writes, the worker and the application stay stopped, the maintenance page stays, an alert is raised
    assert d.alerts and "could not be undone" in d.alerts[0]
    assert d.running() == {}
    assert os.path.exists(os.path.join(world.base, "routes", "maintenance.html"))
    assert U.read_only_state(world.params) is True
    assert SU.Update(None, state).status()["stuck"]
    assert SU.Update(W.LocalDriver(world), state, log=lambda *_: None).run(plan(world, "u-other", world.v101)) == 2
    assert "is not finished" in " ".join(records(world)[-1]["reasons"])
    # the cause is fixed; a person at the server resumes, and the restore finishes from the same set
    d = W.LocalDriver(world)
    assert SU.Update(d, state, log=lambda *_: None).resume() == 1
    undone_exactly(world, "u-restore-fails", before, "health check", d)
    assert_open_on(world, world.v100, world.notes1)


def test_an_update_id_is_used_once(world):
    u = SU.Update(W.LocalDriver(world), os.path.join(world.base, "state"), log=lambda *_: None)
    assert u.run(plan(world, "u-bad-health", world.v101)) == 2
    assert "already run" in " ".join(records(world)[-1]["reasons"])


# ----------------------------------------------------------------------------------------------- the update
@pytest.mark.parametrize("read_only_before", [True])
def test_the_update_goes_forward_and_read_only_is_as_it_was(world, read_only_before):
    S.read_only(world.params, read_only_before)
    before = snapshot(world)
    state = os.path.join(world.base, "state")
    u = SU.Update(W.LocalDriver(world), state, log=lambda *_: None)
    p = plan(world, "u-1.0.1", world.v101, count_changes={})
    assert u.run(p) == 0, journal(world, "u-1.0.1")[-3:]
    d = W.LocalDriver(world)
    assert d.running() == p["to"]["images"]
    assert d.health("api")[0]
    assert U.read_only_state(world.params) is read_only_before       # an installation read-only before stays so
    con = db.connect(world.params)
    try:
        assert con.run("SELECT note FROM oap.update_test_marker")[0][0] == "added by 1.0.1-test"
        assert con.run("SELECT max(version) FROM oap.schema_migrations")[0][0] == 44
        assert con.run("SELECT count(*) FROM oap.jobs WHERE dedupe_key = 'update:audit-verify'")[0][0] >= 1
    finally:
        con.close()
    active = json.load(open(os.path.join(state, "active.json")))
    assert active["version"] == "1.0.1-test" and active["automatic_rollback"] == "ended"
    rec = records(world)[-1]
    assert rec["result"] == "ok" and rec["approved_by"] == p["approved_by"] and rec["plan_sha256"] == SU.plan_fingerprint(p)
    steps = [r["step"] for r in journal(world, "u-1.0.1") if r["event"] == "done"]
    assert steps.index("accept") < steps.index("update_end") < steps.index("maintenance_off")
    assert any(r["step"] == "check:audit" for r in journal(world, "u-1.0.1"))
    after = snapshot(world)
    assert after["files"] == before["files"] and after["notes"] == before["notes"]
    PROOF.append({"update": "u-1.0.1", "result": "ok", "before": before, "after": after})
    S.read_only(world.params, False)


def test_after_writes_reopen_nothing_rolls_back_by_itself(world):
    """R12: a new failure after the accepted record does not start an automatic rollback."""
    state = os.path.join(world.base, "state")
    assert SU.Update(W.LocalDriver(world), state, log=lambda *_: None).resume() == 0
    assert json.load(open(os.path.join(state, "active.json")))["version"] == "1.0.1-test"


# ------------------------------------------------------------------------------------- an application's update
def test_an_application_update_that_fails_is_undone_with_its_data(world):
    """#111 R26, R45 under R68: the application's old version stops first, its data folder is in the set, its new
    version changes the data at its start and fails its health check; the data and the old version come back."""
    before = snapshot(world)
    d = W.LocalDriver(world)
    now = d.running()
    p = plan(world, "u-notes-bad", now["api"], to_notes=world.notes2_bad, frm=now, version="1.0.1-test",
             from_version="1.0.1-test", starting_versions=["1.0.1-test"])
    u = SU.Update(d, os.path.join(world.base, "state"), log=lambda *_: None)
    assert u.run(p) == 1
    undone_exactly(world, "u-notes-bad", before, "notes failed its health check", d)
    assert os.path.exists(os.path.join(world.base, "apps-data", "notes", "notes.txt"))
    assert not os.path.exists(os.path.join(world.base, "apps-data", "notes", "notes.v2"))
    assert_open_on(world, now["api"], world.notes1)


def test_an_application_update_that_works(world):
    d = W.LocalDriver(world)
    now = d.running()
    p = plan(world, "u-notes-2", now["api"], to_notes=world.notes2, frm=now, version="1.0.1-test",
             from_version="1.0.1-test", starting_versions=["1.0.1-test"])
    assert SU.Update(d, os.path.join(world.base, "state"), log=lambda *_: None).run(p) == 0
    assert d.running()["notes"] == world.notes2 and d.health("notes") == (True, "answered 2.0.0")
    assert os.path.exists(os.path.join(world.base, "apps-data", "notes", "notes.v2"))
    assert records(world)[-1]["result"] == "ok"


# ------------------------------------------------------------------------- the audit log, once (R14, R68 (12))
class SendFails(W.LocalDriver):
    """The platform can't take the record yet (its database is away): the procedure keeps it."""

    def platform_step(self, step, image):
        if step.startswith("update-record:"):
            raise RuntimeError("planted: the platform can't take the record yet")
        return super().platform_step(step, image)


def test_every_outcome_is_in_the_audit_log_once_with_its_approver(world):
    state = os.path.join(world.base, "state")
    for uid, result in (("u-bad-health", "rolled_back"), ("u-bad-migration", "rolled_back"), ("u-crash", "rolled_back"),
                        ("u-restore-fails", "rolled_back"), ("u-1.0.1", "ok"), ("u-notes-bad", "rolled_back"),
                        ("u-notes-2", "ok")):
        got = audit_entries(world, uid, result)
        rec = [r for r in records(world) if r["update_id"] == uid and r["result"] == result][-1]
        assert len(got) == 1, (uid, got)
        e = got[0]
        assert e["approved_by"] == "John Jones (test)" and e["plan_sha256"] == rec["plan_sha256"]
        assert e["set"] == rec["set"] and e["from"] == rec["from"] and e["to"] == rec["to"]
        assert e["postgres_major"] == 18 and e["category"] == "package.update"
    # R67 (5): the refusal made while the restore was stuck was kept until writes were open, then sent
    assert audit_entries(world, "u-other", "refused")
    con = db.connect(world.params)
    try:
        rows = con.run("SELECT version, result, approved_by FROM oap.host_reports WHERE app = 'lablynx-oap' "
                       "AND step = 'update u-1.0.1'")
    finally:
        con.close()
    assert rows == [["1.0.1-test", "ok", "John Jones (test)"]] or rows == [("1.0.1-test", "ok", "John Jones (test)")]
    # sent again after a crash between sending and forgetting: still one entry
    ok = [r for r in records(world) if r["update_id"] == "u-1.0.1" and r["result"] == "ok"][-1]
    SU.Update(None, state).keep_for_audit(ok)
    out = SU.Update(W.LocalDriver(world), state, log=lambda *_: None).send_records()
    assert len(out["sent"]) == 1 and len(audit_entries(world, "u-1.0.1", "ok")) == 1
    # the platform can't take it: kept, then sent once by the next run
    p = plan(world, "refused-kept", world.v101, approved_by="")
    assert SU.Update(SendFails(world), state, log=lambda *_: None).run(p) == 2
    kept = os.listdir(os.path.join(state, "outbox"))
    assert len(kept) == 1 and kept[0].startswith("refused-kept.refused.")
    assert not audit_entries(world, "refused-kept")
    assert SU.Update(W.LocalDriver(world), state, log=lambda *_: None).send_records()["sent"] == kept
    assert len(audit_entries(world, "refused-kept", "refused")) == 1
    assert not os.listdir(os.path.join(state, "outbox"))


# ------------------------------------------------------------------- PostgreSQL's major version (R67 (4))
@pytest.mark.parametrize("change, word", [
    (lambda p: (p["from"]["images"].update(db="local/db@sha256:" + "6" * 64), p["to"]["images"].update(db="local/db@sha256:" + "7" * 64),
                p["from"].update(postgres_major=18), p["to"].update(postgres_major=19)), "major version from 18 to 19"),
    (lambda p: (p["from"]["images"].update(db="local/db@sha256:" + "6" * 64), p["to"]["images"].update(db="local/db@sha256:" + "7" * 64)),
     "does not name both PostgreSQL major versions"),
    (lambda p: p["to"].update(postgres_major=17), "never changes PostgreSQL's major version"),
])
def test_an_update_that_would_change_postgresql_major_version_is_refused(world, change, word):
    before = snapshot(world)
    now = W.LocalDriver(world).running()
    p = plan(world, "refused-pg", now["api"], to_notes=world.notes1, frm=dict(now), from_version="1.0.1-test",
             starting_versions=["1.0.1-test"], version="1.0.1-test")
    change(p)
    assert SU.Update(W.LocalDriver(world), os.path.join(world.base, "state"), log=lambda *_: None).run(p) == 2
    rec = records(world)[-1]
    assert rec["result"] == "refused" and any(word in r for r in rec["reasons"]), rec["reasons"]
    after = snapshot(world)
    assert set(table_diff(after["db"], before["db"])) <= {"audit_events"} | RUNNING and after["files"] == before["files"]
    assert W.LocalDriver(world).running() == now


# ------------------------------------------------------------------------------ going back later (R68 (10))
def kept_set(w, uid):
    return json.load(open(os.path.join(w.base, "state", "updates", uid, "state.json")))["set"]


def without_lock(sums):
    return {"schema": sums["schema"], "tables": {t: v for t, v in sums["tables"].items() if t not in SU.WRITE_LOCK_TABLES}}


def test_going_back_is_refused_without_a_fresh_preview_and_two_people(world):
    state = os.path.join(world.base, "state")
    u = SU.Update(W.LocalDriver(world), state, log=lambda *_: None)
    before, now = snapshot(world), W.LocalDriver(world).running()
    assert "u-1.0.1" in [s["update_id"] for s in u.sets()]
    assert u.goback("u-1.0.1", "John Jones (test)", "Claude (test operator)", "0" * 64) == 2
    assert "run goback-preview first" in " ".join(records(world)[-1]["reasons"])
    prev = u.goback_preview("u-1.0.1")
    # what each part would lose, from a fresh comparison: the notes moved to their 2.0.0 format since the set was made
    assert prev["comparison"]["folders"]["notes"]["lost"] >= 1 and "notes.v2" in prev["comparison"]["folders"]["notes"]["lost_paths"]
    assert "update_test_marker" in prev["comparison"]["database"]["tables_only_now"]
    assert prev["comparison"]["database"]["schema_differs"] is True
    assert u.goback("u-1.0.1", "John Jones (test)", "Claude (test operator)", "f" * 64) == 2
    assert "not the fingerprint" in " ".join(records(world)[-1]["reasons"])
    assert u.goback("u-1.0.1", "Claude (test operator)", "claude (test operator)", prev["fingerprint"]) == 2
    assert "can't approve it" in " ".join(records(world)[-1]["reasons"])
    assert u.goback("u-nothing", "John Jones (test)", "Claude (test operator)", prev["fingerprint"]) == 2
    after = snapshot(world)
    assert set(table_diff(after["db"], before["db"])) <= {"audit_events"} | RUNNING and after["files"] == before["files"]
    assert W.LocalDriver(world).running() == now
    last = records(world)[-1]
    assert [e for e in audit_entries(world, last["update_id"], "refused") if e["reasons"] == last["reasons"]]


def test_going_back_to_a_state_no_sealed_record_allows_is_refused_and_nothing_changes(world):
    """D.4332 (6.2 challenge on P62-01): going back puts a whole earlier state back, so it is checked against the
    installation's sealed records as an update is. Sealed records that no longer list the kept set's earlier state
    (1.0.0) refuse the go-back before anything changes; the same go-back with the world's own records gets past that
    check (it is refused here only for the person rule)."""
    state = os.path.join(world.base, "state")
    earlier = kept_set(world, "u-1.0.1")["earlier"]["images"]["api"]

    class Unlisted(W.LocalDriver):
        def sealed_records(self):
            states = []
            apps = sorted(n for n in self.w.images if n not in self.w.oap_versions)
            for name, version in self.w.oap_versions.items():
                if name == earlier:
                    continue
                parts = {"api": name.rpartition("@")[2], "worker": name.rpartition("@")[2]}
                for j, app in enumerate(apps):
                    parts["app-%d" % j] = app.rpartition("@")[2]
                states.append((version, parts))
            # a sealed record carries a plain X.Y.Z active state; this one matches nothing the world runs
            states.insert(0, ("9.9.9", {"api": "sha256:" + "e" * 64, "worker": "sha256:" + "e" * 64}))
            return W.seal_states(os.path.join(self.w.base, "records-unlisted"), states)

    before, now = snapshot(world), W.LocalDriver(world).running()
    u = SU.Update(Unlisted(world), state, log=lambda *_: None)
    prev = u.goback_preview("u-1.0.1")
    assert u.goback("u-1.0.1", "John Jones (test)", "Claude (test operator)", prev["fingerprint"]) == 2
    why = " ".join(records(world)[-1]["reasons"])
    assert "is not a complete state the sealed records allow" in why and "to state" in why, why
    after = snapshot(world)
    assert set(table_diff(after["db"], before["db"])) <= {"audit_events"} | RUNNING and after["files"] == before["files"]
    assert W.LocalDriver(world).running() == now
    assert not os.path.exists(os.path.join(state, "open"))
    # with the world's own sealed records the sealed check passes (only the two-person rule refuses here)
    u2 = SU.Update(W.LocalDriver(world), state, log=lambda *_: None)
    prev = u2.goback_preview("u-1.0.1")
    assert u2.goback("u-1.0.1", "Claude (test operator)", "claude (test operator)", prev["fingerprint"]) == 2
    assert "sealed records allow" not in " ".join(records(world)[-1]["reasons"])


def test_going_back_stops_when_more_would_be_lost_than_the_preview_showed(world):
    state = os.path.join(world.base, "state")
    u = SU.Update(W.LocalDriver(world), state, log=lambda *_: None)
    now = W.LocalDriver(world).running()
    prev = u.goback_preview("u-1.0.1")
    with open(os.path.join(world.base, "files", "saved-after-the-preview"), "w") as fh:
        fh.write("a file saved after the person read the preview")
    assert u.goback("u-1.0.1", "John Jones (test)", "Claude (test operator)", prev["fingerprint"]) == 1
    rec = records(world)[-1]
    assert rec["result"] == "failed" and "more would be lost than the preview showed" in rec["reason"]
    assert rec["kind"] == "goback" and rec["went_back_to"] == "u-1.0.1"
    assert_open_on(world, now["api"], now["notes"])
    assert os.path.exists(os.path.join(world.base, "files", "saved-after-the-preview"))


def test_a_go_back_whose_restore_fails_stays_closed_and_the_newest_set_can_be_put_back(world):
    state = os.path.join(world.base, "state")
    now, before = W.LocalDriver(world).running(), snapshot(world)
    prev = SU.Update(W.LocalDriver(world), state, log=lambda *_: None).goback_preview("u-1.0.1")
    d = W.LocalDriver(world, fail_restore=True)
    assert SU.Update(d, state, log=lambda *_: None).goback("u-1.0.1", "John Jones (test)", "Claude (test operator)",
                                                            prev["fingerprint"]) == 3
    uid = open(os.path.join(state, "open")).read()
    assert d.alerts and "could not finish" in d.alerts[0] and d.running() == {}
    assert os.path.exists(os.path.join(world.base, "routes", "maintenance.html")) and U.read_only_state(world.params)
    # R72 (5): every credential was marked ended before anything was restored
    assert json.load(open(os.path.join(world.base, "write-lock-record.json")))["current"] is None
    # the person at the server chooses to put the newest set back, with its own state and checks
    d = W.LocalDriver(world)
    assert SU.Update(d, state, log=lambda *_: None).resume(put_back_newest=True) == 1
    s = kept_set(world, uid)
    assert without_lock(d.snapshots[-1]["db"]) == without_lock(s["db_sums"])
    assert d.snapshots[-1]["files"] == s["parts"]["files"]["tree_sha256"] == before["files"]
    assert d.snapshots[-1]["notes"] == s["parts"]["notes"]["tree_sha256"] == before["notes"]
    rec = records(world)[-1]
    assert rec["update_id"] == uid and rec["result"] == "rolled_back" and "newest set put back" in rec["reason"]
    act = json.load(open(os.path.join(state, "active.json")))
    assert act["images"] == now and act["put_back_by"] == uid
    assert_open_on(world, now["api"], now["notes"])


def test_going_back_later_puts_the_old_set_and_its_state_back_exactly(world):
    """A crash before the permanent record leaves everything closed; resume finishes the go-back. Then: the 1.0.0
    images, the database as the set had it (0044's table and column gone), the file store and the notes folder as
    they were, one permanent record, the audit entry, and writes reopen (locked until a new credential: R72 (5))."""
    state = os.path.join(world.base, "state")
    target = kept_set(world, "u-1.0.1")
    record = os.path.join(world.base, "write-lock-record.json")
    with open(record, "w") as fh:
        fh.write('{"current": 7, "ended": [1]}')        # a credential in force before the go-back
    prev = SU.Update(W.LocalDriver(world), state, log=lambda *_: None).goback_preview("u-1.0.1")
    crashing = W.LocalDriver(world, crash_after=("start", "api"))
    with pytest.raises(KeyboardInterrupt):
        SU.Update(crashing, state, log=lambda *_: None).goback(
            "u-1.0.1", "John Jones (test)", "Claude (test operator)", prev["fingerprint"])
    uid = open(os.path.join(state, "open")).read()
    assert os.path.exists(os.path.join(world.base, "routes", "maintenance.html"))
    assert json.load(open(os.path.join(state, "active.json")))["version"] == "1.0.1-test"
    d = W.LocalDriver(world)
    assert SU.Update(d, state, log=lambda *_: None).resume() == 0, journal(world, uid)[-3:]
    restored = crashing.snapshots[-1]       # taken with everything stopped, just before the earlier API started
    assert without_lock(restored["db"]) == without_lock(target["db_sums"])
    assert restored["files"] == target["parts"]["files"]["tree_sha256"]
    assert restored["notes"] == target["parts"]["notes"]["tree_sha256"]
    assert_open_on(world, world.v100, world.notes1)
    con = db.connect(world.params)
    try:
        assert con.run("SELECT to_regclass('oap.update_test_marker')")[0][0] is None
        assert con.run("SELECT writes_until FROM oap.write_lock WHERE id = 1")[0][0] is None     # starts locked
    finally:
        con.close()
    assert os.path.exists(os.path.join(world.base, "apps-data", "notes", "notes.txt"))
    assert json.load(open(record)) == {"current": None, "ended": [1, 7]}     # R72 (5): ended before the restore
    act = json.load(open(os.path.join(state, "active.json")))
    assert act["version"] == "1.0.0" and act["went_back_to"] == "u-1.0.1" and act["automatic_rollback"] == "ended"
    assert act["approved_by"] == "John Jones (test)" and act["done_by"] == "Claude (test operator)"
    rec = records(world)[-1]
    assert rec["result"] == "gone_back" and rec["update_id"] == uid and "R72 (5)" in rec["reason"]
    steps = [r["step"] for r in journal(world, uid) if r["event"] == "done"]
    for s in ("compare_again", "backup:db", "set_complete", "gb:write_lock", "gb:restore:db", "gb:restore:files",
              "gb:restore:notes", "gb:earlier", "gb:check:images", "gb:counts", "gb:audit", "accept", "maintenance_off"):
        assert s in steps, s
    assert steps.index("set_complete") < steps.index("gb:write_lock") < steps.index("gb:restore:db") < steps.index("accept")
    e = audit_entries(world, uid, "gone_back")
    assert len(e) == 1 and e[0]["category"] == "package.rollback" and e[0]["went_back_to"] == "u-1.0.1"
    assert e[0]["done_by"] == "Claude (test operator)"
    PROOF.append({"update": uid, "result": "gone_back", "went_back_to": "u-1.0.1", "set_db_sums": target["db_sums"],
                  "after_restore": restored, "db_identical_but_write_lock": without_lock(restored["db"]) == without_lock(target["db_sums"])})
    # after the permanent record nothing goes back by itself
    assert SU.Update(W.LocalDriver(world), state, log=lambda *_: None).resume() == 0
