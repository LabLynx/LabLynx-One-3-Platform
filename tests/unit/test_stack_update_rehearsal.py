# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The live rehearsal's own sequence, offline (release item 5.6, D.4081): it must END on the final 1.0.0.

The installation starts on a PRE-RELEASE test build, 1.0.0-rc.1 (this tree with only the version changed, so its image
differs from the final one). Then, as the runbook runs it on the test server:

  1 the planted-failure update to 1.0.0-bad (the final code plus a data change (the next migration), a file store that the new start
    changes, and a /readyz that never passes) is undone exactly: every table's rows and the schema, the file store and
    the application's data folder equal the backup moment's, and 1.0.0-rc.1 runs again;
  2 the good update goes to the FINAL 1.0.0 (this tree as it is, the release's own images on the server): ok, active
    state 1.0.0 with automatic rollback ended, the API ready, no data changed by it, writes open.

So no going back (R68 (10)) is needed to finish on 1.0.0: going back ends every write-lock credential (R72 (5)) and
leaves whole-chain audit verification failing until a restore record is added (#103 R90 (d)), which is not a healthy
place to leave a shared server. The rehearsal plan lists 1.0.0-rc.1 as its starting version (--starting); the release's
own list stays 1.0.0 only (R67 (2)), which test_stack_update.py proves."""
import hashlib
import json
import os
import shutil

import pytest

from oap import db
from oap import update_set as U
from oap.db import scratch
import stack_update_world as W
from oap_host import stack_update as SU

pytestmark = pytest.mark.skipif(shutil.which("psql", path="/usr/lib/postgresql/18/bin:" + os.environ.get("PATH", "")) is None,
                                reason="the clean restore needs psql")

RC, FINAL = "1.0.0-rc.1", "1.0.0"


@pytest.fixture(scope="module")
def world(base_params, tmp_path_factory):
    with scratch.scratch(base_params, suffix="sr_%d" % os.getpid()) as name:
        params = scratch.params_for(base_params, name)
        sock = os.path.dirname(params["unix_sock"])
        url = "postgresql://%s@/%s?host=%s" % (params["user"], name, sock)
        w = W.World(str(tmp_path_factory.mktemp("rehearsal")), params, url)
        w.settings()
        w.rc = w.make_version(RC)
        w.final = w.make_version(FINAL)
        w.bad = w.make_version(FINAL, [(W.TEST_MIGRATION, W.MIGRATION_0044)], planted_start=True, readyz_fails=True)
        w.notes = w.make_app("1.0.0")
        assert len({w.rc, w.final, w.bad}) == 3
        assert w.cli(w.rc, "init-pepper").returncode == 0
        r = w.cli(w.rc, "migrate")
        assert r.returncode == 0, r.stdout + r.stderr
        seed(w)
        d = W.LocalDriver(w)
        for svc, img in (("api", w.rc), ("worker", w.rc), ("notes", w.notes)):
            assert d.start(svc, img), open(os.path.join(w.base, "run", svc + ".log")).read()
        assert d.health("api")[0], open(os.path.join(w.base, "run", "api.log")).read()[-2000:]
        try:
            yield w
        finally:
            w.stop_all()


def seed(w):
    con = db.connect(w.params)
    try:
        for n in ("Rehearsal A", "Rehearsal B"):
            con.run("INSERT INTO oap.teams (name) VALUES (:n)", n=n)
    finally:
        con.close()
    files = os.path.join(w.base, "files")
    for i in range(4):
        data = ("rehearsal blob %d " % i).encode() * (300 * (i + 1))
        h = hashlib.sha256(data).hexdigest()
        os.makedirs(os.path.join(files, h[:2], h[2:4]), exist_ok=True)
        with open(os.path.join(files, h[:2], h[2:4], h), "wb") as fh:
            fh.write(data)
    with open(os.path.join(w.base, "apps-data", "notes", "notes.txt"), "w") as fh:
        fh.write("rehearsal note\n")


def plan(w, uid, to_api):
    now = W.LocalDriver(w).running()
    return {"update_id": uid, "approved_by": "John Jones (test)",
            "downtime_notice": "LabLynx.One is being updated. It will be back within 30 minutes.",
            "starting_versions": [RC], "from": {"version": RC, "images": now},
            "to": {"version": FINAL, "images": dict(now, api=to_api, worker=to_api)}, "folders": ["notes"]}


def snapshot(w):
    return {"db": U.db_sums(w.params), "files": W.tree_digest(os.path.join(w.base, "files")),
            "notes": W.tree_digest(os.path.join(w.base, "apps-data", "notes"))}


def journal(w, uid):
    with open(os.path.join(w.base, "state", "updates", uid, "journal.jsonl")) as fh:
        return [json.loads(x) for x in fh]


def records(w):
    with open(os.path.join(w.base, "state", "records.jsonl")) as fh:
        return [json.loads(x) for x in fh]


def marker_table(w):
    con = db.connect(w.params)
    try:
        return con.run("SELECT to_regclass('oap.update_test_marker')")[0][0]
    finally:
        con.close()


def test_the_pre_release_goes_before_the_final_version():
    assert SU._parts(RC) < SU._parts(FINAL)
    assert not SU.check_plan({"update_id": "x", "approved_by": "a", "downtime_notice": "n", "starting_versions": [RC],
                              "from": {"version": RC, "images": {"api": "i/a@sha256:" + "1" * 64}},
                              "to": {"version": FINAL, "images": {"api": "i/a@sha256:" + "2" * 64}}})
    # and the release's own list (1.0.0 only) refuses a pre-release start
    why = SU.check_plan({"update_id": "x", "approved_by": "a", "downtime_notice": "n", "starting_versions": [FINAL],
                         "from": {"version": RC, "images": {"api": "i/a@sha256:" + "1" * 64}},
                         "to": {"version": FINAL, "images": {"api": "i/a@sha256:" + "2" * 64}}})
    assert any("not a supported starting version" in w for w in why)


def test_1_the_planted_failure_is_undone_exactly_and_the_pre_release_runs_again(world):
    before = snapshot(world)
    d = W.LocalDriver(world)
    u = SU.Update(d, os.path.join(world.base, "state"), log=lambda *_: None)
    assert u.run(plan(world, "lxt-rehearsal-rollback-1", world.bad)) == 1
    steps = [(r["step"], r["event"]) for r in journal(world, "lxt-rehearsal-rollback-1")]
    assert ("migrate", "done") in steps and ("check:health:api", "failed") in steps
    s = json.load(open(os.path.join(world.base, "state", "updates", "lxt-rehearsal-rollback-1", "state.json")))["set"]
    restored = d.snapshots[-1]
    assert restored["db"] == s["db_sums"]
    assert restored["files"] == s["parts"]["files"]["tree_sha256"] == before["files"]
    assert restored["notes"] == s["parts"]["notes"]["tree_sha256"] == before["notes"]
    assert marker_table(world) is None
    assert not os.path.exists(os.path.join(world.base, "files", "added-by-bad-version"))
    assert records(world)[-1]["result"] == "rolled_back"
    now = d.running()
    assert now["api"] == world.rc and now["worker"] == world.rc and d.health("api")[0]
    assert not os.path.exists(os.path.join(world.base, "routes", "maintenance.html"))
    assert U.read_only_state(world.params) is False


def test_2_the_good_update_ends_on_the_final_1_0_0(world):
    before = snapshot(world)
    state = os.path.join(world.base, "state")
    p = plan(world, "lxt-rehearsal-1", world.final)
    assert SU.Update(W.LocalDriver(world), state, log=lambda *_: None).run(p) == 0, journal(world, "lxt-rehearsal-1")[-3:]
    d = W.LocalDriver(world)
    assert d.running() == p["to"]["images"] and d.health("api")[0]
    active = json.load(open(os.path.join(state, "active.json")))
    assert active["version"] == FINAL and active["automatic_rollback"] == "ended"
    assert [r["result"] for r in records(world) if r.get("update_id", "").startswith("lxt-")] == ["rolled_back", "ok"]
    after = snapshot(world)
    assert after["files"] == before["files"] and after["notes"] == before["notes"]
    assert after["db"]["schema"] == before["db"]["schema"]          # the final version changes no data
    assert marker_table(world) is None
    assert U.read_only_state(world.params) is False
    assert not os.path.exists(os.path.join(state, "open"))


def test_3_nothing_is_left_to_go_back_from_and_a_second_run_is_refused(world):
    state = os.path.join(world.base, "state")
    u = SU.Update(W.LocalDriver(world), state, log=lambda *_: None)
    assert u.run(plan(world, "lxt-rehearsal-1", world.final)) == 2
    assert SU.Update(None, state).status().get("stuck") in (None, "", False)
    assert W.LocalDriver(world).running()["api"] == world.final
