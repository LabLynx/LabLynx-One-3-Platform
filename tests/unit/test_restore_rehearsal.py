# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a scratch database on the test run's private PostgreSQL cluster, scratch folders, and processes on
# 127.0.0.1 that tests/unit/stack_update_world.py starts and stops)
"""Backup, restore and reinstall (release item 5.7; tools/restore_rehearsal.py), end to end and offline.

One installation of this tree runs for real (the API under uvicorn, the worker, and an application whose data folder
holds its license file and installation ID), with keys as files: the API key pepper and the setup record (Swarm
secrets on a server) and the protected write-lock record. The tests run in order, as the live run will:

  1 back up: everything closed, the set made (database, file store, application data, keys), everything reopened;
  2 a compare straight after it is equal;
  3 a CHANGED RECORD (a team marked as test data), a new file and a changed license file are all seen by compare;
  4 the restore puts it all back: every table and the schema, the counts, both folders and the keys equal the backup;
  5 a WRONG CHECKSUM (the dump changed after the backup) stops the restore, which stays closed until `resume`;
  6 a MISSING KEY is seen, refuses the restore and is put back by keys-restore; a key that DIFFERS is refused and
    never overwritten; a kept copy that lost a key is refused;
  7 the write-lock record is reported, never put back;
  8 REINSTALL: database, file store, application data and keys gone, the same version installed empty, the keys and
    then the backup put back: everything equal again.
Planted faults (3, 5, 6, 7) must each be caught; the run fails if any is missed."""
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
import importlib.util as _iu

_spec = _iu.spec_from_file_location("restore_rehearsal", os.path.join(W.ROOT, "tools", "restore_rehearsal.py"))
RR = _iu.module_from_spec(_spec)
_spec.loader.exec_module(RR)

pytestmark = pytest.mark.skipif(shutil.which("psql", path="/usr/lib/postgresql/18/bin:" + os.environ.get("PATH", "")) is None,
                                reason="the clean restore needs psql")
RUN = "r57-1"


class KeysDriver(W.LocalDriver):
    """The stand-in driver, plus keys: each key is a file of the World."""

    def keys(self):
        b = self.w.base
        return {"secrets/oap_pepper": os.path.join(b, "pepper"), "secrets/oap_setup_record": os.path.join(b, "setup.json"),
                "write-lock-record/record.json": os.path.join(b, "write-lock-record.json")}

    def _copy(self, dest):
        shutil.rmtree(dest, ignore_errors=True)
        for rel, src in self.keys().items():
            if os.path.exists(src):
                os.makedirs(os.path.dirname(os.path.join(dest, rel)), mode=0o700, exist_ok=True)
                shutil.copyfile(src, os.path.join(dest, rel))
        return RR.folder_sums(dest)

    def keys_copy(self, run):
        return self._copy(os.path.join(self.w.base, "keys-backup", run))

    def keys_now(self):
        return self._copy(os.path.join(self.w.base, "keys-now"))

    def keys_put_back(self, run, want):
        d = os.path.join(self.w.base, "keys-backup", run)
        out = {"created": [], "kept": [], "refused": [], "not_put_back": sorted(RR.lock_only(want))}
        want = RR.keys_only(want)
        bad = RR.key_diff(want, RR.keys_only(RR.folder_sums(d)))
        if bad:
            out["refused"].append("the kept copy is not the backup's: " + "; ".join(bad))
            return out
        now = self.keys_now()
        for rel in sorted(want):
            if rel in now:
                (out["kept"] if now[rel] == want[rel] else out["refused"]).append(rel)
            else:
                shutil.copyfile(os.path.join(d, rel), self.keys()[rel])
                out["created"].append(rel)
        return out


@pytest.fixture(scope="module")
def world(base_params, tmp_path_factory):
    with scratch.scratch(base_params, suffix="rr_%d" % os.getpid()) as name:
        params = scratch.params_for(base_params, name)
        sock = os.path.dirname(params["unix_sock"])
        url = "postgresql://%s@/%s?host=%s" % (params["user"], name, sock)
        w = W.World(str(tmp_path_factory.mktemp("restore57")), params, url)
        w.settings()
        w.v = w.make_version("1.0.0")
        w.notes = w.make_app("1.0.0")
        assert w.cli(w.v, "init-pepper").returncode == 0
        r = w.cli(w.v, "migrate")
        assert r.returncode == 0, r.stdout + r.stderr
        seed(w)
        start_all(w)
        try:
            yield w
        finally:
            w.stop_all()


def start_all(w):
    d = KeysDriver(w)
    for svc, img in (("api", w.v), ("worker", w.v), ("notes", w.notes)):
        assert d.start(svc, img), open(os.path.join(w.base, "run", svc + ".log")).read()[-2000:]
    assert d.health("api")[0], open(os.path.join(w.base, "run", "api.log")).read()[-2000:]


def seed(w):
    con = db.connect(w.params)
    try:
        for n in ("Chemistry", "Microbiology"):
            con.run("INSERT INTO oap.teams (name) VALUES (:n)", n=n)
    finally:
        con.close()
    files = os.path.join(w.base, "files")
    for i in range(4):
        data = ("blob %d " % i).encode() * (400 * (i + 1))
        h = hashlib.sha256(data).hexdigest()
        os.makedirs(os.path.join(files, h[:2], h[2:4]), exist_ok=True)
        with open(os.path.join(files, h[:2], h[2:4], h), "wb") as fh:
            fh.write(data)
    notes = os.path.join(w.base, "apps-data", "notes")
    os.makedirs(os.path.join(notes, "license"), exist_ok=True)
    with open(os.path.join(notes, "notes.txt"), "w") as fh:
        fh.write("first note\n")
    with open(os.path.join(notes, "license", "license.json"), "w") as fh:
        json.dump({"key": "TEST-KEY-5-7", "answer": {"apps": {"entries": "active"}}}, fh)
    with open(os.path.join(notes, "license", "installation-id"), "w") as fh:
        fh.write("inst-5-7-test\n")


def tool(w, driver=None):
    return RR.Rehearsal(driver or KeysDriver(w), os.path.join(w.base, "state"), log=lambda *_: None)


def teams(w):
    con = db.connect(w.params)
    try:
        return sorted(r[0] for r in con.run("SELECT name FROM oap.teams"))
    finally:
        con.close()


def open_on(w):
    d = KeysDriver(w)
    now = d.running()
    assert now.get("api") == w.v and now.get("worker") == w.v and now.get("notes") == w.notes
    assert d.health("api")[0]
    assert not os.path.exists(os.path.join(w.base, "routes", "maintenance.html"))
    assert U.read_only_state(w.params) is False


def records(w):
    with open(os.path.join(w.base, "state", "records.jsonl")) as fh:
        return [json.loads(x) for x in fh]


def test_1_backup_makes_the_whole_set_and_reopens(world):
    assert tool(world).backup_run(RUN, "Claude (test operator)", ["notes"]) == 0
    st = tool(world).kept(RUN)
    s = st["set"]
    assert set(s["parts"]) == {"db", "files", "notes"} and s["db_sums"]["tables"] and s["counts"]
    assert set(s["keys"]) == {"secrets/oap_pepper", "secrets/oap_setup_record", "write-lock-record/record.json"}
    done = st["done"]
    for step in ("read_only_on", "maintenance_on", "stop:worker", "stop:api", "closed", "backup:db", "db_sums",
                 "backup:files", "backup:notes", "set_complete", "backup:keys", "update_end", "maintenance_off"):
        assert step in done, step
    assert records(world)[-1]["result"] == "backed_up"
    assert tool(world).backup_run(RUN, "Claude (test operator)", ["notes"]) == 2      # a run name is used once
    open_on(world)


def test_2_a_compare_straight_after_the_backup_is_equal(world):
    got = tool(world).compare(RUN)
    assert got["equal"], got


def test_3_planted_changes_are_all_seen(world):
    con = db.connect(world.params)
    try:
        con.run("INSERT INTO oap.teams (name) VALUES ('5.7 TEST r57-1 (delete me)')")
    finally:
        con.close()
    with open(os.path.join(world.base, "files", "added-5-7-test"), "w") as fh:
        fh.write("test data")
    lic = os.path.join(world.base, "apps-data", "notes", "license", "license.json")
    with open(lic, "w") as fh:
        json.dump({"key": "CHANGED"}, fh)
    got = tool(world).compare(RUN)
    assert not got["equal"]
    assert "teams" in got["tables_differ"] and got["counts_differ"], got
    assert got["folders"] == {"files": "differs", "notes": "differs"}


def test_4_restore_puts_everything_back_exactly(world):
    d = KeysDriver(world)
    assert tool(world, d).restore_run(RUN, "Claude (test operator)") == 0
    s = tool(world).kept(RUN)["set"]
    snap = d.snapshots[-1]["db"]                                        # taken with everything stopped
    # the restore keeps the write lock as it stood just before it (#103 R115 (6)); every other table is the backup's
    assert snap["schema"] == s["db_sums"]["schema"]
    assert {t: v for t, v in snap["tables"].items() if t not in SU.WRITE_LOCK_TABLES} == \
        {t: v for t, v in s["db_sums"]["tables"].items() if t not in SU.WRITE_LOCK_TABLES}
    assert d.snapshots[-1]["files"] == s["parts"]["files"]["tree_sha256"]
    assert d.snapshots[-1]["notes"] == s["parts"]["notes"]["tree_sha256"]
    got = tool(world).compare(RUN)
    assert got["equal"], got
    assert "5.7 TEST r57-1 (delete me)" not in teams(world)
    assert not os.path.exists(os.path.join(world.base, "files", "added-5-7-test"))
    with open(os.path.join(world.base, "apps-data", "notes", "license", "license.json")) as fh:
        assert json.load(fh)["key"] == "TEST-KEY-5-7"
    assert records(world)[-1]["result"] == "restored"
    open_on(world)


def test_5_a_wrong_checksum_stops_the_restore_closed_until_resume(world):
    dump = os.path.join(world.base, "keep", "dumps", RUN + "-db.dump")
    good = open(dump, "rb").read()
    with open(dump, "ab") as fh:
        fh.write(b"planted")
    d = KeysDriver(world)
    assert tool(world, d).restore_run(RUN, "Claude (test operator)") == 3
    assert d.alerts and "could not be undone" in d.alerts[-1]
    assert d.running() == {}
    assert os.path.exists(os.path.join(world.base, "routes", "maintenance.html"))
    assert U.read_only_state(world.params) is True
    assert tool(world).status()["stuck"]
    assert tool(world).restore_run(RUN, "Claude (test operator)") == 2             # nothing else while it is open
    with open(dump, "wb") as fh:
        fh.write(good)
    assert tool(world).resume() == 0
    assert tool(world).compare(RUN)["equal"]
    open_on(world)


def test_6_keys_missing_differing_and_a_damaged_copy_are_caught(world):
    setup = os.path.join(world.base, "setup.json")
    kept = open(setup, "rb").read()
    os.unlink(setup)
    got = tool(world).compare(RUN)
    assert not got["equal"] and got["keys"] == ["secrets/oap_setup_record is missing"]
    assert tool(world).restore_run(RUN, "Claude (test operator)") == 2
    # a kept copy that lost a key is refused, and nothing is created from it
    copy = os.path.join(world.base, "keys-backup", RUN, "secrets", "oap_setup_record")
    shutil.move(copy, copy + ".away")
    got = tool(world).keys_restore(RUN)
    assert got["refused"] and not got["created"] and not os.path.exists(setup)
    shutil.move(copy + ".away", copy)
    got = tool(world).keys_restore(RUN)
    assert got["created"] == ["secrets/oap_setup_record"] and not got["refused"]
    assert open(setup, "rb").read() == kept
    # a key that exists with another value is refused and never overwritten
    pepper = os.path.join(world.base, "pepper")
    was = open(pepper, "rb").read()
    with open(pepper, "wb") as fh:
        fh.write(b"planted other pepper")
    got = tool(world).keys_restore(RUN)
    assert got["refused"] == ["secrets/oap_pepper"]
    assert open(pepper, "rb").read() == b"planted other pepper"
    with open(pepper, "wb") as fh:
        fh.write(was)
    assert tool(world).compare(RUN)["equal"]


def test_7_the_write_lock_record_is_reported_and_never_put_back(world):
    wl = os.path.join(world.base, "write-lock-record.json")
    was = open(wl).read()
    with open(wl, "w") as fh:
        fh.write('{"current": null, "ended": [1, 2]}')
    got = tool(world).compare(RUN)
    assert got["write_lock_record"] == ["write-lock-record/record.json differs"] and got["equal"]
    got = tool(world).keys_restore(RUN)
    assert got["not_put_back"] == ["write-lock-record/record.json"] and "write-lock-record/record.json" not in got["created"]
    assert open(wl).read() == '{"current": null, "ended": [1, 2]}'
    with open(wl, "w") as fh:
        fh.write(was)


def test_8_reinstall_then_restore_brings_everything_back(world):
    # everything goes: the services, the database, the file store, the application's data and the keys
    world.stop_all()
    con = db.connect(world.params)
    try:
        con.run("DROP SCHEMA oap CASCADE")
        con.run("DROP SCHEMA IF EXISTS occ CASCADE")
    finally:
        con.close()
    for folder in (os.path.join(world.base, "files"), os.path.join(world.base, "apps-data", "notes")):
        shutil.rmtree(folder)
        os.makedirs(folder)
    for k in ("pepper", "setup.json"):
        os.unlink(os.path.join(world.base, k))
    # the keys come back first (the platform cannot start without them), then the same version installed empty
    got = tool(world).keys_restore(RUN)
    assert sorted(got["created"]) == ["secrets/oap_pepper", "secrets/oap_setup_record"] and not got["refused"]
    r = world.cli(world.v, "migrate")
    assert r.returncode == 0, r.stdout + r.stderr
    start_all(world)
    assert teams(world) == []
    got = tool(world).compare(RUN)
    assert not got["equal"] and got["folders"] == {"files": "differs", "notes": "differs"}
    d = KeysDriver(world)
    assert tool(world, d).restore_run(RUN, "Claude (test operator)") == 0
    got = tool(world).compare(RUN)
    assert got["equal"], got
    assert teams(world) == ["Chemistry", "Microbiology"]
    with open(os.path.join(world.base, "apps-data", "notes", "license", "installation-id")) as fh:
        assert fh.read() == "inst-5-7-test\n"
    assert [r["result"] for r in records(world) if r.get("kind") in ("backup", "restore")] == \
        ["backed_up", "restored", "restored", "restored"]
    open_on(world)


# ------------------------------------------------------------------------------------- the Swarm driver's keys acts
ENGINE = "do" + "cker"


class _R:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout, self.stderr = rc, out, ""


class FakeKeysSwarm:
    """A recording stand-in for the container engine's command: two secrets exist, one config; volumes are folders.
    The one-off keys task 'runs' by copying the stand-in secret values into the keys volume."""

    def __init__(self, tmp):
        self.calls, self.tmp = [], tmp
        self.secrets = {"lablynxone_oap_pepper": b"pepper-1", "lablynxone_oap_setup_record": b"{\"setup\": 1}"}
        self.configs = {"lablynxone_db_tls_ca": b"CA"}
        self.vols = {}
        for v in ("restore-keys", "write-lock-record"):
            os.makedirs(os.path.join(tmp, v))
            self.vols["lablynxone_" + v] = os.path.join(tmp, v)
        with open(os.path.join(tmp, "write-lock-record", "record.json"), "w") as fh:
            fh.write('{"current": 1, "ended": []}')

    def __call__(self, argv, **kw):
        import base64
        assert argv[0] == ENGINE
        a = argv[1:]
        self.calls.append(a)
        if a[:2] in (["secret", "inspect"], ["config", "inspect"]):
            store = self.secrets if a[0] == "secret" else self.configs
            if a[2] not in store:
                return _R(1)
            return _R(out=json.dumps([{"Spec": {"Data": base64.b64encode(store[a[2]]).decode()}}]))
        if a[:2] in (["secret", "create"], ["config", "create"]):
            store = self.secrets if a[0] == "secret" else self.configs
            assert a[2].startswith("lablynxone_")
            store[a[2]] = open(a[3], "rb").read()
            return _R()
        if a[:2] == ["volume", "inspect"]:
            name = a[-1]
            return _R(out=self.vols[name]) if name in self.vols else _R(1)
        if a[:2] == ["service", "inspect"]:
            return _R(out=json.dumps([{"Spec": {"TaskTemplate": {"ContainerSpec": {
                "Image": "lablynx/lablynxone-api@sha256:" + "1" * 64}}}}]))
        if a[:2] == ["service", "create"]:
            run, names = a[a.index("-c") + 2], a[a.index("-c") + 3:]
            for flag in [a[i + 1] for i, x in enumerate(a) if x == "--secret"]:
                assert flag.startswith("source=lablynxone_")
            d = os.path.join(self.vols["lablynxone_restore-keys"], run, "secrets")
            for n in names:
                with open(os.path.join(d, n), "wb") as fh:
                    fh.write(self.secrets["lablynxone_" + n])
            return _R()
        if a[:2] == ["service", "ps"]:
            return _R(out="Complete 1 second ago")
        if a[:2] == ["service", "rm"]:
            return _R()
        raise AssertionError("unexpected call: %s" % a)


def test_swarm_keys_are_copied_by_one_task_and_only_missing_ones_are_created(tmp_path):
    fake = FakeKeysSwarm(str(tmp_path))
    d = RR.SwarmKeysDriver("lablynxone", run=fake, sleep=lambda *_: None)
    sums = d.keys_copy("r57-1")
    assert set(sums) == {"secrets/oap_pepper", "secrets/oap_setup_record", "configs/db_tls_ca",
                         "write-lock-record/record.json"}
    creates = [c for c in fake.calls if c[:2] == ["service", "create"]]
    assert len(creates) == 1 and "10001:10001" in creates[0]
    # a reinstall: the pepper is gone, the setup record holds another value, the write-lock record is gone
    del fake.secrets["lablynxone_oap_pepper"]
    fake.secrets["lablynxone_oap_setup_record"] = b"planted other value"
    os.unlink(os.path.join(str(tmp_path), "write-lock-record", "record.json"))
    got = d.keys_put_back("r57-1", sums)
    assert got["created"] == ["secrets/oap_pepper"] and fake.secrets["lablynxone_oap_pepper"] == b"pepper-1"
    assert got["refused"] == ["secrets/oap_setup_record"]
    assert fake.secrets["lablynxone_oap_setup_record"] == b"planted other value"
    assert got["kept"] == ["configs/db_tls_ca"] and got["not_put_back"] == ["write-lock-record/record.json"]
    assert not os.path.exists(os.path.join(str(tmp_path), "write-lock-record", "record.json"))
    # a kept copy that was changed afterwards is refused whole
    with open(os.path.join(str(tmp_path), "restore-keys", "r57-1", "configs", "db_tls_ca"), "wb") as fh:
        fh.write(b"planted")
    got = d.keys_put_back("r57-1", sums)
    assert got["refused"] and not got["created"]
