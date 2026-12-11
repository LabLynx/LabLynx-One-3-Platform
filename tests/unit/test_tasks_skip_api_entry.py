# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a recording stand-in for the engine command; nothing is run on any server)
"""5.6 offline pass (2026-12-11), the fault class 5.7 met live in the keys task (972c0f6): every one-off task of the
update procedure runs the API image, and that image's ENTRYPOINT (build/api/entry.sh) runs `python -m oap.cli migrate`
before the command.

In a rollback that is fatal. The next version's data change (migrate, e.g. 0044) has run; the rollback's first restore
step (`restore-clean`) runs from the EARLIER API image, whose entry runs the earlier code's migrate against a database
that records 0044, and the earlier code has no 0044 file: oap/db/migrate.py plan() raises "migration 0044 is recorded
as applied but its file is missing", the entry exits 1 under `set -e`, the restore never runs, and the update stays
closed (exit 3) instead of being undone (exit 1). 5.6 run 2 (the planted failure, 1.0.1-bad) would have stopped there.

A one-off task never changes the database structure as a side effect: each names python as its entry, so only its own
command runs (the data change is its own task, `oap.cli migrate`, run once from the next version's image).
"""
import pytest

import stack_update_world  # noqa: F401  (puts host/ on the path)
import test_stack_update_swarm as T
from oap_host import stack_update as SU


@pytest.fixture(autouse=True)
def _no_real_chown(monkeypatch):
    monkeypatch.setattr(SU.SwarmDriver, "own", lambda self, path: None)


class EntryRunsMigrate(T.FakeSwarm):
    """The API image's entry, modelled: once the next version's migrate has run, the earlier image's entry migrate fails."""

    def __init__(self, tmp, **kw):
        super().__init__(tmp, **kw)
        self.migrated_to_next = False

    def create(self, a):
        r = super().create(a)
        t = self.tasks[-1]
        name = [v for k, v in t["flags"] if k == "--name"][0]
        if t["image"] == T.NEW["api"] and t["argv"][-1:] == ["migrate"]:
            self.migrated_to_next = True
        if t["entry"] is None and t["image"] == T.OLD["api"] and self.migrated_to_next:
            self.task_state[name] = "Failed 1 second ago|task: non-zero exit (1)"
            self.task_log = "oap.db.migrate.MigrationError: migration 0044 is recorded as applied but its file is missing"
        return r


def _run(tmp_path, fake):
    p = T.plan()
    folder, pub_file = T.records(tmp_path)
    d = SU.SwarmDriver(T.STACK, volumes=p["volumes"], apps=p["app_services"], run=fake, sleep=lambda s: None,
                       records=folder, publishers=pub_file)
    return SU.Update(d, str(tmp_path / "state"), log=lambda *_: None).run(p)


def test_every_one_off_task_names_python_as_its_entry(tmp_path):
    fake = T.FakeSwarm(str(tmp_path / "vols"))
    assert _run(tmp_path, fake) == 0
    assert fake.tasks
    for t in fake.tasks:
        assert t["entry"] == "python", "the API image's entry runs migrate first: %s" % t["argv"]
        assert t["argv"][:3] == ["python", "-m", "oap.cli"], t["argv"]
    d = SU.SwarmDriver(T.STACK, run=fake, sleep=lambda s: None)
    d.write_lock_before_restore(T.OLD["api"])
    d.audit_verify(T.OLD["api"])
    assert all(t["entry"] == "python" for t in fake.tasks[-2:])


def test_a_failed_update_after_its_data_change_is_undone_not_left_closed(tmp_path):
    fake = EntryRunsMigrate(str(tmp_path / "vols"), fail_health=True)
    code = _run(tmp_path, fake)
    assert fake.migrated_to_next
    assert code == 1, "rolled back (1), not stuck closed (3)"
    restores = [t for t in fake.tasks if "platform-step" in t["argv"] and "restore-clean" in " ".join(t["argv"])]
    assert len(restores) == 1 and restores[0]["image"] == T.OLD["api"]
    assert {s: fake.svcs[T.STACK + "_" + s]["image"] for s in T.OLD} == T.OLD
