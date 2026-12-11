# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a scratch state folder and a stand-in driver; nothing is run on any server)
"""5.7 step 3.1 on lablynxone-test (2026-12-11 01:33 UTC): restore r57-b4-2-restore-1 stopped closed at rb:restore:db,
"the restored database is not the backup's (schema same; tables write_lock)".

The clean restore keeps the write lock as it stands just before it, by design (#103 R115 (6), oap/platform_step.py
_write_lock_before/_write_lock_after): the time in force, every recorded time, the counter and every credential. So
after a restore the write lock's two tables are the installation's, not the backup's, whenever the lock's clock
moved after the backup (Core's check-ins do that). The go-back's comparison already leaves those two tables out
(WRITE_LOCK_TABLES, gb:restore:db); the rollback's did not. Every other table and the schema are still compared.
"""
import os

import pytest

import stack_update_world  # noqa: F401  (puts host/ on the path)
from oap_host import stack_update as SU

TABLES = {"records": "a", "uploads": "b", "write_lock": "c", "write_lock_credentials": "d"}


class D:
    def __init__(self, after):
        self.after, self.started = after, []

    def running(self):
        return {"api": "img-api"}

    def writers(self):
        return []

    def stop(self, svc):
        return True

    def start(self, svc, image):
        self.started.append(svc)
        return True

    def image_of(self, svc):
        return "img-" + svc

    def health(self, svc):
        return True, "ready"

    def platform_step(self, step, image):
        if step == "db-sums":
            return {"schema": "s", "tables": dict(self.after)}
        if step == "counts":
            return {"entries": 0}
        return {}

    def folder_step(self, step, part, image):
        return {"tree_sha256": "1" * 64}

    def maintenance(self, on, notice):
        pass

    def alert(self, text):
        pass

    def report(self, row):
        pass


def _st(root):
    plan = {"update_id": "u-r", "kind": "restore", "approved_by": "t", "from": {"version": "installed",
            "images": {"api": "img-api"}}, "to": {"version": "installed", "images": {"api": "img-api"}}, "folders": []}
    os.makedirs(os.path.join(root, "updates", "u-r"))
    with open(os.path.join(root, "open"), "w") as fh:
        fh.write("u-r")
    return {"plan": plan, "fingerprint": "f" * 64, "phase": "rollback", "done": [], "read_only_was": False,
            "set": {"complete": True, "counts": {"entries": 0}, "db_sums": {"schema": "s", "tables": dict(TABLES)},
                    "parts": {"db": {"name": "u-r-db.dump"}, "files": {"name": "u-r-files.tar", "tree_sha256": "1" * 64}}}}


def _journal(root):
    with open(os.path.join(root, "updates", "u-r", "journal.jsonl")) as fh:
        return fh.read()


def test_the_write_locks_own_tables_kept_by_the_restore_do_not_stop_it(tmp_path):
    root = str(tmp_path)
    st = _st(root)
    u = SU.Update(D(dict(TABLES, write_lock="C", write_lock_credentials="D")), root, log=lambda *_: None)
    assert u.rollback(st) == 1
    assert "rb:restore:db" in st["done"]
    assert '"write_lock_kept": ["write_lock", "write_lock_credentials"]' in _journal(root)


@pytest.mark.parametrize("bad", [{"records": "X"}, {"uploads": "Y", "write_lock": "C"}])
def test_any_other_table_still_stops_it(tmp_path, bad):
    root = str(tmp_path)
    st = _st(root)
    u = SU.Update(D(dict(TABLES, **bad)), root, log=lambda *_: None)
    assert u.rollback(st) == 3
    assert "rb:restore:db" not in st["done"]
    assert "write_lock" not in st["stuck"].split("tables ", 1)[1]
