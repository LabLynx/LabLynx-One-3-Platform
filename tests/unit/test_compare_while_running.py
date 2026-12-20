# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a scratch state folder and a stand-in driver; nothing is run on any server)
"""5.7 step 1.2 on lablynxone-test (2026-12-11 01:14 UTC): a compare made straight after backup r57-b4-2, with
nothing changed by anyone, said equal: false. It named api_keys and host_reports, and the lablynx-one folder.

All three are written by the running installation itself, as the tables MOVES_BY_ITSELF already names are:
  * api_keys: every use of a key sets its last_used_at (oap/auth/apikeys.py, at most once a minute), and the Host,
    the relay and Core use theirs all the time once they are started again;
  * host_reports: the Host reports each application it starts (oap/packages/record.py), and the backup starts them;
  * an application's own data folder (--app, Core's lablynx-one): the running application writes it (its log
    database, its license check-in).
A compare made while the installation runs names these apart and doesn't count them. The proof that a restore matches
its backup is still the restore's own comparison, made with everything stopped (rb:restore:db and the folder checks),
which counts every table and every folder.
"""
import importlib.util as _iu
import json
import os

import stack_update_world as W

_spec = _iu.spec_from_file_location("restore_rehearsal_cmp", os.path.join(W.ROOT, "tools", "restore_rehearsal.py"))
RR = _iu.module_from_spec(_spec)
_spec.loader.exec_module(RR)

RUN = "rcmp-1"
TABLES = {"experiments": "a", "uploads": "b", "api_keys": "c", "host_reports": "d", "jobs": "e"}
TREES = {"files": "1" * 64, "lablynx-one": "2" * 64}
KEYS = {"secrets/oap_pepper": "3" * 64}


class Now:
    def __init__(self, tables=None, trees=None):
        self.tables, self.trees = dict(TABLES, **(tables or {})), dict(TREES, **(trees or {}))

    def running(self):
        return {"api": "img-api"}

    def platform_step(self, step, image):
        if step == "db-sums":
            return {"schema": "s", "tables": dict(self.tables)}
        if step == "counts":
            return {"entries": 0, "files": 0}
        raise AssertionError(step)

    def folder_step(self, step, part, image):
        return {"tree_sha256": self.trees[part], "entries": 1}

    def keys_now(self):
        return dict(KEYS)


def _kept(root):
    os.makedirs(os.path.join(root, "rehearsals", RUN))
    plan = {"update_id": RUN, "kind": "backup", "approved_by": "t", "from": {"version": "installed", "images": {}},
            "to": {"version": "installed", "images": {}}, "folders": ["lablynx-one"],
            "volumes": {"lablynx-one": "oap-app-lablynx-one-data"}, "app_services": {"lablynx-one": "oap-app-lablynx-one"}}
    st = {"plan": plan, "fingerprint": "f" * 64, "phase": "done", "done": [],
          "set": {"complete": True, "keys": dict(KEYS), "counts": {"entries": 0, "files": 0},
                  "db_sums": {"schema": "s", "tables": dict(TABLES)},
                  "parts": {p: {"tree_sha256": t} for p, t in TREES.items()}}}
    with open(os.path.join(root, "rehearsals", RUN, "state.json"), "w") as fh:
        json.dump(st, fh)


def _cmp(tmp, now):
    _kept(str(tmp))
    return RR.Rehearsal(now, str(tmp)).compare(RUN)


def test_what_the_running_installation_writes_itself_is_named_apart_not_counted(tmp_path):
    got = _cmp(tmp_path, Now(tables={"api_keys": "C", "host_reports": "D", "jobs": "E"}, trees={"lablynx-one": "9" * 64}))
    assert got["equal"] is True, got
    assert got["tables_differ"] == []
    assert {"api_keys", "host_reports", "jobs"} <= set(got["moved_by_itself"])
    assert got["folders"]["lablynx-one"] == "differs"
    assert got["folders_moved_by_itself"] == ["lablynx-one"]


def test_a_real_change_is_still_seen(tmp_path):
    got = _cmp(tmp_path, Now(tables={"experiments": "X", "uploads": "Y"}, trees={"files": "8" * 64}))
    assert got["equal"] is False
    assert got["tables_differ"] == ["experiments", "uploads"]
    assert got["folders"]["files"] == "differs"


def test_the_file_store_is_never_named_apart(tmp_path):
    got = _cmp(tmp_path, Now(trees={"files": "8" * 64}))
    assert got["equal"] is False
    assert "files" not in got["folders_moved_by_itself"]


def test_the_hosts_parts_are_named_apart_while_it_runs(tmp_path):
    os.makedirs(os.path.join(str(tmp_path), "rehearsals", RUN))
    plan = {"update_id": RUN, "kind": "backup", "approved_by": "t", "from": {"version": "installed", "images": {}},
            "to": {"version": "installed", "images": {}}, "folders": ["host-state"], "volumes": {}, "app_services": {}}
    st = {"plan": plan, "fingerprint": "f" * 64, "phase": "done", "done": [],
          "set": {"complete": True, "keys": dict(KEYS), "counts": {"entries": 0, "files": 0},
                  "db_sums": {"schema": "s", "tables": dict(TABLES)},
                  "parts": {"files": {"tree_sha256": "1" * 64}, "host-state": {"tree_sha256": "3" * 64}}}}
    with open(os.path.join(str(tmp_path), "rehearsals", RUN, "state.json"), "w") as fh:
        json.dump(st, fh)
    now = Now(trees={"host-state": "4" * 64})
    got = RR.Rehearsal(now, str(tmp_path)).compare(RUN)
    assert got["folders_moved_by_itself"] == ["host-state"] and got["equal"] is True
