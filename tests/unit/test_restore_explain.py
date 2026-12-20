# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (scratch folders, a scratch tar archive and stand-in drivers; nothing is run on any server)
"""`restore explain RUN` (5.7 step 1.2, 2026-12-11): what a compare's differences ARE, so that nothing hides behind
"moved by itself". For each table that differs (counted or named apart) it names the columns that differ and how many
rows were added or gone; for each folder that differs it names the files added, gone or changed and which of
kind, mode, size and contents changed. It never prints a value: column names, row counts and file names only.
"""
import importlib.util as _iu
import io
import json
import os
import tarfile

import stack_update_world as W

_spec = _iu.spec_from_file_location("restore_rehearsal_explain", os.path.join(W.ROOT, "tools", "restore_rehearsal.py"))
RR = _iu.module_from_spec(_spec)
_spec.loader.exec_module(RR)


# ------------------------------------------------------------------------------------------- columns, from COPY text
DUMPED = ("COPY oap.api_keys (id, name, hash, last_used_at) FROM stdin;\n"
          "1\thost\tSECRETHASH1\t2026-12-11 00:56:00+00\n"
          "2\tcore\tSECRETHASH2\t\\N\n"
          "3\told\tSECRETHASH3\t\\N\n"
          "\\.\n")
LIVE = ("1\thost\tSECRETHASH1\t2026-12-11 01:14:00+00\n"
        "2\tcore\tSECRETHASH2\t2026-12-11 01:13:00+00\n"
        "4\tnew\tSECRETHASH4\t\\N\n")


def test_columns_are_named_and_no_value_is_printed():
    cols, rows = RR.copy_rows(DUMPED)
    assert cols == ["id", "name", "hash", "last_used_at"]
    got = RR.column_diff(cols, rows, RR.copy_rows(LIVE, cols)[1])
    assert got == {"columns": {"last_used_at": 2}, "rows_added": 1, "rows_gone": 1, "rows": 4}
    assert "SECRETHASH" not in json.dumps(got)


def test_a_changed_secret_column_is_named():
    live = LIVE.replace("SECRETHASH1", "OTHER")
    got = RR.column_diff(*RR.copy_rows(DUMPED), RR.copy_rows(live, ["id", "name", "hash", "last_used_at"])[1])
    assert got["columns"] == {"hash": 1, "last_used_at": 2}
    assert "OTHER" not in json.dumps(got)


def test_quoted_column_names_are_read_plain():
    cols, _ = RR.copy_rows('COPY oap.t (id, "user", note) FROM stdin;\n\\.\n')
    assert cols == ["id", "user", "note"]


# ------------------------------------------------------------------------------------------- files, from the archive
def _archive(path, files):
    with tarfile.open(path, "w:", format=tarfile.PAX_FORMAT) as tf:
        d = tarfile.TarInfo("license")
        d.type, d.mode = tarfile.DIRTYPE, 0o700
        tf.addfile(d)
        for rel, data in files.items():
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mode = len(data), 0o600
            tf.addfile(ti, io.BytesIO(data))


def test_files_added_gone_and_changed_are_named(tmp_path):
    arc = str(tmp_path / "set.tar")
    _archive(arc, {"license/license.json": b'{"checked": 1}', "platformlog.db": b"aaa", "keep.txt": b"same",
                   "gone.txt": b"x"})
    live = tmp_path / "live"
    (live / "license").mkdir(parents=True)
    (live / "license").chmod(0o700)
    for rel, data in {"license/license.json": b'{"checked": 2}', "platformlog.db": b"aaaa", "keep.txt": b"same",
                      "new.txt": b"y"}.items():
        p = live / rel
        p.write_bytes(data)
        p.chmod(0o600)
    os.makedirs(live / RR.SKIP_DIRS[0])
    got = RR.file_diff(arc, str(live))
    assert got["added"] == ["new.txt"]
    assert got["gone"] == ["gone.txt"]
    assert got["changed"] == {"license/license.json": ["contents"], "platformlog.db": ["size", "contents"]}
    assert "license" not in got["changed"], "a folder whose files changed is not itself a change"


# ------------------------------------------------------------------------------------------- the whole explain
class Now:
    def __init__(self):
        self.asked = []

    def running(self):
        return {"api": "img-api"}

    def platform_step(self, step, image):
        if step == "db-sums":
            return {"schema": "s", "tables": {"api_keys": "C", "experiments": "a"}}
        return {"entries": 0}

    def folder_step(self, step, part, image):
        return {"tree_sha256": {"files": "1" * 64, "lablynx-one": "9" * 64}[part]}

    def keys_now(self):
        return {"secrets/oap_pepper": "3" * 64}

    def table_detail(self, dump, tables, image):
        self.asked.append(("tables", dump, tuple(tables)))
        return {t: {"columns": {"last_used_at": 1}, "rows_added": 0, "rows_gone": 0, "rows": 2} for t in tables}

    def folder_detail(self, part, archive):
        self.asked.append(("folder", part, archive))
        return {"added": [], "gone": [], "changed": {"platformlog.db": ["size", "contents"]}}


def test_explain_details_every_difference_the_compare_found(tmp_path):
    root = str(tmp_path)
    run = "rx-1"
    os.makedirs(os.path.join(root, "rehearsals", run))
    plan = {"update_id": run, "kind": "backup", "approved_by": "t", "from": {"version": "installed", "images": {}},
            "to": {"version": "installed", "images": {}}, "folders": ["lablynx-one"], "volumes": {},
            "app_services": {"lablynx-one": "oap-app-lablynx-one"}}
    st = {"plan": plan, "fingerprint": "f" * 64, "phase": "done", "done": [],
          "set": {"complete": True, "keys": {"secrets/oap_pepper": "3" * 64}, "counts": {"entries": 0},
                  "db_sums": {"schema": "s", "tables": {"api_keys": "c", "experiments": "a"}},
                  "parts": {"db": {"name": "rx-1-db.dump"}, "files": {"name": "rx-1-files.tar", "tree_sha256": "1" * 64},
                            "lablynx-one": {"name": "rx-1-lablynx-one.tar", "tree_sha256": "2" * 64}}}}
    with open(os.path.join(root, "rehearsals", run, "state.json"), "w") as fh:
        json.dump(st, fh)
    d = Now()
    got = RR.Rehearsal(d, root).explain(run)
    assert got["compare"]["equal"] is True
    assert ("tables", "rx-1-db.dump", ("api_keys",)) in d.asked
    assert ("folder", "lablynx-one", "rx-1-lablynx-one.tar") in d.asked
    assert got["tables"]["api_keys"]["columns"] == {"last_used_at": 1}
    assert got["folders"]["lablynx-one"]["changed"] == {"platformlog.db": ["size", "contents"]}
    assert "files" not in got["folders"]


def test_explain_is_a_command(tmp_path):
    assert RR.main(["--state", str(tmp_path), "explain", "nothing-1"]) == 2


def test_the_rows_task_script_is_python_and_names_only_the_platforms_own_reach():
    src = RR.SwarmKeysDriver.EXPLAIN_SCRIPT
    compile(src, "explain-task", "exec")
    assert "db.pg_tool(p)" in src and "settings.load().db_params()" in src
    assert "print(" not in src, "the rows task prints nothing; its rows go to the shared folder and are removed"


def test_settings_rows_are_named_by_their_setting_name_and_no_other_table_is():
    """5.7 step 1.2: site_config lost a row and changed one; a row that is gone is not a timestamp, so its name is
    needed. site_config's first column is a setting's name (never a secret); only tables named in NAMED_KEYS show
    their keys, and only the keys, never a value."""
    before = ("COPY oap.site_config (name, value, updated_at) FROM stdin;\n"
              "read_only\t1\t2026-12-11 01:09:00+00\naudit_update_hold\t2026-12-11T01:09:30Z\t2026-12-11 01:09:30+00\n"
              "site_name\tLab\t2026-12-10 00:00:00+00\n\\.\n")
    after = "read_only\t0\t2026-12-11 01:12:38+00\nsite_name\tLab\t2026-12-10 00:00:00+00\n"
    cols, b = RR.copy_rows(before)
    got = RR.column_diff(cols, b, RR.copy_rows(after, cols)[1], named=True)
    assert got["keys_gone"] == ["audit_update_hold"] and got["keys_added"] == []
    assert got["keys_changed"] == {"read_only": ["updated_at", "value"]}
    assert "2026-12-11T01:09:30Z" not in json.dumps(got)
    plain = RR.column_diff(cols, b, RR.copy_rows(after, cols)[1])
    assert "keys_gone" not in plain
    assert RR.NAMED_KEYS == ("site_config",)


def test_refused_tries_added_are_shown_by_who_route_and_kind_only():
    """5.7 r57-b4-4 (2026-12-11): a compare named refused_tries with 8 rows added and the API logged no refused key;
    which refusals they are is needed, and a refused try holds no secret (oap/audit/refused.py): who, the route's
    template, the kind, the minute and the count are shown, nothing else."""
    before = ("COPY oap.refused_tries (id, batch_id, minute, who_kind, who_ref, route, kind, team_id, n, first_at, last_at, "
              "overflow, saved_at) FROM stdin;\n1\t1\t2026-12-11 06:00:00+00\tkey\t3\t/api/v2/x\tclosed_route\t\\N\t1\ta\tb\tf\tc\n\\.\n")
    after = ("1\t1\t2026-12-11 06:00:00+00\tkey\t3\t/api/v2/x\tclosed_route\t\\N\t1\ta\tb\tf\tc\n"
             "2\t2\t2026-12-11 06:21:00+00\tsource\t10.0.7.5\t/api/v2/y\tunknown_credential\t\\N\t4\ta\tb\tf\tc\n")
    cols, b = RR.copy_rows(before)
    got = RR.column_diff(cols, b, RR.copy_rows(after, cols)[1], shown=RR.SHOWN_COLUMNS["refused_tries"])
    assert got["added"] == [{"minute": "2026-12-11 06:21:00+00", "who_kind": "source", "who_ref": "10.0.7.5",
                             "route": "/api/v2/y", "kind": "unknown_credential", "n": "4"}]
