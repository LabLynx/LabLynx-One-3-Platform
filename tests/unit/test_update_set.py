# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An update's one backup set (#111 R68 (3), (7); oap/update_set.py), on a scratch database and scratch folders.

Proved here: a folder part restores the folder exactly (every path, mode and byte, nothing old and nothing added mixed
in); a part changed since it was made, or one the Host wrote, is never restored; a part whose folder changed while it was
being made is not complete; the clean database restore removes a table, a column and rows a newer version added, which a
pg_restore --clean leaves behind, and the database sums then equal the backup moment's; read_only after the update is
what it was before it, and the audit hold ends with a verification queued."""
import json
import os
import shutil

import pytest

from oap import db
from oap import platform_step as S
from oap import update_set as U
from oap.db import scratch


@pytest.fixture
def scratch_params(base_params):
    with scratch.scratch(base_params, suffix="uset_%d" % os.getpid()) as name:
        yield scratch.params_for(base_params, name)


@pytest.fixture
def shared(tmp_path):
    d = tmp_path / "shared"
    d.mkdir()
    return str(d)


@pytest.fixture
def keep(tmp_path):
    d = tmp_path / "keep"
    d.mkdir(mode=0o700)
    os.chmod(d, 0o700)
    return str(d)


def fill(folder):
    os.makedirs(os.path.join(folder, "ab", "cd"), exist_ok=True)
    with open(os.path.join(folder, "ab", "cd", "abcd0001"), "wb") as fh:
        fh.write(b"first blob")
    with open(os.path.join(folder, "ab", "cd", "abcd0002"), "wb") as fh:
        fh.write(os.urandom(70000))
    os.chmod(os.path.join(folder, "ab", "cd", "abcd0002"), 0o640)
    with open(os.path.join(folder, "top.txt"), "w") as fh:
        fh.write("top")
    os.symlink("ab/cd/abcd0001", os.path.join(folder, "link"))


def test_a_folder_part_restores_the_folder_exactly(tmp_path, shared, keep):
    src = str(tmp_path / "files")
    os.mkdir(src)
    fill(src)
    before = U.tree_sum(U.tree(src))
    U.run(None, "folder-backup:files.tar", shared, keep, src)
    rec = json.load(open(os.path.join(shared, "part-files.tar.json")))
    assert rec["tree_sha256"] == before and rec["entries"] == 6
    # what an update does to the folder: one file changed, one removed, one added, a mode changed
    with open(os.path.join(src, "top.txt"), "w") as fh:
        fh.write("changed by the new version")
    os.remove(os.path.join(src, "ab", "cd", "abcd0001"))
    with open(os.path.join(src, "added-by-update"), "w") as fh:
        fh.write("new")
    os.chmod(os.path.join(src, "ab", "cd", "abcd0002"), 0o600)
    assert U.tree_sum(U.tree(src)) != before
    U.run(None, "folder-restore:files.tar", shared, keep, src)
    assert U.tree_sum(U.tree(src)) == before
    assert not os.path.exists(os.path.join(src, "added-by-update"))
    assert sorted(os.listdir(src)) == ["ab", "link", "top.txt"]


def test_the_same_folder_gives_the_same_archive(tmp_path, shared, keep):
    src = str(tmp_path / "files")
    os.mkdir(src)
    fill(src)
    a = U.backup_folder(keep, "a.tar", src)
    b = U.backup_folder(keep, "b.tar", src)
    assert a["sha256"] == b["sha256"]


def test_an_interrupted_restore_is_finished_by_running_it_again(tmp_path, shared, keep):
    src = str(tmp_path / "files")
    os.mkdir(src)
    fill(src)
    before = U.tree_sum(U.tree(src))
    U.backup_folder(keep, "f.tar", src)
    os.makedirs(os.path.join(src, U.STAGE, "half"))           # left by a restore that stopped part way
    os.makedirs(os.path.join(src, U.ASIDE, "old"))
    with open(os.path.join(src, "top.txt"), "w") as fh:
        fh.write("x")
    U.restore_folder(keep, "f.tar", src)
    assert U.tree_sum(U.tree(src, skip=())) == before


def test_a_changed_part_is_never_restored_and_the_folder_is_left_alone(tmp_path, shared, keep):
    src = str(tmp_path / "files")
    os.mkdir(src)
    fill(src)
    U.backup_folder(keep, "f.tar", src)
    with open(os.path.join(keep, "dumps", "f.tar"), "r+b") as fh:
        fh.seek(600)
        fh.write(b"X")
    with open(os.path.join(src, "top.txt"), "w") as fh:
        fh.write("current")
    now = U.tree_sum(U.tree(src))
    with pytest.raises(S.StepError, match="changed since"):
        U.restore_folder(keep, "f.tar", src)
    with pytest.raises(S.StepError):
        U.check_part(keep, "f.tar")
    assert U.tree_sum(U.tree(src)) == now


def test_a_part_the_host_wrote_is_never_restored(tmp_path, shared, keep):
    src = str(tmp_path / "files")
    os.mkdir(src)
    fill(src)
    U.backup_folder(keep, "f.tar", src)
    shutil.copy(os.path.join(keep, "dumps", "f.tar"), os.path.join(shared, "planted.tar"))
    with pytest.raises(S.StepError, match="no backup of that name"):
        U.run(None, "folder-restore:planted.tar", shared, keep, src)


def test_a_database_dump_is_not_a_folder_part(scratch_params, tmp_path, shared, keep):
    src = str(tmp_path / "files")
    os.mkdir(src)
    S.run(scratch_params, "backup:db.dump", shared, keep)
    with pytest.raises(S.StepError, match="not a folder part"):
        U.restore_folder(keep, "db.dump", src)


def test_a_folder_that_changes_while_it_is_backed_up_is_not_a_complete_part(tmp_path, keep, monkeypatch):
    src = str(tmp_path / "files")
    os.mkdir(src)
    fill(src)
    real = U._tree_of_archive

    def writer_meanwhile(path):
        with open(os.path.join(src, "written-meanwhile"), "w") as fh:
            fh.write("x")
        return real(path)
    monkeypatch.setattr(U, "_tree_of_archive", writer_meanwhile)
    with pytest.raises(S.StepError, match="not complete"):
        U.backup_folder(keep, "f.tar", src)
    assert not os.path.exists(os.path.join(keep, "dumps", "f.tar"))


def run_sql(params, *sql):
    con = db.connect(params)
    try:
        for s in sql:
            con.run(s)
    finally:
        con.close()


def test_the_clean_restore_removes_what_a_newer_version_added(scratch_params, shared, keep):
    run_sql(scratch_params, "INSERT INTO oap.teams (name) VALUES ('Before the update')")
    S.run(scratch_params, "backup:set.db", shared, keep)
    at_backup = U.db_sums(scratch_params)
    # what a newer version's migration does
    run_sql(scratch_params, "CREATE TABLE oap.added_by_update (id int)", "INSERT INTO oap.added_by_update VALUES (1)",
            "ALTER TABLE oap.teams ADD COLUMN added_col text", "INSERT INTO oap.teams (name) VALUES ('During the update')")
    assert U.db_sums(scratch_params) != at_backup
    U.run(scratch_params, "restore-clean:set.db", shared, keep)
    after = U.db_sums(scratch_params)
    assert after["schema"] == at_backup["schema"]
    assert after["tables"] == at_backup["tables"]
    con = db.connect(scratch_params)
    try:
        assert con.run("SELECT to_regclass('oap.added_by_update')")[0][0] is None
        assert con.run("SELECT count(*) FROM oap.teams WHERE name = 'During the update'")[0][0] == 0
    finally:
        con.close()


def test_the_older_restore_cannot_undo_an_update_that_added_a_table(scratch_params, shared, keep):
    """Why the update does not use restore:NAME: pg_restore --clean drops only what the dump names, and dropping the
    schema it names stops at the table the newer version added, so the whole restore is refused."""
    import subprocess
    S.run(scratch_params, "backup:set.db", shared, keep)
    run_sql(scratch_params, "CREATE TABLE oap.added_by_update (id int)")
    with pytest.raises(subprocess.CalledProcessError):
        S.run(scratch_params, "restore:set.db", shared, keep)
    U.run(scratch_params, "restore-clean:set.db", shared, keep)
    con = db.connect(scratch_params)
    try:
        assert con.run("SELECT to_regclass('oap.added_by_update')")[0][0] is None
    finally:
        con.close()


def test_a_failing_clean_restore_leaves_the_database_as_it_was(scratch_params, shared, keep, monkeypatch):
    S.run(scratch_params, "backup:set.db", shared, keep)
    run_sql(scratch_params, "INSERT INTO oap.teams (name) VALUES ('Kept')")
    now = U.db_sums(scratch_params)
    real = U.subprocess.run

    def broken(argv, **kw):
        if argv[0] == "psql":
            kw["input"] = kw["input"] + b"\nSELECT no_such_function();\n"
        return real(argv, **kw)
    monkeypatch.setattr(U.subprocess, "run", broken)
    with pytest.raises(S.StepError, match="as it was before"):
        U.restore_clean(scratch_params, keep, "set.db", shared)
    monkeypatch.setattr(U.subprocess, "run", real)
    assert U.db_sums(scratch_params) == now


@pytest.mark.parametrize("was", [True, False])
def test_read_only_after_the_update_is_what_it_was_before(scratch_params, shared, was):
    S.read_only(scratch_params, was)
    U.run(scratch_params, "read-only-state", shared)
    assert json.load(open(os.path.join(shared, "read-only.json"))) == {"read_only": was}
    S.read_only(scratch_params, True)
    S.hold_audit_checkpoints(scratch_params)
    U.run(scratch_params, "update-end:%s" % ("on" if was else "off"), shared)
    assert U.read_only_state(scratch_params) is was
    con = db.connect(scratch_params)
    try:
        assert con.run("SELECT count(*) FROM oap.site_config WHERE name = :n", n=S.UPDATE_HOLD)[0][0] == 0
        assert con.run("SELECT count(*) FROM oap.jobs WHERE dedupe_key = 'update:audit-verify'")[0][0] == 1
    finally:
        con.close()


@pytest.mark.parametrize("step", ["folder-backup:../x", "folder-restore:/etc", "update-end:maybe", "db-sums:x/../y",
                                  "folder-tree", "nonsense"])
def test_an_update_step_cannot_be_pointed_anywhere_else(scratch_params, shared, keep, step):
    with pytest.raises(S.StepError):
        U.run(scratch_params, step, shared, keep, None if step == "folder-tree" else shared)


def test_an_update_step_reaches_the_database_as_the_owner_only_from_the_owners_secret_file(tmp_path, monkeypatch):
    """oap/cli.py owner_params: the update procedure hands over only the owner's password file; the address and its TLS
    settings stay the platform's own, and a socket installation (peer authentication) takes no password at all."""
    from oap import cli
    pw = tmp_path / "owner"
    pw.write_text("s3cret\n")
    monkeypatch.setenv("OAP_STEP_OWNER_PASSWORD_FILE", str(pw))
    tcp = {"database": "lablynx_one", "user": "oap_rt", "host": "db", "port": 5432, "password": "rt", "_sslmode": "verify-full"}
    got = cli.owner_params(tcp)
    assert got == dict(tcp, user="oap", password=pw.read_text().strip())
    with pytest.raises(SystemExit):
        cli.owner_params({"database": "x", "user": "u", "unix_sock": "/tmp/s/.s.PGSQL.5432"})


# ------------------------------------------------------------- what going back compares, and the lasting record
def test_folder_compare_says_what_going_back_would_lose_and_changes_nothing(tmp_path, shared, keep):
    src = str(tmp_path / "files")
    fill(src)
    U.backup_folder(keep, "u-1-files.tar", src, shared)
    with open(os.path.join(src, "ab", "cd", "abcd0001"), "wb") as fh:
        fh.write(b"changed since")
    with open(os.path.join(src, "new.txt"), "w") as fh:
        fh.write("added since")
    os.unlink(os.path.join(src, "top.txt"))
    before = U.tree_sum(U.tree(src))
    got = U.folder_compare(keep, "u-1-files.tar", src, shared)
    assert got["lost_paths"] == ["ab/cd/abcd0001", "new.txt"] and got["lost"] == 2 and got["comes_back"] == 1
    assert U.tree_sum(U.tree(src)) == before


def test_db_version_reads_the_major_version(scratch_params, shared):
    U.run(scratch_params, "db-version", shared)
    got = json.load(open(os.path.join(shared, "db-version.json")))
    assert got["major"] == got["server_version_num"] // 10000 >= 16


def _rec(**row):
    import base64
    base = {"update_id": "u-rec-1", "result": "ok", "from": "1.0.0", "to": "1.0.1", "approved_by": "John Jones (test)",
            "plan_sha256": "a" * 64, "record_sha256": "b" * 64, "set": {"db": "c" * 64}, "postgres_major": 18}
    base.update(row)
    return base64.urlsafe_b64encode(json.dumps(base).encode()).decode().rstrip("=")


def test_the_update_record_is_one_audit_entry_and_one_report_sent_once(scratch_params, shared):
    """#111 R14, R68 (12): the outcome, its approver, versions, plan and set fingerprints, in the audit log; sending the
    same kept record again writes nothing."""
    assert U.update_record(scratch_params, _rec())["sent"] == "now"
    assert U.update_record(scratch_params, _rec())["sent"] == "before"
    assert U.update_record(scratch_params, _rec(record_sha256="d" * 64, result="rolled_back"))["sent"] == "now"
    con = db.connect(scratch_params)
    try:
        audit = con.run("SELECT category, detail->>'approved_by', detail->>'plan_sha256', detail->>'app' FROM "
                        "oap.audit_events WHERE detail->>'update_id' = 'u-rec-1' ORDER BY id")
        reports = con.run("SELECT app, version, result, approved_by FROM oap.host_reports WHERE step = 'update u-rec-1' "
                          "ORDER BY id")
    finally:
        con.close()
    assert [list(r) for r in audit] == [["package.update", "John Jones (test)", "a" * 64, "lablynx-oap"]] * 2
    assert [list(r) for r in reports] == [["lablynx-oap", "1.0.1", "ok", "John Jones (test)"],
                                          ["lablynx-oap", "1.0.0", "rolled_back", "John Jones (test)"]]


@pytest.mark.parametrize("text", [_rec(update_id="../x"), _rec(result="approved"), _rec(sql="DROP"), "not base64 !",
                                  _rec(approved_by=["a list"])])
def test_an_update_record_that_is_not_one_is_refused(scratch_params, shared, text):
    with pytest.raises(S.StepError):
        U.update_record(scratch_params, text)
