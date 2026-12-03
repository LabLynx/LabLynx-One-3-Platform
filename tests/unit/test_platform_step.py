# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The platform's own update steps, on a scratch database: read-only on and off, the record counts, and a
backup that really restores, audit chain included. Nothing here needs the API, because an update has to be
finished or undone while the API is down.

The Host shares one folder with these steps and names a backup by a plain name. A restore takes only a backup the
platform made itself, kept in a folder only the platform's account can open, with the digest recorded when it was
made. Anything else is refused before the database is touched: a file the Host wrote, a backup changed since, a link,
or a backup folder another account could write."""
import json
import os
import re
import shutil

import pytest

from oap import cli, db
from oap import platform_step as S
from oap.db import scratch


@pytest.fixture
def scratch_params(base_params):
    with scratch.scratch(base_params, suffix="step_%d" % os.getpid()) as name:
        yield scratch.params_for(base_params, name)


def value(params, sql):
    con = db.connect(params)
    try:
        return con.run(sql)[0][0]
    finally:
        con.close()


def test_read_only_turns_on_and_off(scratch_params):
    read = "SELECT value FROM oap.site_config WHERE name = 'read_only'"
    S.read_only(scratch_params, True)
    assert value(scratch_params, read) == "1"
    S.read_only(scratch_params, False)
    assert value(scratch_params, read) == "0"


def test_counts_name_what_a_person_would_lose(scratch_params, tmp_path):
    S.run(scratch_params, "counts", str(tmp_path), None)
    with open(tmp_path / "counts.json") as fh:
        found = json.load(fh)
    assert set(found) == {"entries", "items", "people", "teams", "files"}
    assert all(isinstance(v, int) for v in found.values())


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


def teams_named(params, name):
    return value(params, "SELECT count(*) FROM oap.teams WHERE name = '%s'" % name)


def add_team(params, name):
    con = db.connect(params)
    try:
        con.run("INSERT INTO oap.teams (name) VALUES (:n)", n=name)
    finally:
        con.close()


def test_a_backup_brings_the_database_back_and_the_chain_verifies(scratch_params, shared, keep):
    con = db.connect(scratch_params)
    con.run("INSERT INTO oap.teams (name) VALUES ('Before')")
    con.run("SELECT oap.audit_append(CAST('{\"actor_kind\": \"system\", \"category\": \"test.before\"}' AS jsonb))")
    con.close()
    S.run(scratch_params, "backup:before.db", shared, keep)
    assert os.path.getsize(os.path.join(keep, "dumps", "before.db")) > 0
    assert os.listdir(shared) == []                                     # nothing of the backup lands where the Host can see it
    add_team(scratch_params, "After")
    assert teams_named(scratch_params, "After") == 1
    S.run(scratch_params, "restore:before.db", shared, keep)
    assert teams_named(scratch_params, "After") == 0
    assert teams_named(scratch_params, "Before") == 1
    from oap.audit import verify as V
    pool = db.Pool(scratch_params, size=1)
    try:
        with pool.tx(readonly=True) as tx:
            assert V.verify(tx)["ok"] is True
    finally:
        pool.close()


@pytest.mark.parametrize("step", ["backup:../outside", "restore:/etc/passwd", "backup:", "restore:a/b", "shell", "backup:-x"])
def test_a_step_cannot_be_pointed_anywhere_else(scratch_params, shared, keep, step):
    with pytest.raises(S.StepError):
        S.run(scratch_params, step, shared, keep)


def test_backup_records_its_digest_and_keeps_the_files_to_the_platform(scratch_params, shared, keep):
    import hashlib
    S.run(scratch_params, "backup:one.db", shared, keep)
    with open(os.path.join(keep, "digests", "one.db.json")) as fh:
        record = json.load(fh)
    with open(os.path.join(keep, "dumps", "one.db"), "rb") as fh:
        assert record["sha256"] == hashlib.sha256(fh.read()).hexdigest()
    assert record["name"] == "one.db" and record["size"] == os.path.getsize(os.path.join(keep, "dumps", "one.db"))
    for path in (os.path.join(keep, "dumps"), os.path.join(keep, "digests")):
        assert os.stat(path).st_mode & 0o777 == 0o700
    for path in (os.path.join(keep, "dumps", "one.db"), os.path.join(keep, "digests", "one.db.json")):
        assert os.stat(path).st_mode & 0o077 == 0


def test_a_file_the_host_wrote_is_never_restored(scratch_params, shared, keep):
    """The hole this closes: the Host writes a dump of its choosing into the folder it shares with the step and names it.
    Here the file is a genuine dump, which is the strongest case: even real SQL from the Host's side is refused."""
    S.run(scratch_params, "backup:genuine.db", shared, keep)
    shutil.copy(os.path.join(keep, "dumps", "genuine.db"), os.path.join(shared, "planted.db"))
    add_team(scratch_params, "Kept")
    with pytest.raises(S.StepError, match="no backup of that name"):
        S.run(scratch_params, "restore:planted.db", shared, keep)
    assert teams_named(scratch_params, "Kept") == 1


def test_a_dump_with_no_record_is_never_restored(scratch_params, shared, keep):
    S.run(scratch_params, "backup:genuine.db", shared, keep)
    shutil.copy(os.path.join(keep, "dumps", "genuine.db"), os.path.join(keep, "dumps", "unrecorded.db"))
    add_team(scratch_params, "Kept")
    with pytest.raises(S.StepError, match="no backup of that name"):
        S.run(scratch_params, "restore:unrecorded.db", shared, keep)
    assert teams_named(scratch_params, "Kept") == 1


def test_a_backup_changed_since_it_was_made_is_never_restored(scratch_params, shared, keep):
    S.run(scratch_params, "backup:genuine.db", shared, keep)
    with open(os.path.join(keep, "dumps", "genuine.db"), "r+b") as fh:
        fh.seek(-1, os.SEEK_END)
        last = fh.read(1)
        fh.seek(-1, os.SEEK_END)
        fh.write(bytes([last[0] ^ 1]))
    add_team(scratch_params, "Kept")
    with pytest.raises(S.StepError, match="changed since"):
        S.run(scratch_params, "restore:genuine.db", shared, keep)
    assert teams_named(scratch_params, "Kept") == 1


def test_a_link_in_place_of_a_backup_is_never_followed(scratch_params, shared, keep):
    S.run(scratch_params, "backup:genuine.db", shared, keep)
    shutil.copy(os.path.join(keep, "dumps", "genuine.db"), os.path.join(shared, "elsewhere.db"))
    os.unlink(os.path.join(keep, "dumps", "genuine.db"))
    os.symlink(os.path.join(shared, "elsewhere.db"), os.path.join(keep, "dumps", "genuine.db"))
    with pytest.raises(S.StepError, match="missing"):
        S.run(scratch_params, "restore:genuine.db", shared, keep)


@pytest.mark.parametrize("how", ["group-writable", "the shared folder", "none given"])
def test_a_backup_folder_others_could_open_is_refused(scratch_params, shared, keep, how):
    if how == "group-writable":
        os.chmod(keep, 0o770)
    where = shared if how == "the shared folder" else None if how == "none given" else keep
    for step in ("backup:x.db", "restore:x.db"):
        with pytest.raises(S.StepError):
            S.run(scratch_params, step, shared, where)
    assert not os.path.exists(os.path.join(shared, "dumps"))


def test_counts_replaces_a_link_the_host_planted_rather_than_writing_through_it(scratch_params, shared, keep, tmp_path):
    target = tmp_path / "target"
    target.write_text("untouched")
    os.symlink(str(target), os.path.join(shared, "counts.json"))
    S.run(scratch_params, "counts", shared, keep)
    assert target.read_text() == "untouched"
    assert not os.path.islink(os.path.join(shared, "counts.json"))
    assert os.stat(os.path.join(shared, "counts.json")).st_mode & 0o777 == 0o640


def test_the_staged_step_keeps_backups_where_only_the_platform_can_reach(tmp_path):
    """The unit names a backup folder apart from the shared one and lets the step write it; the install makes it the
    platform account's alone, mode 0700."""
    here = os.path.dirname(os.path.abspath(__file__))
    deploy = os.path.join(here, "..", "..", "deploy")
    if not os.path.exists(os.path.join(deploy, "oap-platform-step@.service")):
        pytest.skip("a published copy: this unit is not part of it")
    unit = open(os.path.join(deploy, "oap-platform-step@.service"), encoding="utf-8").read()
    start = re.search(r"^ExecStart=.*--dir (\S+) --keep (\S+)$", unit, re.M)
    assert start and start.group(1) != start.group(2) and not start.group(2).startswith(start.group(1))
    user = re.search(r"^User=(\S+)$", unit, re.M).group(1)
    assert re.search(r"^ReadWritePaths=.*%s(\s|$)" % re.escape(start.group(2)), unit, re.M)
    install = open(os.path.join(deploy, "INSTALL-oap-host.md"), encoding="utf-8").read()
    assert "install -d -o %s -g %s -m 0700 %s" % (user, user, start.group(2)) in install


def test_the_command_refuses_a_step_it_does_not_know(scratch_params, tmp_path, capsys):
    assert cli.main(["--database", scratch_params["database"], "platform-step", "nothing", "--dir", str(tmp_path)]) == 1
    assert "no such step" in capsys.readouterr().out


def test_an_automatic_rollback_keeps_the_write_lock_time_in_force_and_never_makes_it_later(scratch_params, shared, keep):
    """#103 R115 (6): the time that was in force just before the rollback stays, and the current credential with it."""
    con = db.connect(scratch_params)
    con.run("INSERT INTO oap.write_lock_credentials (salt, token_hash) VALUES (:s, :h)", s=b"s" * 16, h=b"h" * 32)
    con.run("UPDATE oap.write_lock SET writes_until = '2999-01-01Z', credential_id = 1, latest_seen = '2026-01-01Z'")
    con.close()
    S.run(scratch_params, "backup:wl.db", shared, keep)
    con = db.connect(scratch_params)
    con.run("UPDATE oap.write_lock_credentials SET ended_at = now(), ended_why = 'replaced' WHERE id = 1")
    con.run("INSERT INTO oap.write_lock_credentials (salt, token_hash) VALUES (:s, :h)", s=b"t" * 16, h=b"i" * 32)
    con.run("UPDATE oap.write_lock SET writes_until = '2026-02-01Z', credential_id = 2, latest_seen = '2026-03-01Z'")
    con.close()
    S.run(scratch_params, "restore:wl.db", shared, keep)
    assert str(value(scratch_params, "SELECT writes_until FROM oap.write_lock")).startswith("2026-02-01")
    assert value(scratch_params, "SELECT credential_id FROM oap.write_lock") == 2
    assert str(value(scratch_params, "SELECT latest_seen FROM oap.write_lock")).startswith("2026-03-01")
    assert value(scratch_params, "SELECT ended_at IS NOT NULL FROM oap.write_lock_credentials WHERE id = 1") is True
    con = db.connect(scratch_params)
    try:
        assert con.run("INSERT INTO oap.write_lock_credentials (salt, token_hash) VALUES (:s, :h) RETURNING id",
                       s=b"u" * 16, h=b"j" * 32)[0][0] == 3
    finally:
        con.close()


# ---------------------------------------------------------------------- R115 (6): the rollback keeps every recorded time
WL_COLS = ("writes_until, latest_seen, last_issue_at, count_boot, count_mono, waiting, read_only_wanted, "
           "ended_noted_for, credential_id")


def _wl_row(params):
    con = db.connect(params)
    try:
        return con.run("SELECT %s FROM oap.write_lock WHERE id = 1" % WL_COLS)[0]
    finally:
        con.close()


def _wl_set(params, sql, **kw):
    con = db.connect(params)
    try:
        con.run(sql, **kw)
    finally:
        con.close()


def test_an_automatic_rollback_keeps_each_recorded_time_and_resets_none(scratch_params, shared, keep):
    """#103 R115 (6): the recorded times (the time writes end, the latest time seen, the last accepted issue time, the
    counter's start and value, the wait note and the end's one audit note) are the ones in force just before the rollback,
    not the backup's and not reset."""
    _wl_set(scratch_params, "UPDATE oap.write_lock SET writes_until = '2999-01-01Z', latest_seen = '2026-01-01Z', "
            "last_issue_at = '2026-01-01Z', count_boot = 'boot-old', count_mono = 5.0, waiting = false")
    S.run(scratch_params, "backup:wl.times", shared, keep)
    _wl_set(scratch_params, "UPDATE oap.write_lock SET writes_until = '2026-06-01Z', latest_seen = '2026-05-01Z', "
            "last_issue_at = '2026-04-01Z', count_boot = 'boot-now', count_mono = 987.5, waiting = true, "
            "read_only_wanted = true, ended_noted_for = '2026-05-30Z'")
    before = _wl_row(scratch_params)
    S.run(scratch_params, "restore:wl.times", shared, keep)
    after = _wl_row(scratch_params)
    assert after == before, (before, after)


def test_a_cancellation_made_during_the_update_still_applies_after_the_rollback(scratch_params, shared, keep):
    _wl_set(scratch_params, "UPDATE oap.write_lock SET writes_until = '2999-01-01Z'")
    S.run(scratch_params, "backup:wl.cancel", shared, keep)
    _wl_set(scratch_params, "UPDATE oap.write_lock SET writes_until = NULL")          # Core cancelled the window
    S.run(scratch_params, "restore:wl.cancel", shared, keep)
    assert value(scratch_params, "SELECT writes_until FROM oap.write_lock") is None


def test_a_rollback_that_cannot_keep_the_time_leaves_the_installation_locked_and_says_so(scratch_params, shared, keep,
                                                                                         monkeypatch):
    _wl_set(scratch_params, "UPDATE oap.write_lock SET writes_until = '2999-01-01Z'")
    S.run(scratch_params, "backup:wl.fail", shared, keep)
    _wl_set(scratch_params, "UPDATE oap.write_lock SET writes_until = NULL")

    def broken(params, before):
        raise RuntimeError("the keep step failed")
    monkeypatch.setattr(S, "_write_lock_after", broken)
    with pytest.raises(RuntimeError):
        S.run(scratch_params, "restore:wl.fail", shared, keep)
    # the backup's open window must not come back: the value is cleared
    assert value(scratch_params, "SELECT writes_until FROM oap.write_lock") is None
