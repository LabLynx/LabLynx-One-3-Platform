# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An application's root step, oap/deploy/oap-app-step.py: what it does with what it is given, and what it refuses.

The step runs as root and LabLynx OAP Host, which has no root, starts it. So what it is given is untrusted, and every part
is held to a strict shape before anything is written. Temporary folders stand in for /etc/systemd/system and host.json;
the service manager is never asked to reload, and nothing here needs root.
"""
import importlib.util
import io
import json
import os
import tarfile

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(HERE, "deploy", "oap-app-step.py")
if not os.path.exists(SCRIPT):
    pytest.skip("a published copy: the deploy folder is not part of it", allow_module_level=True)

SPEC = importlib.util.spec_from_file_location("oap_app_step", SCRIPT)
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)


@pytest.fixture
def bench(tmp_path):
    host_json = tmp_path / "host.json"
    host_json.write_text(json.dumps({"limits": {"memory_mb": 2048, "tasks": 512}}))
    units = tmp_path / "units"
    units.mkdir()
    return str(host_json), str(units)


def test_limits_are_written_for_that_one_instance(bench):
    host_json, units = bench
    S.limits(["node", "sample-app--1.0.0", "1024", "256"], host_json, units)
    with open(os.path.join(units, "oap-app-node@%s.service.d" % "sample-app--1.0.0", "60-oap-limits.conf"), encoding="utf-8") as fh:
        assert fh.read() == "[Service]\nMemoryMax=1024M\nTasksMax=256\n"


@pytest.mark.parametrize("memory, tasks", [("4096", "128"), ("512", "513")])
def test_limits_beyond_the_servers_ceiling_are_refused(bench, memory, tasks):
    host_json, units = bench
    with pytest.raises(S.Bad):
        S.limits(["python", "sample-app--1.0.0", memory, tasks], host_json, units)
    assert os.listdir(units) == []


def test_with_no_ceiling_in_host_json_the_templates_own_holds(bench, tmp_path):
    _host_json, units = bench
    plain = tmp_path / "plain.json"
    plain.write_text("{}")
    with pytest.raises(S.Bad):
        S.limits(["python", "sample-app--1.0.0", "1024", "128"], str(plain), units)
    S.limits(["python", "sample-app--1.0.0", "512", "128"], str(plain), units)


BAD = [["ruby", "sample-app--1.0.0", "1", "1"], ["python", "../x--1.0.0", "1", "1"], ["python", "sample-app", "1", "1"],
       ["python", "sample-app--1.0.0", "0", "1"], ["python", "sample-app--1.0.0", "1M", "1"], ["python", "sample-app--1.0.0", "1"],
       ["python", "Sample--1.0.0", "1", "1"], ["python", "sample-app--1.0.0\nExecStart=/bin/sh", "1", "1"]]


@pytest.mark.parametrize("parts", BAD, ids=range(len(BAD)))
def test_anything_out_of_shape_is_refused_before_anything_is_written(bench, parts):
    host_json, units = bench
    with pytest.raises(S.Bad):
        S.limits(parts, host_json, units)
    assert os.listdir(units) == []


def test_a_step_that_does_not_exist_is_refused(capsys):
    assert S.main(["shell:rm -rf /"]) == 1
    assert "no step" in capsys.readouterr().err


# ------------------------------------------------------------------------------------------- one account, and the data

def test_an_application_has_one_account_and_the_host_names_the_same_one():
    from host_stand_in import Host
    for app in ("sample-app", "a" * 64, "abcdefghijklmnopqrstuvwxyz-abc"):
        assert S.account_of(app) == Host.account(app) and len(S.account_of(app)) <= 32
    assert S.account_of("a" * 64) != S.account_of("a" * 63)


@pytest.fixture
def folders(tmp_path):
    data, kept = tmp_path / "apps", tmp_path / "backups"
    (data / "sample-app" / "inner").mkdir(parents=True)
    (data / "sample-app" / "secrets.json").write_text("written by one")
    os.chmod(data / "sample-app" / "secrets.json", 0o600)
    (data / "sample-app" / "inner" / "more.txt").write_text("more")
    return str(data), str(kept)


def test_a_backup_and_a_restore_put_the_folder_back_as_it_was(folders):
    data, kept = folders
    S.backup(["sample-app", "sample-app--1.0.0.tar.gz"], data, kept)
    assert oct(os.stat(os.path.join(kept, "sample-app--1.0.0.tar.gz")).st_mode & 0o777) == "0o600"
    with open(os.path.join(data, "sample-app", "secrets.json"), "w", encoding="utf-8") as fh:
        fh.write("changed by two")
    with open(os.path.join(data, "sample-app", "new.txt"), "w", encoding="utf-8") as fh:
        fh.write("only two wrote this")
    S.restore(["sample-app", "sample-app--1.0.0.tar.gz"], data, kept)
    folder = os.path.join(data, "sample-app")
    assert sorted(os.listdir(folder)) == ["inner", "secrets.json"]
    with open(os.path.join(folder, "secrets.json"), encoding="utf-8") as fh:
        assert fh.read() == "written by one"
    assert oct(os.stat(os.path.join(folder, "secrets.json")).st_mode & 0o777) == "0o600"


@pytest.mark.skipif(os.geteuid() == 0, reason="root looks up any folder, so the server's case cannot be made")
def test_a_restore_works_when_its_owner_cannot_look_up_the_folder_above(folders, monkeypatch):
    """On the server the folder of all applications is the Host's, 0700, so the folder's owner, who does the restore, cannot
    look its own folder up by path. tarfile's data filter resolves the destination's real path, and Python 3.14 refuses
    one it cannot look up: every unit's restore failed on the demo server with "the backup could not be put back whole"
    and left the folder empty (task 751, 2026-11-07)."""
    data, kept = folders
    S.backup(["sample-app", "sample-app--1.0.0.tar.gz"], data, kept)
    os.unlink(os.path.join(data, "sample-app", "secrets.json"))
    real_open = S.open_folder

    def opened_then_closed_above(path, owner=None):
        fd = real_open(path, owner)
        if path == os.path.join(data, "sample-app"):
            os.chmod(data, 0)                           # as /var/lib/oap-apps is to a unit's or an application's account
        return fd
    monkeypatch.setattr(S, "open_folder", opened_then_closed_above)
    try:
        S.restore(["sample-app", "sample-app--1.0.0.tar.gz"], data, kept)
    finally:
        os.chmod(data, 0o700)
    folder = os.path.join(data, "sample-app")
    assert sorted(os.listdir(folder)) == ["inner", "secrets.json"]
    with open(os.path.join(folder, "secrets.json"), encoding="utf-8") as fh:
        assert fh.read() == "written by one"


def _hostile_backup(kept, member):
    os.makedirs(kept, exist_ok=True)
    path = os.path.join(kept, "sample-app--1.0.0.tar.gz")
    with tarfile.open(path, "w:gz") as tar:
        if member.isreg():
            tar.addfile(member, io.BytesIO(b"x" * member.size))
        else:
            tar.addfile(member)
    os.chmod(path, 0o600)


def _member(name, kind=tarfile.REGTYPE, link="", mode=0o644):
    m = tarfile.TarInfo(name)
    m.type, m.linkname, m.mode, m.size = kind, link, mode, 1 if kind == tarfile.REGTYPE else 0
    return m


@pytest.mark.parametrize("member", [_member("../outside.txt"), _member("/abs.txt"), _member("inner/../../outside.txt"),
                                    _member("l", tarfile.SYMTYPE, "/etc"), _member("l", tarfile.SYMTYPE, "../.."),
                                    _member("l", tarfile.SYMTYPE, "inner/../.."), _member("h", tarfile.LNKTYPE, "../x"),
                                    _member("dev", tarfile.CHRTYPE), _member("fifo", tarfile.FIFOTYPE)],
                         ids=["dotdot", "absolute", "dotdot-inside", "link-absolute", "link-up", "link-up-inside",
                              "hardlink-up", "device", "fifo"])
def test_a_restore_refuses_a_backup_that_reaches_outside_the_folder_or_is_not_plain_data(folders, tmp_path, member):
    data, kept = folders
    _hostile_backup(kept, member)
    with pytest.raises(S.Bad):
        S.restore(["sample-app", "sample-app--1.0.0.tar.gz"], data, kept)
    assert not os.path.lexists(os.path.join(data, "outside.txt")) and not os.path.lexists(str(tmp_path / "outside.txt"))


def test_a_restore_keeps_a_link_inside_the_folder_and_drops_set_id_bits(folders):
    data, kept = folders
    folder = os.path.join(data, "sample-app")
    os.symlink("inner/more.txt", os.path.join(folder, "more-link"))
    os.chmod(os.path.join(folder, "secrets.json"), 0o4755)
    S.backup(["sample-app", "sample-app--1.0.0.tar.gz"], data, kept)
    S.restore(["sample-app", "sample-app--1.0.0.tar.gz"], data, kept)
    assert os.readlink(os.path.join(folder, "more-link")) == "inner/more.txt"
    assert os.stat(os.path.join(folder, "secrets.json")).st_mode & 0o7777 == 0o755


def test_a_data_folder_that_is_a_link_is_refused(folders, tmp_path):
    data, kept = folders
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(str(elsewhere), os.path.join(data, "linked-app"))
    with pytest.raises(S.Bad):
        S.backup(["linked-app", "linked-app--1.0.0.tar.gz"], data, kept)
    with pytest.raises(S.Bad):
        S.restore(["linked-app", "linked-app--1.0.0.tar.gz"], data, kept)


@pytest.mark.parametrize("name", ["other-app--1.0.0.tar.gz", "sample-app--1.0.0.tar", "../sample-app--1.0.0.tar.gz", "sample-app--x.tar.gz"])
def test_a_backup_is_named_for_its_own_application(folders, name):
    data, kept = folders
    with pytest.raises(S.Bad):
        S.backup(["sample-app", name], data, kept)


def test_a_restore_with_no_backup_changes_nothing(folders):
    data, kept = folders
    with pytest.raises(S.Bad):
        S.restore(["sample-app", "sample-app--9.0.0.tar.gz"], data, kept)
    assert sorted(os.listdir(os.path.join(data, "sample-app"))) == ["inner", "secrets.json"]


# ------------------------------------------------------------------------------- the write-lock credential (R115 (4))
def test_only_cores_instance_is_handed_the_write_lock_credential():
    """#103 R115 (4), #111 R72 (1): the credential stays in its protected place, root's, and the service manager hands it,
    read-only, to Core's instance (lablynx-one) alone. Every other application's drop-in names only its own account."""
    core = S.account_dropin("lablynx-one", S.account_of("lablynx-one"))
    assert core == ("[Service]\nUser=oap-app-lablynx-one\nGroup=oap-app-lablynx-one\n"
                    "LoadCredential=oap-write-lock:/etc/oap/write-lock/credential\n"
                    "Environment=OAP_WRITE_LOCK_CREDENTIAL_FILE=%d/oap-write-lock\n")
    for app in ("sample-app", "lablynx-one-notebook", "lablynx", "lablynx-onex", "entries"):
        text = S.account_dropin(app, S.account_of(app))
        assert text == "[Service]\nUser=%s\nGroup=%s\n" % (S.account_of(app), S.account_of(app))
        assert "write-lock" not in text and "LoadCredential" not in text
    # the place the step reads is the one the templates keep out of every application's sight
    for name in ("oap-app@.service", "oap-app-node@.service"):
        with open(os.path.join(HERE, "deploy", name), encoding="utf-8") as fh:
            assert "InaccessiblePaths=-/etc/oap " in fh.read()
    assert S.WRITE_LOCK_CREDENTIAL.startswith("/etc/oap/")
