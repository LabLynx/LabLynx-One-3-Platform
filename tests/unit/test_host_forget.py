# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""`oap_host forget <app>` clears a REMOVED test application's highest-version mark, so a test that starts
from an older version can run more than once on a server. It refuses on a
validated installation (Charter 14.1), for anything but a sample-* application, without the Host's lock, while a job runs, while the
application is installed and while a unit of it is on the Host's record. It clears that one mark and nothing else, and journals who
cleared what."""
import fcntl
import json
import os
import re
import subprocess
import sys

import pytest

from host_stand_in import APP, HOST_DIR, Server
from oap_host.package import Refused

OTHER = "sample-other"


def locked(server):
    os.makedirs(server.path("var/lib/oap-host"), exist_ok=True)
    fd = os.open(server.path("var/lib/oap-host/lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def installed_and_removed(tmp_path, validated=False):
    """sample-app 1.0.0 installed, updated to 1.0.1 and removed: the Host's mark is 1.0.1, and nothing of it is installed."""
    server = Server(tmp_path, validated=validated)
    p0 = server.seal("1.0.0")
    server.install(p0)
    p1 = server.seal("1.0.1")
    h = server.host()
    h.consider(server.entry(p1, action="update", requested_at="2026-11-02"))
    h.consider(server.entry(p1, action="remove", requested_at="2026-11-03"))
    h = server.host()
    assert APP not in h.state["apps"] and h.state["highest"][APP] == "1.0.1" and not h.state["job"]
    return server


def journal(server):
    with open(server.path("var/lib/oap-host/journal.jsonl"), encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if '"forget"' in line]


def test_the_mark_of_a_removed_sample_is_cleared_and_journaled_and_nothing_else_changes(tmp_path):
    server = installed_and_removed(tmp_path)
    h = server.host()
    h.state["highest"][OTHER] = "2.0.0"
    h.save()
    before = server.host().state
    fd = locked(server)
    try:
        assert server.host().forget(APP, "a-checker", fd) == "1.0.1"
    finally:
        os.close(fd)
    after = server.host().state
    assert APP not in after["highest"] and after["highest"][OTHER] == "2.0.0"
    del before["highest"][APP]
    assert after == before                          # that one mark, and nothing else
    [said] = journal(server)
    assert said["app"] == APP and said["cleared"] == "1.0.1" and said["by"] == "a-checker" and said["at"].endswith("Z")


def test_after_the_clear_the_older_starting_version_installs_again(tmp_path):
    server = installed_and_removed(tmp_path)
    p0 = server.seal("1.0.0")
    h = server.install(p0, requested_at="2026-11-04")
    assert APP not in h.state["apps"] and h.state["pending"][-1]["step"] == "version"      # what the checks hit
    h.consider(server.entry(p0, action="remove", requested_at="2026-11-05"))
    fd = locked(server)
    try:
        server.host().forget(APP, "a-checker", fd)
    finally:
        os.close(fd)
    p0 = server.seal("1.0.0")                       # a refused package is not kept on the server, so it is fetched again
    h = server.install(p0, requested_at="2026-11-06")
    assert h.state["apps"][APP]["version"] == "1.0.0" and h.state["pending"][-1]["result"] == "ok"


def test_no_mark_clears_nothing_and_writes_nothing(tmp_path):
    server = Server(tmp_path)
    fd = locked(server)
    try:
        assert server.host().forget(APP, "a-checker", fd) is None
    finally:
        os.close(fd)
    assert not os.path.exists(server.path("var/lib/oap-host/journal.jsonl")) or journal(server) == []


def refused(server, app=APP, fd=None, why=None):
    own = fd is None
    fd = locked(server) if own else fd
    try:
        with pytest.raises(Refused) as e:
            server.host().forget(app, "a-checker", fd)
    finally:
        if own:
            os.close(fd)
    assert e.value.step == "forget"
    if why:
        assert re.search(why, e.value.reason), e.value.reason
    return e.value.reason


def test_a_validated_installation_refuses_outright(tmp_path):
    server = installed_and_removed(tmp_path, validated=True)
    refused(server, why="validated.*Charter 14.1")
    assert server.host().state["highest"][APP] == "1.0.1"


def test_a_host_json_without_the_validated_setting_counts_as_validated(tmp_path):
    server = installed_and_removed(tmp_path)
    with open(server.path("etc/oap-host/host.json"), encoding="utf-8") as fh:
        conf = json.load(fh)
    del conf["validated"]
    with open(server.path("etc/oap-host/host.json"), "w", encoding="utf-8") as fh:
        json.dump(conf, fh)
    refused(server, why="validated")


@pytest.mark.parametrize("app", ["lablynx-oap", "oap-host", "legacyapp", "sampleapp", "sample-", "Sample-app", "sample-app/../x",
                                 "sample-app\\x2dx", "", None])
def test_only_a_sample_test_application(tmp_path, app):
    server = installed_and_removed(tmp_path)
    h = server.host()
    h.state["highest"]["legacyapp"] = "3.0.0"
    h.save()
    refused(server, app=app, why="test application")
    assert server.host().state["highest"] == {APP: "1.0.1", "legacyapp": "3.0.0"}


def test_without_the_hosts_lock_it_refuses(tmp_path):
    server = installed_and_removed(tmp_path)
    other = os.open(server.path("var/lib/oap-host/lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    held = locked(server)                                   # a pass holds it
    try:
        refused(server, fd=other, why="lock is not held")
    finally:
        os.close(held)
        os.close(other)
    elsewhere = os.open(server.path("journal-not-the-lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        refused(server, fd=elsewhere, why="lock is not held")    # a lock on some other file is not the Host's
    finally:
        os.close(elsewhere)
    refused(server, fd=-1, why="lock is not held")
    assert server.host().state["highest"][APP] == "1.0.1"


def test_while_a_job_runs_it_refuses(tmp_path):
    server = installed_and_removed(tmp_path)
    h = server.host()
    h.state["job"] = {"procedure": "install", "entry": {"app": OTHER}}
    h.save()
    refused(server, why="job is running.*install of %s" % OTHER)
    assert server.host().state["highest"][APP] == "1.0.1"


def test_an_installed_application_is_refused(tmp_path):
    server = Server(tmp_path)
    server.install(server.seal("1.0.0"))
    refused(server, why="is installed.*remove it first")
    assert server.host().state["highest"][APP] == "1.0.0"


def test_a_unit_still_on_the_record_is_refused(tmp_path):
    server = installed_and_removed(tmp_path)
    h = server.host()
    h.state.setdefault("units", {})[APP] = {"run-a": {"kind": "run", "removed": True}}
    h.save()
    refused(server, why="units of %s.*run-a" % APP)
    assert server.host().state["highest"][APP] == "1.0.1"


def cli(server, *args):
    env = dict(os.environ, PYTHONPATH=HOST_DIR, PYTHONDONTWRITEBYTECODE="1", USER="a-checker")
    return subprocess.run([sys.executable, "-m", "oap_host", "--root", server.root] + list(args), capture_output=True, text=True,
                          env=env, timeout=60)


def test_the_command_takes_the_lock_clears_and_says_so(tmp_path):
    server = installed_and_removed(tmp_path)
    done = cli(server, "forget", APP, "--by", "oap-host-forget@sample-app.service")
    assert done.returncode == 0 and "cleared sample-app's highest-version mark, 1.0.1" in done.stdout
    assert APP not in server.host().state["highest"]
    assert journal(server)[-1]["by"] == "oap-host-forget@sample-app.service"
    again = cli(server, "forget", APP)
    assert again.returncode == 0 and "nothing cleared" in again.stdout


def test_the_command_refuses_with_exit_1_and_the_reason(tmp_path):
    server = Server(tmp_path)
    server.install(server.seal("1.0.0"))
    done = cli(server, "forget", APP)
    assert done.returncode == 1 and "remove it first" in done.stdout


