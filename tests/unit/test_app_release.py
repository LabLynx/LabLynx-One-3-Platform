# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A way back after a failed restore of an application's own data folder: `oap_host release-app`.

Two procedures put an application's data folder back: an update that stops the old version (data_change stops_old), when the
new version fails, and a rollback. Each decides by the restore's exit code. A restore that fails leaves the application held
stopped: the version it would have started again is never started on a folder the failed restore may have emptied, after a
boot or for a new key either, and it takes no update or rollback until it is released. The failure's report, the Host's status
and so the Applications screen name the reason, the backup tried and the command. The way back is the units' own
(test_unit_release.py), with no unit named:

  release-app APP --preview                lists the application's backups, newest first, each with what restoring it would
                                           lose and a token;
  release-app APP --backup NAME --confirm TOKEN --by NAME
                                           puts the data folder back from the chosen backup, starts the installed version and
                                           releases it only when it passes its health check;
  release-app APP --as-is --by NAME        restores nothing, and still needs the health check.

A restore or a health check that fails again keeps it held, with the new reason and backup tried. Every attempt and its result
is journaled and reported (the platform's half is tests/unit/test_unit_way_back.py).

Temporary folders only. Nothing is started, and nothing here reaches a live installation.
"""
import fcntl
import json
import os
import subprocess
import sys

import pytest

from host_stand_in import APP, HOST_DIR, Server
from oap_host import package as host_package
from oap_host.package import Refused

COMMAND = "python -m oap_host release-app %s --preview" % APP
STOPS_OLD = {"data_change": "stops_old"}


def service(version):
    return "oap-app@%s--%s.service" % (APP, version)


def write(server, text):
    with open(os.path.join(server.data(), "kept.txt"), "w") as fh:
        fh.write(text)


def kept(server):
    try:
        with open(os.path.join(server.data(), "kept.txt")) as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def emptying_restore(server):
    """The planted fault: the restore empties the data folder and then fails, as a restore that broke halfway would."""
    real = server.run

    def run(name, *args):
        if name == "data_restore" and "data_restore" in server.failing:
            for each in os.listdir(server.data(args[0])):
                os.unlink(os.path.join(server.data(args[0]), each))
            server.ran.append((name,) + args)
            return subprocess.CompletedProcess(args, 1, "", "it was told to fail")
        return real(name, *args)
    server.run = run


def consider(server, version, requested_at, **keys):
    p = server.seal(version, **keys)
    h = server.host()
    h.keys[APP] = "the-applications-key"
    h.consider(server.entry(p, approved_asks=host_package.asks(p.manifest), requested_at=requested_at))
    return h, p


def reports(h):
    return [r for r in h.state["pending"] if not r.get("unit")]


def held_after_update(tmp_path):
    """1.0.0 installed; an update to 1.5.0 that stops the old version works (the data folder backed up while 1.0.0 ran); an update
    to 2.0.0 that stops the old version fails its health check, and the data folder cannot be put back from the backup taken while
    1.5.0 ran, so the application is held stopped on 1.5.0."""
    server = Server(tmp_path)
    emptying_restore(server)
    consider(server, "1.0.0", "2026-11-04")
    write(server, "written on 1.0.0")
    consider(server, "1.5.0", "2026-11-05", **STOPS_OLD)
    write(server, "written on 1.5.0")
    server.unhealthy.add("2.0.0")
    server.failing.add("data_restore")
    h, _p = consider(server, "2.0.0", "2026-11-06", **STOPS_OLD)
    server.unhealthy.discard("2.0.0")
    assert h.state["apps"][APP]["version"] == "1.5.0"
    assert h.state["apps"][APP].get("restore_failed", "").endswith("%s--1.5.0.tar.gz" % APP), "the setup did not hold the application"
    return server


def held_after_rollback(tmp_path):
    """1.0.0, then 2.0.0 beside it (the data folder backed up while 1.0.0 ran); a rollback to 1.0.0 whose restore fails."""
    server = Server(tmp_path)
    emptying_restore(server)
    first = consider(server, "1.0.0", "2026-11-04")[1]
    write(server, "written on 1.0.0")
    consider(server, "2.0.0", "2026-11-05")
    write(server, "changed by 2.0.0")
    server.failing.add("data_restore")
    h = server.host()
    assert h.rollback(first.path, h.rollback_view(first.path)[0]["token"], "A. Admin") == 1
    return server, first


def locked(server):
    fd = os.open(server.path("var/lib/oap-host/lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def release(server, by="A. Person", backup=None, confirm=None, as_is=False):
    fd = locked(server)
    try:
        return server.host().release_app(APP, by, fd, backup=backup, confirm=confirm, as_is=as_is)
    finally:
        os.close(fd)


def preview(server):
    return server.host().units.way_back(APP)


def pick(view, version):
    return next(b for b in view["backups"] if b["taken_while"] == version)


def journal(server):
    with open(server.path("var/lib/oap-host/journal.jsonl"), encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if '"release_app"' in line]


# ------------------------------------------------------------------------------------------------- held, never started

def test_an_update_whose_restore_fails_holds_the_application_and_never_starts_the_old_version(tmp_path):
    server = held_after_update(tmp_path)
    assert not any(APP in s for s in server.running), "the old version was started on a folder its restore did not put back"
    h = server.host()
    last = reports(h)[-1]
    assert (last["result"], last["step"], last["version"]) == ("failed", "data_restore", "2.0.0")
    for text in ("held stopped", "could not be put back", "%s--1.5.0.tar.gz" % APP, COMMAND):
        assert text in last["reason"], (text, last["reason"])
    [held] = h.status()["held"]
    assert (held["app"], held["unit"], held["command"]) == (APP, None, COMMAND)
    assert held["backup_tried"].endswith("%s--1.5.0.tar.gz" % APP) and "after the update to 2.0.0 failed" in held["reason"]
    assert server.route()["version"] == "1.5.0"


def test_a_rollback_whose_restore_fails_holds_the_application_and_never_starts_the_version_it_left(tmp_path):
    server, first = held_after_rollback(tmp_path)
    assert not any(APP in s for s in server.running), "the version the rollback left was started on a folder its restore did not put back"
    h = server.host()
    last = reports(h)[-1]
    assert (last["action"], last["result"], last["step"]) == ("rollback", "failed", "data_restore")
    for text in ("held stopped", "%s--1.0.0.tar.gz" % APP, COMMAND, "was not started"):
        assert text in last["reason"], (text, last["reason"])
    [held] = h.status()["held"]
    assert (held["unit"], held["command"]) == (None, COMMAND) and "in the rollback from 2.0.0" in held["reason"]
    assert h.state["apps"][APP]["version"] == "2.0.0" and h.state["job"] is None
    with pytest.raises(Refused) as got:
        h.rollback_view(first.path)
    assert "held stopped" in got.value.reason and COMMAND in got.value.reason


def test_a_held_application_is_not_started_after_a_boot_for_a_key_or_by_an_update(tmp_path):
    server = held_after_update(tmp_path)
    h = server.host()
    assert h.revive() == [] and not any(APP in s for s in server.running)
    assert not [s for s in h.services_here() if s[0] == APP]
    h, _p = consider(server, "2.1.0", "2026-11-07", **STOPS_OLD)
    assert not any(APP in s for s in server.running)
    last = reports(h)[-1]
    assert (last["result"], last["step"]) == ("refused", "held") and COMMAND in last["reason"]
    entry = dict(app=APP, app_key="a-new-key", sha256=h.state["apps"][APP]["sha256"], action="install")
    ran = len(server.ran)
    h.take_new_key(entry)
    assert not [r for r in server.ran[ran:] if r[0] == "service"], "a held application was restarted for its key"


# ---------------------------------------------------------------------------------------------------------- the way back

def test_the_preview_lists_the_applications_backups_newest_first_with_what_each_would_lose_and_a_token(tmp_path):
    server = held_after_update(tmp_path)
    view = preview(server)
    assert view["unit"] is None and COMMAND in view["held"]
    assert [b["taken_while"] for b in view["backups"]] == ["1.5.0", "1.0.0"]
    newer, older = view["backups"]
    assert newer["tried"] and not older["tried"] and newer["before"] == "2.0.0" and older["before"] == "1.5.0"
    for b in view["backups"]:
        assert "the application %s" % APP in b["would_lose"] and "data folder" in b["would_lose"] and "is lost" in b["would_lose"]
        assert len(b["token"]) == 16
    assert "not the backup the Host tried" in older["would_lose"]
    assert "release-app %s --backup NAME --confirm TOKEN" % APP in view["then"] and "release-app %s --as-is" % APP in view["as_is"]


def test_a_release_puts_the_chosen_backup_back_starts_the_application_and_releases_it_after_its_health_check(tmp_path):
    server = held_after_update(tmp_path)
    server.failing.discard("data_restore")
    older = pick(preview(server), "1.0.0")
    ran = len(server.ran)
    done = release(server, backup=older["backup"], confirm=older["token"])
    assert done == {"app": APP, "unit": None, "backup": older["file"], "restored": True, "by": "A. Person"}
    after = server.ran[ran:]
    restore, health = after.index(("data_restore", APP, older["file"])), after.index(("health", APP, "1.5.0"))
    assert restore < after.index(("service", "start", service("1.5.0"))) < health
    assert kept(server) == "written on 1.0.0" and service("1.5.0") in server.running
    h = server.host()
    assert "restore_failed" not in h.state["apps"][APP] and not h.status()["held"]
    said = reports(h)[-1]
    assert (said["result"], said["step"], said["version"]) == ("ok", "release", "1.5.0")
    assert "A. Person released the application %s" % APP in said["reason"] and older["backup"] in said["reason"]
    [row] = journal(server)
    assert (row["result"], row["backup"], row["restored"], row["by"], row["unit"]) == ("released", older["file"], True, "A. Person", None)
    assert [s for s in h.services_here() if s[0] == APP], "a released application is not started after a boot"


def test_a_second_failed_restore_keeps_the_application_held_and_names_the_backup_tried(tmp_path):
    server = held_after_update(tmp_path)
    older = pick(preview(server), "1.0.0")
    with pytest.raises(Refused) as got:
        release(server, backup=older["backup"], confirm=older["token"])
    assert "held stopped" in got.value.reason and older["backup"] in got.value.reason and "--as-is" in got.value.reason
    h = server.host()
    assert h.state["apps"][APP]["restore_failed"] == older["file"] and not any(APP in s for s in server.running)
    said = reports(h)[-1]
    assert said["result"] == "failed" and "again, when A. Person tried" in said["reason"] and COMMAND in said["reason"]
    [row] = journal(server)
    assert row["result"] == "held" and row["by"] == "A. Person"


def test_an_application_that_fails_its_health_check_after_the_restore_is_not_released(tmp_path):
    server = held_after_update(tmp_path)
    server.failing.discard("data_restore")
    server.unhealthy.add("1.5.0")
    older = pick(preview(server), "1.0.0")
    with pytest.raises(Refused) as got:
        release(server, backup=older["backup"], confirm=older["token"])
    assert "health check" in got.value.reason and "held stopped" in got.value.reason
    h = server.host()
    assert h.state["apps"][APP]["restore_failed"] == older["file"] and service("1.5.0") not in server.running
    assert [r["result"] for r in journal(server)] == ["held"]


def test_as_is_restores_nothing_and_still_needs_the_health_check(tmp_path):
    server, _first = held_after_rollback(tmp_path)
    server.failing.discard("data_restore")
    server.unhealthy.add("2.0.0")
    ran = len(server.ran)
    with pytest.raises(Refused):
        release(server, as_is=True)
    server.unhealthy.discard("2.0.0")
    done = release(server, as_is=True)
    assert done["restored"] is False and done["backup"] is None
    assert not [r for r in server.ran[ran:] if r[0] == "data_restore"] and service("2.0.0") in server.running
    assert [r["result"] for r in journal(server)] == ["held", "released"]


def test_a_release_needs_the_previews_token_a_name_and_the_hosts_lock(tmp_path):
    server = held_after_update(tmp_path)
    server.failing.discard("data_restore")
    older = pick(preview(server), "1.0.0")
    for kw in ({"backup": older["backup"]}, {"backup": older["backup"], "confirm": "0" * 16}, {"backup": "nothing.tar.gz", "confirm": older["token"]}):
        with pytest.raises(Refused):
            release(server, **kw)
    with pytest.raises(Refused) as got:
        release(server, by=" ", backup=older["backup"], confirm=older["token"])
    assert "--by" in got.value.reason
    with pytest.raises(Refused) as got:
        server.host().release_app(APP, "A. Person", -1, backup=older["backup"], confirm=older["token"])
    assert "lock" in got.value.reason
    assert server.host().state["apps"][APP]["restore_failed"] and journal(server) == []


def test_an_application_not_held_has_nothing_to_release(tmp_path):
    server = Server(tmp_path)
    consider(server, "1.0.0", "2026-11-04")
    with pytest.raises(Refused) as got:
        preview(server)
    assert "not held stopped" in got.value.reason


def test_the_command_line_previews_and_refuses_as_stated(tmp_path):
    server = held_after_update(tmp_path)
    env = dict(os.environ, PYTHONPATH=HOST_DIR, PYTHONDONTWRITEBYTECODE="1")
    run = lambda *a: subprocess.run([sys.executable, "-m", "oap_host", "--root", server.root] + list(a),  # noqa: E731
                                    capture_output=True, text=True, env=env, timeout=60)
    shown = run("release-app", APP, "--preview")
    assert shown.returncode == 0, shown.stdout + shown.stderr
    view = json.loads(shown.stdout)
    assert [b["taken_while"] for b in view["backups"]] == ["1.5.0", "1.0.0"] and COMMAND in view["held"]
    no_name = run("release-app", APP, "--as-is")
    assert no_name.returncode == 1 and "--by" in no_name.stdout
    no_token = run("release-app", APP, "--backup", view["backups"][0]["backup"], "--by", "A. Person")
    assert no_token.returncode == 1 and "--preview" in no_token.stdout
    status = json.loads(run("status").stdout)
    assert [(x["app"], x["unit"], x["command"]) for x in status["held"]] == [(APP, None, COMMAND)]
