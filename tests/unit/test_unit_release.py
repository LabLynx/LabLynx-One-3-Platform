# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A way back after a failed restore: `oap_host release-unit`.

The Host holds a unit stopped when its folder could not be put back, so it never runs on a folder the new version changed or a
failed restore emptied. Every report about it, the Host's status and so the Applications screen name the reason, the backup the
Host tried and the command to run. The command:

  release-unit APP UNIT --preview      lists the unit's backups, newest first, each with the version it was taken under, the
                                       update it was taken before, what restoring it would lose and a token;
  release-unit APP UNIT --backup NAME --confirm TOKEN --by NAME
                                       puts the folder back from the chosen backup, starts the unit on its application's version
                                       and releases it only when it passes its health check;
  release-unit APP UNIT --as-is --by NAME
                                       the person put the folder back by hand: nothing is restored, and the unit is still
                                       released only when it passes its health check.

A restore or a health check that fails again keeps the unit held, with the new reason and the backup tried. Under the Host's lock,
with no job running, with a name. Every attempt and its result is journaled and reported, so it reaches the platform's audit log
(the platform's half is tests/unit/test_unit_way_back.py).

Temporary folders only. Nothing is started, and nothing here reaches a live installation.
"""
import fcntl
import json
import os
import subprocess
import sys

import pytest

from host_stand_in import APP, HOST_DIR
from oap_host.package import Refused
from test_units import host_server, install_with, sealed, service_of, unit_reports, unit_row, with_units

COMMAND = "python -m oap_host release-unit %s a --preview" % APP


def locked(server):
    os.makedirs(server.path("var/lib/oap-host"), exist_ok=True)
    fd = os.open(server.path("var/lib/oap-host/lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def rows():
    return [unit_row("a", keys=False), unit_row("b", at="2026-11-04T10:30:00", keys=False)]


def write(server, text):
    with open(server.path("var/lib/oap-apps/%s--a/kept.txt" % APP), "w") as fh:
        fh.write(text)


def kept(server):
    with open(server.path("var/lib/oap-apps/%s--a/kept.txt" % APP)) as fh:
        return fh.read()


def held_stopped(tmp_path):
    """1.0.0 installed with units a and b; an update to 1.5.0 works (a's folder backed up while 1.0.0 ran); an update to 2.0.0 fails
    at unit b, and unit a's folder cannot be put back from the backup taken while 1.5.0 ran, so a is held stopped."""
    server = host_server(tmp_path)
    install_with(server, [unit_row("a"), unit_row("b", at="2026-11-04T10:30:00")])
    write(server, "written on 1.0.0")
    server.host().consider(with_units(server, sealed(server, "1.5.0"), rows(), requested_at="2026-11-05"))
    assert server.host().state["apps"][APP]["version"] == "1.5.0"
    write(server, "written on 1.5.0")
    server.unhealthy.add("%s--2.0.0--b" % APP)
    server.failing.add("unit_restore")
    server.host().consider(with_units(server, sealed(server, "2.0.0"), rows(), requested_at="2026-11-06"))
    h = server.host()
    assert h.state["apps"][APP]["version"] == "1.5.0"
    assert h.state["units"][APP]["a"].get("restore_failed", "").endswith("%s--a--1.5.0.tar.gz" % APP), "the setup did not hold unit a"
    assert not any("--a.service" in s for s in server.running)
    server.unhealthy.discard("%s--2.0.0--b" % APP)
    return server


def journal(server):
    with open(server.path("var/lib/oap-host/journal.jsonl"), encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if '"release_unit"' in line]


def preview(server, unit="a"):
    return server.host().units.way_back(APP, unit)


def pick(view, version):
    return next(b for b in view["backups"] if b["taken_while"] == version)


def release(server, unit="a", by="A. Person", backup=None, confirm=None, as_is=False):
    fd = locked(server)
    try:
        return server.host().release_unit(APP, unit, by, fd, backup=backup, confirm=confirm, as_is=as_is)
    finally:
        os.close(fd)


def next_pass(server, version="1.5.0"):
    h = server.host()
    h.consider(with_units(server, sealed(server, version), rows()))
    return h


def test_a_held_unit_is_named_with_its_reason_the_backup_tried_and_the_command_everywhere(tmp_path):
    server = held_stopped(tmp_path)
    h = server.host()
    said = [r for r in unit_reports(h, "a") if r["result"] != "ok"][-1]
    for text in ("held stopped", "could not be put back", "%s--a--1.5.0.tar.gz" % APP, COMMAND):
        assert text in said["reason"], (text, said["reason"])
    whole = [r for r in h.state["pending"] if not r.get("unit") and r["result"] == "failed"][-1]
    assert COMMAND in whole["reason"]
    [held] = h.status()["held"]
    assert (held["app"], held["unit"], held["command"]) == (APP, "a", COMMAND)
    assert held["backup_tried"].endswith("%s--a--1.5.0.tar.gz" % APP) and "could not be put back" in held["reason"]
    # the next pass keeps it stopped and says the same
    h = next_pass(server)
    assert not any("--a.service" in s for s in server.running)
    assert COMMAND in unit_reports(h, "a")[-1]["reason"]


def test_the_preview_lists_the_backups_newest_first_with_what_each_would_lose_and_a_token(tmp_path):
    server = held_stopped(tmp_path)
    view = preview(server)
    assert [b["taken_while"] for b in view["backups"]] == ["1.5.0", "1.0.0"]
    newer, older = view["backups"]
    assert newer["tried"] and not older["tried"] and newer["before"] == "2.0.0" and older["before"] == "1.5.0"
    assert newer["at"] and older["at"]
    for b in view["backups"]:
        assert "is lost" in b["would_lose"] and "while %s was running" % b["taken_while"] in b["would_lose"] and len(b["token"]) == 16
    assert "not the backup the Host tried" in older["would_lose"] and "not the backup" not in newer["would_lose"]
    assert newer["token"] != older["token"] and COMMAND in view["held"]
    assert "--backup NAME --confirm TOKEN" in view["then"] and "--as-is" in view["as_is"]


def test_a_release_puts_the_chosen_backup_back_starts_the_unit_and_releases_it_after_its_health_check(tmp_path):
    server = held_stopped(tmp_path)
    server.failing.discard("unit_restore")
    write(server, "emptied by the failed restore")
    older = pick(preview(server), "1.0.0")
    ran = len(server.ran)
    done = release(server, backup=older["backup"], confirm=older["token"])
    assert done == {"app": APP, "unit": "a", "backup": older["file"], "restored": True, "by": "A. Person"}
    after = server.ran[ran:]
    restore, health = after.index(("unit_restore", "%s--a" % APP, older["file"])), after.index(("health", APP, "1.5.0", "a"))
    assert restore < health, "the unit was checked before its folder was put back"
    assert kept(server) == "written on 1.0.0" and service_of("a", "1.5.0") in server.running
    h = server.host()
    assert "restore_failed" not in h.state["units"][APP]["a"] and not h.status()["held"]
    said = unit_reports(h, "a")[-1]
    assert said["unit_state"] == "running" and said["result"] == "ok" and "A. Person released the unit a" in said["reason"]
    assert older["backup"] in said["reason"] and "passed its health check" in said["reason"]
    [row] = journal(server)
    assert (row["result"], row["backup"], row["restored"], row["by"]) == ("released", older["file"], True, "A. Person") and row["at"]
    ran = len(server.ran)
    next_pass(server)
    assert service_of("a", "1.5.0") in server.running and not [r for r in server.ran[ran:] if r[:2] == ("service", "start")], \
        "the next pass started the released unit again"


def test_a_second_failed_restore_keeps_the_unit_held_and_names_the_backup_tried(tmp_path):
    server = held_stopped(tmp_path)
    older = pick(preview(server), "1.0.0")
    with pytest.raises(Refused) as got:
        release(server, backup=older["backup"], confirm=older["token"])
    assert "held stopped" in got.value.reason and older["backup"] in got.value.reason and "--as-is" in got.value.reason
    h = server.host()
    assert h.state["units"][APP]["a"]["restore_failed"] == older["file"]
    assert not any("--a.service" in s for s in server.running)
    said = unit_reports(h, "a")[-1]
    assert said["result"] == "failed" and "again, when A. Person tried" in said["reason"] and COMMAND in said["reason"]
    [row] = journal(server)
    assert row["result"] == "held" and row["by"] == "A. Person" and "could not be put back" in row["reason"]
    next_pass(server)
    assert not any("--a.service" in s for s in server.running)


def test_a_unit_that_fails_its_health_check_after_the_restore_is_not_released(tmp_path):
    server = held_stopped(tmp_path)
    server.failing.discard("unit_restore")
    server.unhealthy.add("%s--a" % APP)
    newer = pick(preview(server), "1.5.0")
    with pytest.raises(Refused) as got:
        release(server, backup=newer["backup"], confirm=newer["token"])
    assert "did not become healthy" in got.value.reason and "was put back from %s" % newer["backup"] in got.value.reason
    assert kept(server) == "written on 1.5.0", "the restore itself was not made"
    h = server.host()
    assert h.state["units"][APP]["a"].get("restore_failed") and not any("--a.service" in s for s in server.running)
    assert journal(server)[-1]["result"] == "held" and unit_reports(h, "a")[-1]["result"] == "failed"


def test_a_release_needs_the_previews_token_for_the_backup_it_names(tmp_path):
    server = held_stopped(tmp_path)
    server.failing.discard("unit_restore")
    view = preview(server)
    newer, older = pick(view, "1.5.0"), pick(view, "1.0.0")
    ran = len(server.ran)
    for backup, token, words in ((None, None, "--preview"), (older["backup"], None, "--preview"), (older["backup"], newer["token"], "not the one"),
                                 ("nothing.tar.gz", older["token"], "no backup nothing.tar.gz")):
        with pytest.raises(Refused) as got:
            release(server, backup=backup, confirm=token)
        assert words in got.value.reason
    assert server.ran[ran:] == [] and not journal(server), "a refusal before anything was tried restored or journaled something"
    assert server.host().state["units"][APP]["a"].get("restore_failed")


def test_a_token_from_before_another_attempt_is_stale(tmp_path):
    server = held_stopped(tmp_path)
    older = pick(preview(server), "1.0.0")
    with pytest.raises(Refused):
        release(server, backup=older["backup"], confirm=older["token"])        # fails: unit_restore still fails
    server.failing.discard("unit_restore")
    with pytest.raises(Refused) as got:
        release(server, backup=older["backup"], confirm=older["token"])
    assert "not the one" in got.value.reason
    again = pick(preview(server), "1.0.0")
    assert release(server, backup=again["backup"], confirm=again["token"])["restored"] is True


def test_as_is_restores_nothing_and_still_needs_the_health_check(tmp_path):
    server = held_stopped(tmp_path)
    write(server, "put back by hand")
    server.unhealthy.add("%s--a" % APP)
    with pytest.raises(Refused) as got:
        release(server, as_is=True)
    assert "did not become healthy" in got.value.reason and server.host().state["units"][APP]["a"].get("restore_failed")
    server.unhealthy.discard("%s--a" % APP)
    ran = len(server.ran)
    done = release(server, as_is=True)
    assert done["restored"] is False and not [r for r in server.ran[ran:] if r[0] == "unit_restore"]
    assert kept(server) == "put back by hand" and service_of("a", "1.5.0") in server.running
    assert [r["result"] for r in journal(server)] == ["held", "released"]
    assert "nothing was restored" in unit_reports(server.host(), "a")[-1]["reason"]


def test_a_unit_not_held_stopped_has_nothing_to_release(tmp_path):
    server = held_stopped(tmp_path)
    for unit, words in (("b", "nothing to release"), ("nobody", "no unit nobody")):
        with pytest.raises(Refused) as got:
            release(server, unit=unit, as_is=True)
        assert words in got.value.reason
    assert not journal(server)


def test_a_release_needs_a_name(tmp_path):
    server = held_stopped(tmp_path)
    with pytest.raises(Refused) as got:
        release(server, by=" ", as_is=True)
    assert "--by" in got.value.reason and server.host().state["units"][APP]["a"].get("restore_failed")


def test_a_release_needs_the_hosts_lock(tmp_path):
    server = held_stopped(tmp_path)
    fd = os.open(server.path("var/lib/oap-host/other"), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        with pytest.raises(Refused) as got:
            server.host().release_unit(APP, "a", "A. Person", fd, as_is=True)
    finally:
        os.close(fd)
    assert "lock is not held" in got.value.reason and server.host().state["units"][APP]["a"].get("restore_failed")


def test_no_release_while_a_job_runs(tmp_path):
    server = held_stopped(tmp_path)
    h = server.host()
    h.state["job"] = {"procedure": "update", "entry": {"app": APP}}
    h.save()
    with pytest.raises(Refused) as got:
        release(server, as_is=True)
    assert "a job is running" in got.value.reason


def test_the_command_line_previews_and_releases(tmp_path):
    """The real command line: the Host's own commands stand in by host.json, so a health check run there needs a stand-in that
    answers; here the release is refused for its health check, which proves the command reaches it, and --preview is read whole."""
    server = held_stopped(tmp_path)
    env = dict(os.environ, PYTHONPATH=HOST_DIR, PYTHONDONTWRITEBYTECODE="1")
    run = lambda *a: subprocess.run([sys.executable, "-m", "oap_host", "--root", server.root] + list(a),  # noqa: E731
                                    capture_output=True, text=True, env=env, timeout=60)
    shown = run("release-unit", APP, "a", "--preview")
    assert shown.returncode == 0, shown.stdout + shown.stderr
    view = json.loads(shown.stdout)
    assert [b["taken_while"] for b in view["backups"]] == ["1.5.0", "1.0.0"] and COMMAND in view["held"]
    no_name = run("release-unit", APP, "a", "--as-is")
    assert no_name.returncode == 1 and "--by" in no_name.stdout
    no_token = run("release-unit", APP, "a", "--backup", view["backups"][0]["backup"], "--by", "A. Person")
    assert no_token.returncode == 1 and "--preview" in no_token.stdout
    status = json.loads(run("status").stdout)
    assert [(x["app"], x["unit"], x["command"]) for x in status["held"]] == [(APP, "a", COMMAND)]
