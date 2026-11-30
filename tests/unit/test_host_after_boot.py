# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Task 773: after a boot, or a restart of the Host itself, the Host starts every installed application and unit that should
be running and is not, checks it is healthy and reports it. It leaves running ones alone, and never starts a stopped unit or a
removed application. The demo server rebooted on 2026-11-05 and the sample application stayed down for three hours."""
import json
import subprocess
import sys

import pytest

from host_stand_in import APP
from test_units import host_server, install_with, service_of, unit_row

APP_UNIT = "oap-app@%s--1.0.0.service" % APP


def booted(tmp_path, rows=None):
    """An installed application, with units when rows are given, on a server that has just rebooted: nothing runs."""
    server = host_server(tmp_path)
    h, _p = install_with(server, rows if rows is not None else [unit_row("u")])
    assert APP_UNIT in server.running
    server.running.clear()
    return server, server.host()


def app_reports(h):
    return [r for r in h.state["pending"] if r.get("app") == APP and not r.get("unit") and r.get("step") == "start"]


def test_after_a_boot_the_installed_application_and_its_unit_are_started_again_and_reported(tmp_path):
    server, h = booted(tmp_path)
    assert {w for w, _v, _u in h.not_running()} == {APP, "%s--u" % APP}
    h.revive()
    assert APP_UNIT in server.running and service_of("u") in server.running
    [said] = app_reports(h)
    assert said["result"] == "ok" and said["version"] == "1.0.0" and "started it again" in said["reason"]
    unit = [r for r in h.state["pending"] if r.get("unit") == "u"][-1]
    assert unit["unit_state"] == "running" and unit["result"] == "ok"
    assert h.not_running() == []


def test_what_runs_is_left_alone(tmp_path):
    server = host_server(tmp_path)
    install_with(server, [unit_row("u")])
    h = server.host()
    mark = len(server.ran)
    assert h.revive() == []
    assert not [r for r in server.ran[mark:] if r[:2] in (("service", "start"), ("service", "restart"))]


def test_a_stopped_unit_is_not_started(tmp_path):
    server = host_server(tmp_path)
    h, p = install_with(server, [unit_row("u")])
    from test_units import with_units
    h.consider(with_units(server, p, [unit_row("u", state="stopped", at="2026-11-04T11:00:00", keys=False)]))
    server.running.clear()
    h = server.host()
    h.revive()
    assert APP_UNIT in server.running and service_of("u") not in server.running


def test_a_removed_application_is_not_started(tmp_path):
    server, h = booted(tmp_path, rows=[])
    del h.state["apps"][APP]          # what the Host keeps once a removal is done
    h.save()
    assert server.host().revive() == [] and APP_UNIT not in server.running


def test_a_service_that_does_not_come_back_is_reported_failed(tmp_path):
    server, h = booted(tmp_path, rows=[])
    server.failing.add(("start", APP_UNIT))
    assert h.revive() == [(APP, False)]
    [said] = app_reports(h)
    assert said["result"] == "failed" and "would not start" in said["reason"]


def test_an_unhealthy_service_is_reported_failed(tmp_path):
    server, h = booted(tmp_path, rows=[])
    server.unhealthy.add("1.0.0")
    h.revive()
    assert app_reports(h)[-1]["result"] == "failed" and "healthy" in app_reports(h)[-1]["reason"]


def test_nothing_is_started_while_work_is_in_flight(tmp_path):
    server, h = booted(tmp_path, rows=[])
    h.state["job"] = {"procedure": "update", "entry": {"app": APP}}
    assert h.revive() == [] and APP_UNIT not in server.running


def test_only_the_first_pass_after_the_host_starts_revives(tmp_path, monkeypatch):
    """serve() is the service: its first pass asks for revive, the next ones do not."""
    from oap_host import __main__ as main
    calls = []

    def once(self, revive=False):
        calls.append(revive)
        if len(calls) == 3:
            raise SystemExit(0)
        return 0

    server = host_server(tmp_path)
    monkeypatch.setattr(main.Host, "once", once)
    monkeypatch.setattr(main.time, "sleep", lambda _s: None)
    monkeypatch.setattr(main.signal, "signal", lambda *_a: None)
    with pytest.raises(SystemExit):
        main.serve(server.root)
    assert calls == [True, False, False]


def test_a_pass_that_revives_starts_the_application(tmp_path):
    """once(revive=True) with the API away still starts what should run: a boot does not wait for the platform."""
    server, h = booted(tmp_path, rows=[])
    h.once(revive=True)
    assert APP_UNIT in server.running


def test_alive_names_what_is_not_running_and_fails(tmp_path):
    """The reboot check (oap-host-a9-reads.sh) reads it: read only, one name for each service that should run and does not."""
    server, h = booted(tmp_path)
    host_dir = sys.modules["oap_host"].__path__[0].rsplit("/", 1)[0]
    stand_in = (
        "import sys, json; sys.path.insert(0, %r)\n"
        "from oap_host import __main__ as m\n"
        "m.Host.run = lambda self, name, *a: __import__('subprocess').CompletedProcess(a, 3, '', '')\n"
        "sys.argv = ['oap_host', '--root', %r, 'alive']\n"
        "sys.exit(m.main())\n") % (host_dir, server.root)
    got = subprocess.run([sys.executable, "-c", stand_in], capture_output=True, text=True)
    said = json.loads(got.stdout)
    assert got.returncode == 1 and said["should_run"] == 2 and set(said["not_running"]) == {APP, "%s--u" % APP}
