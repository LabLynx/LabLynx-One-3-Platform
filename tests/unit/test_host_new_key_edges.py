# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What the first tests of a remade key left open: the file the service really reads, a restart that fails, a Host that
stops between its steps, and an application with no service. A temporary folder, no platform and no install."""
import json
import os
import subprocess

from test_host_takes_a_new_key import APP, NEW, OLD, VERSION, _env, _restarts, _row, host  # noqa: F401  (host is a fixture)


def _service_env(h):
    return h.path("etc/oap-apps/%s.env" % h.instance(APP, VERSION))


def _reports(h):
    return [r["result"] for r in h.state["pending"]]


def test_the_file_the_service_reads_gets_the_key_and_keeps_the_rest(host):  # noqa: F811
    host.write_secret(_service_env(host), OLD + "OAP_APP=sample-app\nOAP_APP_PORT=9000\n")
    host.consider(_row(app_key=NEW))
    with open(_service_env(host), encoding="utf-8") as fh:
        assert fh.read() == "OAP_API_KEY=%s\nOAP_APP=sample-app\nOAP_APP_PORT=9000\n" % NEW


def test_a_restart_that_fails_is_reported_once_and_tried_again(host):  # noqa: F811
    host.write_secret(_service_env(host), OLD)
    real, tries = host.run, []

    def failing(name, *args):
        real(name, *args)
        tries.append(args)
        return subprocess.CompletedProcess(args, 1 if len(tries) < 3 else 0, "", "")
    host.run = failing
    host.consider(_row(app_key=NEW))
    assert _env(host) == OLD
    assert _reports(host) == ["failed"]
    host.consider(_row(app_key=NEW))
    assert _reports(host) == ["failed"]
    host.consider(_row(app_key=NEW))
    assert _reports(host) == ["failed", "ok"]
    assert _env(host) == "OAP_API_KEY=%s\n" % NEW
    assert host.state["key_failed"] == {}


def test_a_host_that_stopped_before_its_report_reports_without_a_restart(host):  # noqa: F811
    host.write_secret(host.path("etc/oap-apps/%s/app.env" % APP), "OAP_API_KEY=%s\n" % NEW)
    host.write_secret(_service_env(host), "OAP_API_KEY=%s\n" % NEW)
    host.consider(_row(app_key=NEW))
    assert _restarts(host) == []
    assert _reports(host) == ["ok"]
    host.consider(_row(app_key=NEW))
    assert _reports(host) == ["ok"]


def test_an_application_with_no_service_is_not_restarted(host):  # noqa: F811
    os.makedirs(os.path.dirname(host.route_file(APP)), exist_ok=True)
    with open(host.route_file(APP), "w", encoding="utf-8") as fh:
        json.dump({"app": APP, "port": None}, fh)
    host.consider(_row(app_key=NEW))
    assert _restarts(host) == []
    assert _env(host) == "OAP_API_KEY=%s\n" % NEW
    assert _reports(host) == ["ok"]


def test_an_application_being_removed_takes_no_key(host):  # noqa: F811
    host.state["apps"][APP]["sha256"] = "b" * 64
    host.take_new_key(_row(app_key=NEW, sha256="b" * 64, action="remove"))
    assert _env(host) == OLD
    assert _restarts(host) == []
