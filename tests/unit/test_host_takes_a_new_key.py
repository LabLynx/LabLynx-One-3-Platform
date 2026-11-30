# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabLynx OAP Host and an application's key, in a temporary folder, with no platform and no install.

The record carries a key once. For a version already running the Host used to stop at 'nothing has changed', so a key
remade on the platform never reached the application, which went on holding a revoked one in its env file. The tests
stand in for the commands the Host runs, so nothing is started. What needs a real server stays with the install check:
that the service manager really restarts the application, and that the application then works with the new key."""
import json
import os
import stat
import subprocess
import time
import sys

import pytest

HOST_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "host")
sys.path.insert(0, HOST_DIR)
try:
    from oap_host.host import Host
finally:
    sys.path.remove(HOST_DIR)

APP, VERSION, SHA = "sample-app", "1.0.0", "a" * 64
OLD, NEW = "OAP_API_KEY=the-old-key\n", "the-new-key"


@pytest.fixture
def host(tmp_path):
    folder = tmp_path / "etc" / "oap-host"
    folder.mkdir(parents=True)
    (folder / "host.json").write_text(json.dumps({"api_base": "http://nowhere.invalid", "commands": {"service": ["false"]}}))
    h = Host(str(tmp_path))
    h.ran = []

    def run(name, *args):
        h.ran.append((name,) + args)
        return subprocess.CompletedProcess(args, 0, "", "")
    h.run = run
    h.write_secret(h.path("etc/oap-apps/%s/app.env" % APP), OLD)
    h.state["apps"][APP] = {"version": VERSION, "sha256": SHA, "requires": {}}
    h.state["settled"][APP] = h.fingerprint(_row())
    # The application here is a state alone, with no sealed package or folder, so the hourly files check would
    # stop it. These tests are about its key: the check is marked just done, and test_installed_files_check.py proves it.
    h.state["files"] = {"_last": time.time()}
    h.save()
    return h


def _row(**more):
    return dict({"app": APP, "version": VERSION, "sha256": SHA, "action": "install", "approval": None, "approved_permissions": [],
                 "requested_at": "2026-11-01"}, **more)


def _env(h):
    with open(h.path("etc/oap-apps/%s/app.env" % APP), encoding="utf-8") as fh:
        return fh.read()


def _service_env(h):
    return h.path("etc/oap-apps/%s.env" % h.instance(APP, VERSION))


def _restarts(h):
    return [r for r in h.ran if r[:2] == ("service", "restart")]


def test_a_new_key_for_the_running_version_replaces_the_old_one(host):
    host.write_secret(_service_env(host), OLD)
    host.consider(_row(app_key=NEW))
    assert _env(host) == "OAP_API_KEY=%s\n" % NEW
    assert stat.S_IMODE(os.stat(host.path("etc/oap-apps/%s/app.env" % APP)).st_mode) == 0o600


def test_the_application_is_restarted_once_on_its_running_version(host):
    host.write_secret(_service_env(host), OLD)
    host.consider(_row(app_key=NEW))
    assert _restarts(host) == [("service", "restart", host.unit(APP, VERSION))]


def test_the_host_reports_so_the_record_can_clear_the_key(host):
    host.write_secret(_service_env(host), OLD)
    host.consider(_row(app_key=NEW))
    assert [(r["app"], r["version"], r["sha256"], r["result"]) for r in host.state["pending"]] == [(APP, VERSION, SHA, "ok")]


def test_the_key_it_was_given_is_never_kept_in_the_hosts_own_state(host):
    host.write_secret(_service_env(host), OLD)
    host.consider(_row(app_key=NEW))
    host.save()
    assert _env(host) != OLD
    with open(host.state_file, encoding="utf-8") as fh:
        assert NEW not in fh.read()
    if os.path.exists(host.journal):
        with open(host.journal, encoding="utf-8") as fh:
            assert NEW not in fh.read()


def test_a_row_with_no_key_changes_nothing(host):
    host.consider(_row())
    assert _env(host) == OLD
    assert _restarts(host) == []
    assert host.state["pending"] == []


def test_a_key_it_already_holds_restarts_nothing(host):
    """The record keeps offering a key until the report clears it, so a repeat must not restart the application each poll."""
    host.consider(_row(app_key="the-old-key"))
    assert _env(host) == OLD
    assert _restarts(host) == []


def test_with_no_key_on_the_record_the_key_stays_the_one_on_the_server(host):
    assert host.key_text(_row()) == OLD


def test_a_first_key_comes_from_the_record(host):
    assert host.key_text(_row(app_key=NEW)) == "OAP_API_KEY=%s\n" % NEW
