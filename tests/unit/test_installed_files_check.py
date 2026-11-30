# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The installed files are checked after installation.

The real Host in a temporary folder, with a sealed sample package (host_stand_in.py, test_units.py) under the service driver,
and against the stand-in provisioning service under the Swarm driver. Four faults are planted in an installed version's folder
or its sealed package: one changed byte in a program file, a deleted file, an added file, and a replaced manifest. Each is
refused at the Host's start with nothing started, and caught by the scheduled check and by the on-demand check from the server
command and from a site administrator's request, with a running version stopped. Each result is on the Host's status, in its
health check (alive) with the application, the version and the file named, and is reported, which is how it reaches the audit
log. An untouched folder passes every check, and a change in the application's data folder is ignored. Each fault is proved to
bite: with the check switched off, the same fault goes unnoticed and the version runs. The platform's side (the site
administrator's request and the report reaching the audit log) is proved on a scratch database at the end.

Found by a validation exercise that changed an installed program file. Offline only: nothing
here reaches a live installation.
"""
import contextlib
import hashlib
import io
import json
import os
import sys
import tarfile
import time

import pytest

from host_stand_in import APP
from oap_host import __main__ as cli_mod
from oap_host import files_check as files_mod
from oap_host import provisioner as prov
from oap_host.host import Host
from test_packages_api import host_key  # noqa: F401  (a fixture)
from test_units import host_server, install_with, service_of, unit_row

VERSION = "1.0.0"
APP_UNIT = "oap-app@%s--%s.service" % (APP, VERSION)
UNIT = service_of("u")
FAULTS = ("changed_byte", "deleted_file", "added_file", "replaced_manifest")
TRIGGERS = ("start", "schedule", "server", "administrator")


def code(server, rel=""):
    return server.path("opt/lablynx/apps/%s/%s/%s" % (APP, VERSION, rel))


def stored(server, sha):
    return server.path("var/lib/oap-host/packages/%s.oappkg" % sha)


def plant(server, fault, sha):
    """The fault in the installed folder or its sealed package. Answers the file the Host must name."""
    if fault == "changed_byte":
        path = code(server, "server/app.py")
        with open(path, "rb") as fh:
            data = bytearray(fh.read())
        data[0] ^= 1
        with open(path, "wb") as fh:
            fh.write(bytes(data))
        return "changed: server/app.py"
    if fault == "deleted_file":
        os.unlink(code(server, "browser/index.html"))
        return "missing: browser/index.html"
    if fault == "added_file":
        with open(code(server, "server/extra.py"), "w", encoding="utf-8") as fh:
            fh.write("print('not sealed')\n")
        return "added: server/extra.py"
    # A replaced manifest: the program file changed, and the stored package rewritten with a manifest that lists the changed
    # file's fingerprint, under the old seal, so the folder matches the manifest. Only the seal checked again catches it.
    path = code(server, "server/app.py")
    changed = b"print('changed, and the manifest made to match')\n"
    with open(path, "wb") as fh:
        fh.write(changed)
    with tarfile.open(stored(server, sha), "r:gz") as tar:
        members = [(m.name, tar.extractfile(m).read()) for m in tar]
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, data in members:
            if name == "manifest.json":
                m = json.loads(data)
                m["files"]["server/app.py"] = hashlib.sha256(changed).hexdigest()
                data = json.dumps(m, sort_keys=True).encode()
            elif name == "files/server/app.py":
                data = changed
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with open(stored(server, sha), "wb") as fh:
        fh.write(out.getvalue())
    return "the sealed package it was installed from"


def plant_and_restate(server, sha):
    """The replaced manifest with the Host's own record of the package's SHA-256 changed to match: the seal alone is left."""
    plant(server, "replaced_manifest", sha)
    with open(stored(server, sha), "rb") as fh:
        new = hashlib.sha256(fh.read()).hexdigest()
    os.rename(stored(server, sha), stored(server, new))
    path = server.path("var/lib/oap-host/state.json")
    with open(path, encoding="utf-8") as fh:
        state = json.load(fh)
    state["apps"][APP]["sha256"] = new
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    return new


class Reply:
    def __init__(self, body):
        self.body = json.dumps(body).encode()

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


def offline(h, asked=None):
    """The Host with the API away, except that GET /oap/files-check answers asked when it is given."""
    def call(method, route, body=None, raw=None, timeout=30):
        if asked is not None and (method, route) == ("GET", "/oap/files-check"):
            return Reply({"asked": asked})
        raise prov.Away("the API is away in this test")
    h.call = call
    return h


@contextlib.contextmanager
def check_off():
    """The check switched off: every version passes, whatever is in its folder."""
    real = files_mod.Files.check_version

    def passes(self, app, version, sha, stored=None):
        row = real(self, app, version, sha, stored)
        return dict(row, ok=True, changed=[], missing=[], added=[], reason=None)
    files_mod.Files.check_version = passes
    try:
        yield
    finally:
        files_mod.Files.check_version = real


def cli(server, monkeypatch, capsys, *args):
    """python -m oap_host --root ROOT ARGS, in this process, with the stand-in's commands."""
    real = Host.run

    def run(self, name, *a):
        if self.swarm is not None and self.swarm.handles(name):
            return real(self, name, *a)
        return server.run(name, *a)
    monkeypatch.setattr(Host, "run", run)
    monkeypatch.setattr(sys, "argv", ["oap_host", "--root", server.root] + list(args))
    code_ = cli_mod.main()
    monkeypatch.setattr(Host, "run", real)
    return code_, capsys.readouterr().out


def files_reports(h):
    return [r for r in h.state["pending"] if r.get("step") == "files"]


# ---------------------------------------------------------------------------------------------- the service driver
def installed(tmp_path):
    server = host_server(tmp_path)
    h, p = install_with(server, [unit_row("u")])
    assert APP_UNIT in server.running and UNIT in server.running
    return server, p


def trigger(server, how, monkeypatch, capsys):
    """Runs the check the way named, and answers the Host as it stands after it."""
    if how == "start":
        server.running.clear()              # a boot: nothing runs, and the Host's first pass starts what should run
        h = offline(server.host())
        mark = len(server.ran)
        h.once(revive=True)
        trigger.started = [r for r in server.ran[mark:] if r[:2] == ("service", "start")]
        return h
    if how == "schedule":
        h = offline(server.host())
        h.files.state["_last"] = time.time() - 3601       # an hour since the last check
        h.save()
        h = offline(server.host())
        h.once()
        return h
    if how == "server":
        trigger.exit, trigger.out = cli(server, monkeypatch, capsys, "check-files")
        return server.host()
    h = offline(server.host(), asked=7)
    h.once()
    assert h.state["files_asked"] == 7
    return h


@pytest.mark.parametrize("how", TRIGGERS)
@pytest.mark.parametrize("fault", FAULTS)
def test_each_fault_is_caught_the_version_stopped_and_named(tmp_path, fault, how, monkeypatch, capsys):
    server, p = installed(tmp_path)
    words = plant(server, fault, p.sha)
    h = trigger(server, how, monkeypatch, capsys)
    assert APP_UNIT not in server.running and UNIT not in server.running, server.running
    if how == "start":
        assert trigger.started == [], "nothing is started at the Host's start"
    if how == "server":
        assert trigger.exit == 1 and words in trigger.out and APP in trigger.out
    assert not os.path.exists(server.path("etc/oap-host/routes/%s.json" % APP)), "its address is closed"
    said = h.status()["files"][APP]
    assert said["ok"] is False and said["version"] == VERSION and words in said["said"]
    if fault != "replaced_manifest":
        kind, name = words.split(": ")
        assert said[kind.rstrip(":")] == [name]
    report = files_reports(h)[-1]
    assert report["result"] == "failed" and report["app"] == APP and report["version"] == VERSION and words in report["reason"]
    assert "reinstall" in report["reason"]
    code_, out = cli(server, monkeypatch, capsys, "alive")
    assert code_ == 1 and words in json.dumps(json.loads(out)["files_failed"])
    with open(server.path("var/lib/oap-host/journal.jsonl"), encoding="utf-8") as fh:
        assert any('"files_check"' in line and '"ok": false' in line for line in fh)
    # A later pass starts nothing again: neither the version, nor its unit, nor a restart for its key.
    h = offline(server.host())
    h.once(revive=True)
    assert APP_UNIT not in server.running and UNIT not in server.running


@pytest.mark.parametrize("how", TRIGGERS)
@pytest.mark.parametrize("fault", FAULTS)
def test_each_fault_bites_with_the_check_switched_off(tmp_path, fault, how, monkeypatch, capsys):
    """The proof the tests above are not passing by chance: without the check the same fault runs."""
    server, p = installed(tmp_path)
    plant(server, fault, p.sha)
    with check_off():
        trigger(server, how, monkeypatch, capsys)
    assert APP_UNIT in server.running, "with the check off the changed version runs, which is what SC-08 found"


def test_a_replaced_manifest_with_the_record_restated_is_still_caught_by_the_seal(tmp_path):
    server, p = installed(tmp_path)
    plant_and_restate(server, p.sha)
    h = offline(server.host())
    row = h.files.check(APP, VERSION, h.state["apps"][APP]["sha256"], "server")
    assert row["ok"] is False and "fails its seal" in row["reason"]
    assert APP_UNIT not in server.running


@pytest.mark.parametrize("how", TRIGGERS)
def test_an_untouched_folder_passes_every_check_and_nothing_is_stopped(tmp_path, how, monkeypatch, capsys):
    server, _p = installed(tmp_path)
    with open(os.path.join(server.data(), "records.db"), "w", encoding="utf-8") as fh:
        fh.write("the application's own data, changed as it runs")      # the data folder is never checked
    h = trigger(server, how, monkeypatch, capsys)
    assert APP_UNIT in server.running and UNIT in server.running
    said = h.status()["files"][APP]
    assert said["ok"] is True and "match its sealed package" in said["said"]
    assert files_reports(h)[-1]["result"] == "ok"
    if how == "server":
        assert trigger.exit == 0
    code_, out = cli(server, monkeypatch, capsys, "alive")
    assert code_ == 0 and json.loads(out)["files_failed"] == {}


def test_the_schedule_is_hourly_unless_the_host_settings_say_otherwise(tmp_path):
    server, _p = installed(tmp_path)
    h = offline(server.host())
    assert h.files.minutes() == 60
    h.files.state["_last"] = time.time() - 600
    assert h.files.scheduled() == []                    # ten minutes: not due
    h.conf["files_check_minutes"] = 5
    assert [r["ok"] for r in h.files.scheduled()] == [True]
    assert h.files.scheduled() == []                    # just checked


def test_a_site_administrators_request_is_answered_once(tmp_path):
    server, _p = installed(tmp_path)
    h = offline(server.host(), asked=3)
    h.files.state["_last"] = time.time()
    h.once()
    assert [r["reason"] for r in files_reports(h)][-1].endswith("on a site administrator's request")
    before = len(files_reports(h))
    h = offline(server.host(), asked=3)
    h.once()
    assert len(files_reports(h)) == before


def test_a_new_version_is_checked_before_it_starts_and_not_started_when_its_files_fail(tmp_path, monkeypatch):
    server, _p = installed(tmp_path)
    from test_units import sealed, with_units
    p2 = sealed(server, "2.0.0")
    real = files_mod.Files.check_version

    def planted(self, app, version, sha, stored=None):
        if version == "2.0.0":
            with open(self.host.code_dir(app, version) + "/server/app.py", "ab") as fh:
                fh.write(b"#")
        return real(self, app, version, sha, stored)
    monkeypatch.setattr(files_mod.Files, "check_version", planted)
    h = server.host()
    h.consider(with_units(server, p2, [unit_row("u")], requested_at="2026-11-02"))
    assert "oap-app@%s--2.0.0.service" % APP not in server.running
    assert APP_UNIT in server.running, "the old version keeps serving"
    row = [r for r in h.state["pending"] if r.get("version") == "2.0.0" and r.get("result") != "ok"][-1]
    assert row["step"] == "files" and "changed: server/app.py" in row["reason"] and "was not started" in row["reason"]


def test_an_administrator_reinstalls_from_the_sealed_package_and_nothing_is_put_back_by_itself(tmp_path, monkeypatch, capsys):
    server, p = installed(tmp_path)
    plant(server, "changed_byte", p.sha)
    trigger(server, "schedule", monkeypatch, capsys)
    assert APP_UNIT not in server.running
    with open(code(server, "server/app.py"), "rb") as fh:
        assert fh.read() != b"print('app')\n", "the change is left for a person to look at"
    code_, out = cli(server, monkeypatch, capsys, "reinstall", APP)
    assert code_ == 1 and "--by" in out
    code_, out = cli(server, monkeypatch, capsys, "reinstall", APP, "--by", "A. Admin")
    assert code_ == 0, out
    with open(code(server, "server/app.py"), "rb") as fh:
        assert fh.read() == b"print('app')\n"
    assert APP_UNIT in server.running and UNIT in server.running
    assert os.path.exists(server.path("etc/oap-host/routes/%s.json" % APP))
    h = server.host()
    assert h.status()["files"][APP]["ok"] is True and h.files.failed(APP) is None
    assert "reinstalled from its sealed package by A. Admin" in files_reports(h)[-1]["reason"]


# ---------------------------------------------------------------------------------------------- the Swarm driver
@pytest.fixture(scope="module")
def provisioner():
    from provisioner_stand_in import Provisioner
    p = Provisioner().start()
    yield p
    p.stop()


@pytest.fixture
def stand_in(provisioner):
    provisioner.reset()
    return provisioner


@pytest.mark.parametrize("how", TRIGGERS)
@pytest.mark.parametrize("fault", FAULTS)
def test_under_the_swarm_driver_each_fault_is_caught_and_the_service_stopped(tmp_path, stand_in, fault, how, monkeypatch, capsys):
    from test_swarm_driver import SwarmServer, install
    server = SwarmServer(tmp_path, stand_in)
    p, _h = install(server)
    instance = "%s--%s" % (APP, VERSION)
    assert stand_in.state(instance) == "healthy"
    words = plant(server, fault, p.sha)
    if how == "start":                  # the Host restarted: the service still runs, and the Host's first pass stops it
        h = offline(server.host())
        h.once(revive=True)
    else:
        h = trigger(server, how, monkeypatch, capsys)
    assert stand_in.state(instance) == "stopped"
    said = h.status()["files"][APP]
    assert said["ok"] is False and words in said["said"]
    assert files_reports(h)[-1]["result"] == "failed"


@pytest.mark.parametrize("fault", FAULTS)
def test_under_the_swarm_driver_each_fault_bites_with_the_check_switched_off(tmp_path, stand_in, fault, monkeypatch, capsys):
    from test_swarm_driver import SwarmServer, install
    server = SwarmServer(tmp_path, stand_in)
    p, _h = install(server)
    plant(server, fault, p.sha)
    with check_off():
        h = offline(server.host())
        h.once(revive=True)
    assert stand_in.state("%s--%s" % (APP, VERSION)) == "healthy"


def test_under_the_swarm_driver_an_untouched_folder_passes(tmp_path, stand_in):
    from test_swarm_driver import SwarmServer, install
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    h = offline(server.host())
    h.once(revive=True)
    assert stand_in.state("%s--%s" % (APP, VERSION)) == "healthy" and h.status()["files"][APP]["ok"] is True


# ---------------------------------------------------------------------------------------------- the platform's side
def test_a_site_administrators_request_reaches_the_host_and_the_result_reaches_the_audit_log(client, world, host_key, pool, tmp_path):  # noqa: F811
    """On a scratch database: the request is the site administrator's alone, the Host's key reads it, the Host answers it on
    its next pass, and its report is in the audit log with the file named."""
    from test_store_pick import Pair
    pair = Pair(client, world, host_key, tmp_path)
    assert client.post("/api/v2/oap/files-check", headers=world.h("alice")).status_code == 403
    r = client.post("/api/v2/oap/files-check", headers=world.h("sys"))
    assert r.status_code == 201, r.text
    asked = r.json()["asked"]
    assert client.get("/api/v2/oap/files-check", headers={"Authorization": host_key}).json()["asked"] == asked
    server = pair.server
    p = server.seal(app=APP)
    h = server.install(p)
    assert APP_UNIT in server.running
    plant(server, "changed_byte", p.sha)
    h = pair.host()
    h.state["files_asked"] = asked - 1
    h.files.answer_asked()
    assert APP_UNIT not in server.running and h.state["files_asked"] == asked
    for row in h.state["pending"]:
        pair.call("POST", "/oap/reports", row).read()
    with pool.tx(readonly=True) as tx:
        said = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'package.update' ORDER BY id DESC LIMIT 1")["detail"]
        who = tx.one("SELECT actor_user_id FROM oap.audit_events WHERE id = :i", i=asked)
    assert said["result"] == "failed" and "changed: server/app.py" in said["reason"] and said["app"] == APP
    assert who["actor_user_id"] is not None
    shown = [x for x in client.get("/api/v2/oap/reported", headers=world.h("sys")).json() if x["app"] == APP][0]
    assert shown["step"] == "files" and shown["result"] == "failed" and "server/app.py" in shown["reason"]
