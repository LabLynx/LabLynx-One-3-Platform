# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A way back after a failed restore, end to end: the real platform on a scratch database and the real
Host in a temporary folder, the Host's reports carried to the platform on its real route with the Host's own key.

A restore planted to fail leaves the unit stopped. What the Applications screen reads (GET /api/v2/oap/units, each unit's last
report) and the Host's status name the reason, the backup tried and the command to run. The command lists the backups and what
each would lose, retries from the one chosen; a second planted failure keeps the unit stopped; once the restore and the unit's
health check pass the unit is released and running. Each attempt is in the platform's audit log and the Host's journal.

The same for the application's own data folder, in an update that stops the old version and in a rollback: a restore planted to
fail leaves the application stopped, never started on that folder; its last report (GET /api/v2/oap/reported, which the
Applications screen shows) and the Host's status name the reason, the backup tried and release-app's command; a second planted
failure keeps it stopped; it is released only after the restore and its health check pass; each attempt is audited and journaled.
The Host-only cases for the application are tests/unit/test_app_release.py.

The Host-only cases, refusals and the command line are tests/unit/test_unit_release.py. Scratch database and temporary folders
only. Nothing here reaches a live installation.
"""
import fcntl
import json
import os

import pytest

import host_stand_in  # noqa: F401  (puts the Host on the path)
from oap_host import package as host_package
from oap_host.package import Refused
from test_packages_api import REPORTED, REPORTS, host_key  # noqa: F401  (host_key is a fixture)
from test_units import CEILINGS_OK, FILES, KINDS, UNITS, ask, host_server, running_app, unit_row


def held_text_parts(app, backup):
    return ("held stopped", backup, "python -m oap_host release-unit %s a --preview" % app)


class Pair:
    """The platform and the Host, joined by the Host's reports."""

    def __init__(self, client, world, host_key, tmp_path):  # noqa: F811
        self.client, self.world, self.host_key = client, world, host_key
        self.app, key = running_app(client, world, host_key, kinds=KINDS)
        team = world.teams["A"]
        for name in ("a", "b"):
            assert ask(client, key, "run", name, [team]).status_code == 200
        self.server = host_server(tmp_path)

    def rows(self, keys=False):
        return [unit_row("a", keys=keys), unit_row("b", at="2026-11-04T10:30:00", keys=keys)]

    def consider(self, version, requested_at, keys=False):
        p = self.server.seal(version, app=self.app, files=FILES, units=KINDS)
        h = self.server.host()
        h.keys[self.app] = "the-applications-key"
        h.consider(self.server.entry(p, approved_asks=host_package.asks(p.manifest), units=self.rows(keys), unit_ceilings=CEILINGS_OK,
                                     requested_at=requested_at))
        self.deliver()

    def deliver(self):
        """Every report the Host holds, to the platform on its real route, as the Host's flush sends them."""
        h = self.server.host()
        for row in h.state["pending"]:
            r = self.client.post(REPORTS, json=row, headers={"Authorization": self.host_key})
            assert r.status_code == 201, (row, r.text)
        h.state["pending"] = []
        h.save()

    def folder(self, text=None):
        path = self.server.path("var/lib/oap-apps/%s--a/kept.txt" % self.app)
        if text is not None:
            with open(path, "w") as fh:
                fh.write(text)
        with open(path) as fh:
            return fh.read()

    def screen(self):
        """Unit a as the Applications screen reads it."""
        rows = self.client.get(UNITS, headers=self.world.h("sys")).json()
        return next(u for u in rows if u["app"] == self.app and u["name"] == "a")["reported"]

    def audit(self):
        events = self.client.get("/api/v2/oap/audit", headers=self.world.h("sys"), params={"category": "package.update", "limit": 200}).json()["events"]
        return [e["detail"] for e in events if (e.get("detail") or {}).get("app") == self.app and e["detail"].get("unit") == "a"]

    def release(self, **kw):
        fd = os.open(self.server.path("var/lib/oap-host/lock"), os.O_WRONLY | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            return self.server.host().release_unit(self.app, "a", "A. Person", fd, **kw)
        finally:
            os.close(fd)
            self.deliver()          # the command flushes its reports whatever the result

    def attempts(self):
        with open(self.server.path("var/lib/oap-host/journal.jsonl"), encoding="utf-8") as fh:
            return [json.loads(x) for x in fh if '"release_unit"' in x]


def test_the_whole_way_back_a_failed_restore_is_held_named_and_released_only_after_its_restore_and_health_check(client, world, host_key, tmp_path):  # noqa: F811
    pair = Pair(client, world, host_key, tmp_path)
    app, server = pair.app, pair.server
    pair.consider("1.0.0", "2026-11-04", keys=True)
    pair.folder("written on 1.0.0")
    pair.consider("1.5.0", "2026-11-05")
    pair.folder("written on 1.5.0")
    # the planted fault: unit b will not start on 2.0.0, and unit a's folder cannot be put back
    server.unhealthy.add("%s--2.0.0--b" % app)
    server.failing.add("unit_restore")
    pair.consider("2.0.0", "2026-11-06")
    server.unhealthy.discard("%s--2.0.0--b" % app)
    assert not any("--a.service" in s for s in server.running), "the unit whose folder was not put back runs"
    tried = "%s--a--1.5.0.tar.gz" % app

    # the Applications screen and the server command's state name the reason, the backup tried and the command
    seen = pair.screen()
    assert seen["state"] in ("failed", "stopped")
    for text in held_text_parts(app, tried) + ("could not be put back",):
        assert text in seen["reason"], (text, seen["reason"])
    [held] = server.host().status()["held"]
    assert held["unit"] == "a" and held["backup_tried"].endswith(tried) and held["command"] in seen["reason"]

    # the command lists the backups and what each would lose
    view = server.host().units.way_back(app, "a")
    assert [(b["taken_while"], b["tried"]) for b in view["backups"]] == [("1.5.0", True), ("1.0.0", False)]
    assert all("is lost" in b["would_lose"] for b in view["backups"])
    older = view["backups"][1]

    # a second planted failure: the restore from the chosen backup fails too, and the unit stays stopped
    with pytest.raises(Refused):
        pair.release(backup=older["backup"], confirm=older["token"])
    assert not any("--a.service" in s for s in server.running)
    seen = pair.screen()
    assert seen["state"] == "stopped" and older["backup"] in seen["reason"] and "held stopped" in seen["reason"]
    assert server.host().status()["held"][0]["backup_tried"] == older["file"]

    # the restore works now, and the unit is released only once its health check passes
    server.failing.discard("unit_restore")
    again = server.host().units.way_back(app, "a")["backups"][1]
    done = pair.release(backup=again["backup"], confirm=again["token"])
    assert done["restored"] is True and done["backup"] == older["file"]
    assert pair.folder() == "written on 1.0.0" and "oap-unit@%s--1.5.0--a.service" % app in server.running
    seen = pair.screen()
    assert seen["state"] == "running" and "A. Person released the unit a" in seen["reason"] and "passed its health check" in seen["reason"]
    assert not server.host().status()["held"]

    # every attempt and its result is in the audit log, and in the Host's journal
    audited = pair.audit()
    held_rows = [d for d in audited if d["result"] == "failed" and "held stopped" in d["reason"]]
    assert any(tried in d["reason"] for d in held_rows), "the first failure is not in the audit log"
    assert any(older["backup"] in d["reason"] and "again, when A. Person tried" in d["reason"] for d in held_rows), \
        "the second failure is not in the audit log"
    assert any(d["result"] == "ok" and "A. Person released the unit a" in d["reason"] for d in audited), "the release is not in the audit log"
    assert [(a["result"], a["by"]) for a in pair.attempts()] == [("held", "A. Person"), ("released", "A. Person")]


# ------------------------------------------------------------------------------------------- the application's own folder

APP_COMMAND = "python -m oap_host release-app %s --preview"


class AppPair(Pair):
    """The same pair, for the application's own data folder: an update that stops the old version, and a rollback."""

    def consider(self, version, requested_at, keys=False, **manifest):
        p = self.server.seal(version, app=self.app, files=FILES, units=KINDS, **manifest)
        h = self.server.host()
        h.keys[self.app] = "the-applications-key"
        h.consider(self.server.entry(p, approved_asks=host_package.asks(p.manifest), units=self.rows(keys), unit_ceilings=CEILINGS_OK,
                                     requested_at=requested_at))
        self.deliver()
        return p

    def data(self, text=None):
        path = os.path.join(self.server.data(self.app), "kept.txt")
        if text is not None:
            with open(path, "w") as fh:
                fh.write(text)
        with open(path) as fh:
            return fh.read()

    def shown(self):
        """The application's last report, as the Applications screen reads it."""
        rows = self.client.get(REPORTED, headers=self.world.h("sys")).json()
        return next(r for r in rows if r["app"] == self.app)

    def app_audit(self):
        out = []
        for category in ("package.update", "package.rollback"):
            events = self.client.get("/api/v2/oap/audit", headers=self.world.h("sys"), params={"category": category, "limit": 200}).json()["events"]
            out += [e["detail"] for e in events if (e.get("detail") or {}).get("app") == self.app and not e["detail"].get("unit")]
        return out

    def release_app(self, **kw):
        fd = os.open(self.server.path("var/lib/oap-host/lock"), os.O_WRONLY | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            return self.server.host().release_app(self.app, "A. Person", fd, **kw)
        finally:
            os.close(fd)
            self.deliver()

    def app_attempts(self):
        with open(self.server.path("var/lib/oap-host/journal.jsonl"), encoding="utf-8") as fh:
            return [json.loads(x) for x in fh if '"release_app"' in x]


def app_services(pair):
    return [s for s in pair.server.running if s.startswith("oap-app@%s--" % pair.app)]


def released_end_to_end(pair, tried, version):
    """The held application's whole way back, once it is held: the screen, the preview, a second failure, the release."""
    app, server = pair.app, pair.server
    command = APP_COMMAND % app
    seen = pair.shown()
    assert seen["result"] == "failed" and seen["step"] == "data_restore"
    for text in ("held stopped", tried, command):
        assert text in seen["reason"], (text, seen["reason"])
    [held] = server.host().status()["held"]
    assert held["unit"] is None and held["backup_tried"].endswith(tried) and held["command"] == command

    view = server.host().units.way_back(app)
    assert view["backups"] and all("is lost" in b["would_lose"] for b in view["backups"]) and view["backups"][0]["tried"]
    older = view["backups"][-1]

    # a second planted failure keeps it stopped
    with pytest.raises(Refused):
        pair.release_app(backup=older["backup"], confirm=older["token"])
    assert not app_services(pair)
    seen = pair.shown()
    assert seen["result"] == "failed" and older["backup"] in seen["reason"] and "held stopped" in seen["reason"]

    # the restore works now, and it is released only once its health check passes
    server.failing.discard("data_restore")
    again = server.host().units.way_back(app)["backups"][-1]
    done = pair.release_app(backup=again["backup"], confirm=again["token"])
    assert done["restored"] is True and done["backup"] == older["file"]
    assert app_services(pair) == ["oap-app@%s--%s.service" % (app, version)]
    seen = pair.shown()
    assert seen["result"] == "ok" and seen["running"] == version and "A. Person released the application" in seen["reason"]
    assert not server.host().status()["held"]

    audited = pair.app_audit()
    assert any(d["result"] == "failed" and tried in d["reason"] and "held stopped" in d["reason"] for d in audited), \
        "the first failure is not in the audit log"
    assert any(d["result"] == "failed" and "again, when A. Person tried" in d["reason"] for d in audited), "the second failure is not in the audit log"
    assert any(d["result"] == "ok" and "A. Person released the application" in d["reason"] for d in audited), "the release is not in the audit log"
    assert [(a["result"], a["by"]) for a in pair.app_attempts()] == [("held", "A. Person"), ("released", "A. Person")]
    return older


def test_the_whole_way_back_for_an_application_whose_update_could_not_put_its_data_folder_back(client, world, host_key, tmp_path):  # noqa: F811
    pair = AppPair(client, world, host_key, tmp_path)
    app, server = pair.app, pair.server
    pair.consider("1.0.0", "2026-11-04", keys=True)
    pair.data("written on 1.0.0")
    pair.consider("1.5.0", "2026-11-05", data_change="stops_old")
    pair.data("written on 1.5.0")
    # the planted fault: 2.0.0 will not become healthy, and the data folder cannot be put back
    server.unhealthy.add("2.0.0")
    server.failing.add("data_restore")
    pair.consider("2.0.0", "2026-11-06", data_change="stops_old")
    server.unhealthy.discard("2.0.0")
    assert not app_services(pair), "the old version runs on a data folder its restore did not put back"
    older = released_end_to_end(pair, "%s--1.5.0.tar.gz" % app, "1.5.0")
    assert older["taken_while"] == "1.0.0" and pair.data() == "written on 1.0.0"


def test_the_whole_way_back_for_an_application_whose_rollback_could_not_put_its_data_folder_back(client, world, host_key, tmp_path):  # noqa: F811
    pair = AppPair(client, world, host_key, tmp_path)
    app, server = pair.app, pair.server
    first = pair.consider("1.0.0", "2026-11-04", keys=True)
    pair.data("written on 1.0.0")
    pair.consider("2.0.0", "2026-11-05")
    pair.data("changed by 2.0.0")
    server.failing.add("data_restore")
    h = server.host()
    assert h.rollback(first.path, h.rollback_view(first.path)[0]["token"], "A. Admin") == 1
    pair.deliver()
    assert not app_services(pair), "the version the rollback left runs on a data folder its restore did not put back"
    released_end_to_end(pair, "%s--1.0.0.tar.gz" % app, "2.0.0")
    assert pair.data() == "written on 1.0.0"
