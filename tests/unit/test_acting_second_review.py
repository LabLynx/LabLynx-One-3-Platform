# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""What a second independent review of acting keys found, written as tests before the fixes.

A key could be lost, and the Host report success, when an update failed after it had written the new key. A report could
clear a key sealed a moment after it looked. A report about a key could take the place of a report about an update. An
acting create still answered in more than one way. Each test marked NOT_BUILT fails today for that reason. The unmarked
tests pass today and pin something no earlier test caught when it was removed.

What was assumed, because the rule leaves it to the build. Each is a line to change here, with the reason, if the build
decides otherwise:
  * A SUCCESSFUL KEY REPORT IS NOT THE LAST REPORT. GET /oap/reported is what the Applications screen reads, and it shows
    only the last report for each application. So a key report that succeeded must not displace a report of what happened
    to the version the record names. A key report that failed still shows, because that is the only place it can be seen.
  * A LOOK THAT CANNOT FINISH RESTARTS NOTHING A SECOND TIME. A service that already restarted on the new key is not restarted
    again because the application's own env file could not be written. A restart that failed is still tried on each look.
  * A VALUE THAT CANNOT BE READ IS REFUSED LIKE ONE THAT CAN. Any canwrite an acting create cannot use gets the one 403,
    malformed or not, because the rule says the refusal is the same whatever was sent.
  * A HUGE ID IN A SITE-SCOPE LIST MAY BE REFUSED ANY WAY THE BUILD LIKES, but it is a refusal: not a server error.
  * A KEY IS HELD ONLY WHEN THE SERVICE IS ON IT: the running version's file holds it and no restart is owed. A running
    service with no such file holds nothing, whatever the application's own file says. An application with no service has
    only the application's file.
  * AN ID NO TABLE CAN HOLD, ANYWHERE AN ACTING REQUEST SENDS ONE, IS NO SERVER ERROR. As a template it answers exactly as a
    template that does not exist. Elsewhere the build chooses the refusal.

Written before the code. Scratch databases and a temporary folder only: nothing here touches an install."""
import json
import os
import subprocess
import sys
import threading

import pytest

from oap.packages import record as R

from test_acting_review_findings import _how_many, _host_key, _refused_create
from test_acting_team_and_actions import ENTRIES, NO_SUCH_ID, Reach, _next
from test_charter_v11_gaps import _top
from test_charter_v12_gaps import _fingerprint, _person
from test_host_takes_a_new_key import APP, NEW, OLD, VERSION, _env, _restarts, _row, host  # noqa: F401  (host is a fixture)
from test_packages_api import approve, ready, report, uploaded, want, wanted_row


MOST_ID = 2 ** 31 - 1
TOO_BIG = 2 ** 40
REPORTED = "/api/v2/oap/reported"
OTHER_SHA, OTHER_VERSION = "b" * 64, "2.0.0"
HELD = "OAP_API_KEY=%s\n" % NEW


@pytest.fixture(scope="module")
def reach(client, cfg, pool, world):
    return Reach(client, cfg, pool, world)


def _service_env(h, version=VERSION):
    return h.path("etc/oap-apps/%s.env" % h.instance(APP, version))


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _results(h):
    return [r["result"] for r in h.state["pending"]]


def _proposed(**more):
    """The record naming a version that has not run yet, with a remade key."""
    return _row(sha256=OTHER_SHA, version=OTHER_VERSION, requested_at="2026-11-02", package_id=7, **more)


def _an_update_that_fails_at(h, monkeypatch, step):
    """The Host's own update, with the seal, the unpacking and the commands stood in for, failing at one step of it."""
    module = sys.modules[type(h).__module__]
    manifest = {"name": APP, "version": OTHER_VERSION, "kind": "application", "files": {"server/app.py": "x"}, "health": "/healthz"}
    h.fetch = lambda entry: "/stood-in"
    h.verify = lambda path: manifest
    h.well_formed = lambda m: None
    h.not_older = lambda *args: None
    h.permissions = lambda *args: None
    h.supported_here = lambda *args: None
    monkeypatch.setattr(module.pkg, "unpack", lambda *args: None)
    os.makedirs(os.path.dirname(h.route_file(APP)), exist_ok=True)
    h.put_route(h.route_file(APP), json.dumps({"app": APP, "port": 9000}))

    def run(name, *args):
        h.ran.append((name,) + args)
        fails = {"start": name == "service" and args[:1] == ("start",), "health": name == "health", "open": name == "web_reload"}[step]
        return subprocess.CompletedProcess(args, 1 if fails else 0, "", "")
    h.run = run


class _Answer:
    def __init__(self, body=b""):
        self.body = body

    def read(self):
        return self.body

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _record_that_clears(h, entry):
    """Stands in for the platform: it offers the key until a report of success names it. Returns what was reported."""
    posted = []

    def call(method, route, body=None):
        if method == "POST":
            posted.append(body)
            return _Answer()
        taken = any(p["result"] == "ok" and p.get("app_key_ref") == entry.get("app_key_ref") for p in posted)
        offered = {k: v for k, v in entry.items() if k not in ("app_key", "app_key_ref")} if taken else entry
        return _Answer(json.dumps([offered]).encode())
    h.call = call
    return posted


# ------------------------------------------------------------------------------ an update that fails keeps the key
@pytest.mark.parametrize("step", ("start", "health", "open"))
def test_a_failed_update_does_not_lose_the_key_for_the_version_still_running(host, monkeypatch, step):  # noqa: F811
    """The update wrote the new key to the application's env file and then failed, so the old version goes on running with
    the old key. The Host must not take that file as proof, report success and let the sealed copy clear."""
    host.write_secret(_service_env(host), OLD + "OAP_APP=sample-app\n")
    _an_update_that_fails_at(host, monkeypatch, step)
    entry = _proposed(app_key=NEW, app_key_ref="this-sealing")
    host.keys = {APP: NEW}
    host.consider(entry)
    assert _results(host) == ["failed"]
    host.state["pending"].clear()
    host.consider(entry)
    assert _read(_service_env(host)).startswith(HELD), "the version running still holds the old key"
    assert "OAP_APP=sample-app\n" in _read(_service_env(host))
    assert _restarts(host) == [("service", "restart", host.unit(APP, VERSION))]
    assert [(r["result"], r["version"], r.get("app_key_ref")) for r in host.state["pending"]] == [("ok", VERSION, "this-sealing")]


# ------------------------------------------------------------------------------ a report clears only the key it names
def test_a_report_does_not_clear_a_key_sealed_while_it_was_being_made(client, pool, world, monkeypatch):
    """Stops the report just before it clears, however it decides to, and seals a new key in that gap. A report that takes
    a lock instead makes the new sealing wait, which is as good: either way the new key must still be there."""
    app = _next("sealed-in-the-gap")
    pkg = uploaded(client, world, app)
    assert approve(client, world, pkg).status_code == 200
    assert want(client, world, app, pkg).status_code == 200
    with pool.tx() as tx:
        ref = R._sealing_ref(tx.val("SELECT app_key_sealed FROM oap.wanted WHERE app = :a", a=app))
    newer = b"a newer sealing of the key"
    at_the_gap, sealed, go_on = threading.Event(), threading.Event(), threading.Event()

    class Paused:
        """The report's transaction, stopping before the statement that clears."""

        def __init__(self, tx):
            self.tx = tx

        def __getattr__(self, name):
            return getattr(self.tx, name)

        def run(self, sql, **params):
            if "app_key_sealed = null" in sql.lower():
                at_the_gap.set()
                go_on.wait(10)
            return self.tx.run(sql, **params)

    def the_report():
        with pool.tx() as tx:
            R.report(Paused(tx), None, {"app": app, "action": "update", "result": "ok", "version": pkg["version"], "sha256": pkg["sha256"],
                                        "step": "key", "app_key_ref": ref})

    def the_sealing():
        with pool.tx() as tx:
            tx.run("UPDATE oap.wanted SET app_key_sealed = :s WHERE app = :a", s=newer, a=app)
        sealed.set()

    monkeypatch.setattr(R.audit, "write", lambda *args, **kw: None)
    reporter = threading.Thread(target=the_report)
    reporter.start()
    assert at_the_gap.wait(10), "the report never reached a statement that clears the sealed key"
    sealer = threading.Thread(target=the_sealing)
    sealer.start()
    sealed.wait(2)
    go_on.set()
    reporter.join(10)
    sealer.join(10)
    with pool.tx() as tx:
        left = tx.val("SELECT app_key_sealed FROM oap.wanted WHERE app = :a", a=app)
        tx.run("UPDATE oap.wanted SET app_key_sealed = NULL WHERE app = :a", a=app)      # those bytes are no real sealing, and the Host's read opens every one
    assert left is not None and bytes(left) == newer, "the report cleared a key sealed after it looked"


# ------------------------------------------------------------------------------ a key report is not news about an update
def _failed_update(client, world, pool, reach):
    """1.0.0 runs, the record names 2.0.0, and the Host said 2.0.0 failed."""
    app = _next("failed-update")
    first = ready(client, world, app)
    second = uploaded(client, world, app, "2.0.0")
    assert approve(client, world, second).status_code == 200
    assert want(client, world, app, second).status_code == 200
    host_h = _host_key(client, world)
    assert report(client, host_h["Authorization"], app, first).status_code == 201
    assert report(client, host_h["Authorization"], app, second, action="update", result="failed", step="health",
                  reason="the new version did not become healthy", from_version="1.0.0", to_version="2.0.0").status_code == 201
    return app, first, second, host_h


def _last_report(client, world, app):
    r = client.get(REPORTED, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    return next(row for row in r.json() if row["app"] == app)


def test_a_successful_key_report_leaves_a_failed_update_showing(client, world, pool, reach):
    app, first, second, host_h = _failed_update(client, world, pool, reach)
    assert report(client, host_h["Authorization"], app, first, action="update", step="key", reason="the application took a new key").status_code == 201
    last = _last_report(client, world, app)
    assert (last["sha256"], last["result"], last["step"]) == (second["sha256"], "failed", "health"), last


def test_a_failed_key_report_still_shows(client, world, pool, reach):
    app, first, _, host_h = _failed_update(client, world, pool, reach)
    assert report(client, host_h["Authorization"], app, first, action="update", result="failed", step="key",
                  reason="the application could not take its new key").status_code == 201
    last = _last_report(client, world, app)
    assert (last["sha256"], last["result"], last["step"]) == (first["sha256"], "failed", "key"), last


def test_a_key_report_leaves_what_is_running_as_it_was(client, world, pool, reach):
    app, first, _, host_h = _failed_update(client, world, pool, reach)
    assert report(client, host_h["Authorization"], app, first, action="update", step="key").status_code == 201
    assert _last_report(client, world, app)["running"] == "1.0.0"


# ------------------------------------------------------------------------------ one restart
def test_a_service_that_took_the_key_is_not_restarted_on_every_look(host):  # noqa: F811
    """The service has the key and is running on it. Only the application's own env file could not be written."""
    host.write_secret(_service_env(host), OLD)
    real, kept = host.write_secret, host.path("etc/oap-apps/%s/app.env" % APP)

    def refused(path, text):
        if path == kept:
            raise PermissionError(13, "Permission denied", path)
        return real(path, text)
    host.write_secret = refused
    entry = _row(app_key=NEW, app_key_ref="this-sealing")
    for _ in range(4):
        host.consider(entry)
    assert len(_restarts(host)) == 1
    assert _results(host) == ["failed"]
    host.write_secret = real
    host.consider(entry)
    assert _env(host) == HELD
    assert len(_restarts(host)) == 1
    assert _results(host) == ["failed", "ok"]


# ------------------------------------------------------------------------------ a file it cannot read
@pytest.mark.parametrize("which", ("the-service-file", "the-application-file"))
def test_a_file_that_is_not_text_is_reported_once_as_a_key_failure(host, which):  # noqa: F811
    """A file that cannot be decoded is one more thing that stops a key. It must not leave the key's own handling, or it is
    reported on every look as a failed install, and the request is marked as settled."""
    host.write_secret(_service_env(host), OLD)
    target = _service_env(host) if which == "the-service-file" else host.path("etc/oap-apps/%s/app.env" % APP)
    with open(target, "wb") as fh:
        fh.write(b"OAP_API_KEY=old\n\xff\xfe\n")
    entry = _row(app_key=NEW, app_key_ref="this-sealing", package_id=1)
    posted = _record_that_clears(host, entry)
    settled = dict(host.state["settled"])
    for _ in range(3):
        host.once()
    assert len(posted) == 1, posted
    assert (posted[0]["step"], posted[0]["app_key_ref"]) == ("key", "this-sealing")
    assert host.state["settled"] == settled


# ------------------------------------------------------------------------------ the one refusal of an acting create
@pytest.mark.parametrize("key", ("team_key", "site_key"))
@pytest.mark.parametrize("canwrite", ({"base": 60}, {"base": 15}, {"base": "x"}, {}, None, "not json", [], {"base": 30, "users": "x"},
                                      {"base": 30, "users": ["a"]}, {"base": 30, "teams": "x"}, {"base": 30, "teamgroups": ["a"]}),
                         ids=("above-any-base", "between-bases", "not-a-number", "no-base", "null", "not-json", "a-list", "users-not-a-list",
                              "users-not-ids", "teams-not-a-list", "groups-not-ids"))
def test_a_canwrite_it_cannot_use_gets_the_one_refusal(client, pool, reach, key, canwrite):
    h = reach.acting(getattr(reach, key), "admin")
    _refused_create(client, pool, h, {"canwrite": canwrite})
    answer = client.post(ENTRIES, json={"title": "Refused", "canwrite": canwrite}, headers=h)
    assert _fingerprint(answer) == _fingerprint(client.post(ENTRIES, json={"title": "Refused", "canwrite": {"base": 50}}, headers=h))


def _member_of_team_a(pool, cfg, reach):
    return _person(pool, cfg, _next("member"), (reach.cast.a,))["id"]


@pytest.mark.parametrize("column", ("archived_at", "deleted_at"))
def test_an_account_that_is_gone_is_no_active_member(client, pool, cfg, reach, column):
    """Their row in the team can outlast the account, so the row alone does not make them active."""
    uid = _member_of_team_a(pool, cfg, reach)
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET %s = now() WHERE id = :u" % column, u=uid)
    _refused_create(client, pool, reach.acting(reach.team_key, "alice"), {"canwrite": {"base": 30, "users": [uid]}})


def test_a_membership_that_was_archived_is_no_active_member(client, pool, cfg, reach):
    uid = _member_of_team_a(pool, cfg, reach)
    with pool.tx() as tx:
        tx.run("UPDATE oap.memberships SET is_archived = true WHERE user_id = :u", u=uid)
    _refused_create(client, pool, reach.acting(reach.team_key, "alice"), {"canwrite": {"base": 30, "users": [uid]}})


def test_an_active_member_can_still_be_named(client, pool, cfg, reach):
    """Without this, every test above passes on a build that refuses everyone."""
    uid = _member_of_team_a(pool, cfg, reach)
    r = client.post(ENTRIES, json={"title": _next("Named"), "canwrite": {"base": 30, "users": [uid]}}, headers=reach.acting(reach.team_key, "alice"))
    assert r.status_code == 201, r.text


@pytest.mark.parametrize("name", ("users", "teamgroups"))
@pytest.mark.parametrize("number", (0, -1, MOST_ID + 1, 2 ** 40), ids=("zero", "negative", "one-too-many", "far-too-many"))
def test_an_id_no_table_can_hold_is_refused_and_is_no_server_error(client, pool, reach, name, number):
    _refused_create(client, pool, reach.acting(reach.team_key, "alice"), {"canwrite": {"base": 30, name: [number]}})


@pytest.mark.parametrize("name", ("users", "teams", "teamgroups"))
def test_a_site_scope_key_gets_no_server_error_from_an_id_no_table_can_hold(client, pool, reach, name):
    title, top = _next("Must not exist"), _top(pool)
    r = client.post(ENTRIES, json={"title": title, "canwrite": {"base": 30, name: [2 ** 40]}}, headers=reach.acting(reach.site_key, "alice"))
    assert r.status_code < 500, r.text
    assert _top(pool) == top
    assert _how_many(pool, title) == 0


# ------------------------------------------------------------------------------ when the Host leaves a key alone
def test_an_update_about_to_run_takes_the_key_itself(host):  # noqa: F811
    """The record names a version that has not been tried. The running service must not be restarted for a key the update
    is about to carry."""
    host.write_secret(_service_env(host), OLD)
    host.take_new_key(_proposed(app_key=NEW, app_key_ref="this-sealing"))
    assert _restarts(host) == []
    assert _env(host) == OLD
    assert _read(_service_env(host)) == OLD
    assert host.state["pending"] == []


def test_an_application_being_removed_takes_no_key_and_keeps_running_until_it_goes(host):  # noqa: F811
    """With the file the service reads in place, so nothing but the rule can stop it."""
    host.write_secret(_service_env(host), OLD)
    host.take_new_key(_row(app_key=NEW, app_key_ref="this-sealing", action="remove"))
    assert _restarts(host) == []
    assert _env(host) == OLD
    assert _read(_service_env(host)) == OLD
    assert host.state["pending"] == []


def test_a_key_in_a_row_being_worked_is_never_on_disk(host, monkeypatch):  # noqa: F811
    """The Host saves its state before it starts on a row, and that row carries the key while the sealed copy lasts."""
    host.write_secret(_service_env(host), OLD)
    _an_update_that_fails_at(host, monkeypatch, "health")
    seen = {}

    def fetch(entry):
        seen["job"] = bool(host.state["job"])
        seen["state"] = _read(host.state_file)
        return "/stood-in"
    host.fetch = fetch
    host.keys = {APP: NEW}
    host.consider(_proposed(app_key=NEW, app_key_ref="this-sealing"))
    assert seen["job"]
    assert '"this-sealing"' in seen["state"]                                             # this is the row, and the reference may rest there
    assert NEW not in seen["state"]


# ------------------------------------------------------------------------------ what must go on working
def test_a_host_that_stopped_after_taking_the_key_still_reports_without_a_restart(host):  # noqa: F811
    """Whatever replaces the check that was fooled must still know this case: both files hold the key, and only the report
    is missing."""
    host.write_secret(_service_env(host), HELD + "OAP_APP=sample-app\n")
    host.write_secret(host.path("etc/oap-apps/%s/app.env" % APP), HELD)
    host.consider(_row(app_key=NEW, app_key_ref="this-sealing"))
    assert _restarts(host) == []
    assert [(r["result"], r.get("app_key_ref")) for r in host.state["pending"]] == [("ok", "this-sealing")]


def test_a_sealed_key_is_read_once_more_after_an_older_report(client, pool, world, reach):
    """The sequential case of the gap above, through the routes."""
    app = _next("read-again")
    pkg = ready(client, world, app)
    host_h = _host_key(client, world)
    row = wanted_row(client, host_h, app)
    assert report(client, host_h["Authorization"], app, pkg, action="update", step="key", app_key_ref="not-this-one").status_code == 201
    assert wanted_row(client, host_h, app)["app_key"] == row["app_key"]


# ------------------------------------------------------------------------------ a key is held when the service is on it
class Stopped(BaseException):
    """The Host stopping dead: nothing in it catches this, as nothing catches a power cut."""


def _stops_at_the_restart(h):
    real = h.service

    def service(verb, unit):
        if verb == "restart":
            raise Stopped()
        return real(verb, unit)
    h.service = service


def _started_again(h):
    """A new Host on the same folder, knowing only what reached the disk."""
    fresh = type(h)(h.root)
    fresh.ran = []

    def run(name, *args):
        fresh.ran.append((name,) + args)
        return subprocess.CompletedProcess(args, 0, "", "")
    fresh.run = run
    return fresh


def _failing_restarts(h):
    real = h.run

    def run(name, *args):
        if name == "service" and args[:1] == ("restart",):
            h.ran.append((name,) + args)
            return subprocess.CompletedProcess(args, 1, "", "")
        return real(name, *args)
    h.run = run
    return real


def _sent(h):
    """The look's reports are gone once they are sent."""
    h.state["pending"].clear()
    h.save()


def _after_a_failed_update(h, monkeypatch):
    """The application's own file has the new key, and the version still running has the old one."""
    h.write_secret(_service_env(h), OLD + "OAP_APP=sample-app\n")
    _an_update_that_fails_at(h, monkeypatch, "health")
    entry = _proposed(app_key=NEW, app_key_ref="this-sealing")
    h.keys = {APP: NEW}
    h.consider(entry)
    assert _env(h) == HELD
    _sent(h)
    return entry


def test_a_restart_still_owed_is_never_reported_as_success(host, monkeypatch):  # noqa: F811
    entry = _after_a_failed_update(host, monkeypatch)
    working = _failing_restarts(host)
    host.consider(entry)
    assert _results(host) == ["failed"]
    assert _read(_service_env(host)).startswith(HELD)                                    # both files have the key now, and the service does not
    _sent(host)
    host.consider(entry)
    assert _results(host) == [], "reported on a key the service never restarted on"
    host.run = working
    host.consider(entry)
    assert [(r["result"], r.get("app_key_ref")) for r in host.state["pending"]] == [("ok", "this-sealing")]
    assert len(_restarts(host)) == 3


def test_a_host_stopped_before_the_restart_makes_it_after_a_failed_update(host, monkeypatch):  # noqa: F811
    entry = _after_a_failed_update(host, monkeypatch)
    _stops_at_the_restart(host)
    with pytest.raises(Stopped):
        host.consider(entry)
    fresh = _started_again(host)
    fresh.consider(entry)
    assert _restarts(fresh) == [("service", "restart", fresh.unit(APP, VERSION))]
    assert [(r["result"], r.get("app_key_ref")) for r in fresh.state["pending"]] == [("ok", "this-sealing")]


def test_a_host_stopped_before_the_restart_still_owes_it(host):  # noqa: F811
    """What is owed reaches the disk before the file changes. Without that, the new Host finds the key in the file and
    believes the service took it."""
    host.write_secret(_service_env(host), OLD)
    entry = _row(app_key=NEW, app_key_ref="this-sealing")
    _stops_at_the_restart(host)
    with pytest.raises(Stopped):
        host.consider(entry)
    assert _read(_service_env(host)).startswith(HELD)
    fresh = _started_again(host)
    fresh.consider(entry)
    assert len(_restarts(fresh)) == 1
    assert [r["result"] for r in fresh.state["pending"]] == ["ok"]


def _a_running_service(h, port=9000):
    os.makedirs(os.path.dirname(h.route_file(APP)), exist_ok=True)
    h.put_route(h.route_file(APP), json.dumps({"app": APP, "port": port}))


def test_a_running_service_with_no_file_holds_no_key_whatever_the_application_file_says(host):  # noqa: F811
    _a_running_service(host)
    host.write_secret(host.path("etc/oap-apps/%s/app.env" % APP), HELD)
    assert not os.path.exists(_service_env(host))
    entry = _row(app_key=NEW, app_key_ref="this-sealing")
    host.consider(entry)
    host.consider(entry)
    assert _results(host) == ["failed"]
    assert _restarts(host) == []


def test_an_application_with_no_service_holds_its_key_in_its_own_file(host):  # noqa: F811
    """So the rule above must not reach this one, which has no second file to look at."""
    _a_running_service(host, port=None)
    host.write_secret(host.path("etc/oap-apps/%s/app.env" % APP), HELD)
    host.consider(_row(app_key=NEW, app_key_ref="this-sealing"))
    assert _restarts(host) == []
    assert [(r["result"], r.get("app_key_ref")) for r in host.state["pending"]] == [("ok", "this-sealing")]


def test_a_route_file_that_is_not_an_object_stays_inside_the_keys_handling(host):  # noqa: F811
    host.write_secret(_service_env(host), OLD)
    os.makedirs(os.path.dirname(host.route_file(APP)), exist_ok=True)
    host.put_route(host.route_file(APP), "[1]")
    entry = _row(app_key=NEW, app_key_ref="this-sealing", package_id=1)
    posted = _record_that_clears(host, entry)
    settled = dict(host.state["settled"])
    for _ in range(3):
        host.once()
    assert len(posted) == 1, posted
    assert (posted[0]["step"], posted[0]["app_key_ref"]) == ("key", "this-sealing")
    assert host.state["settled"] == settled


def test_a_service_file_that_is_not_text_stops_a_key_the_application_file_already_holds(host):  # noqa: F811
    host.write_secret(host.path("etc/oap-apps/%s/app.env" % APP), HELD)
    with open(_service_env(host), "wb") as fh:
        fh.write(b"OAP_API_KEY=old\n\xff\xfe\n")
    entry = _row(app_key=NEW, app_key_ref="this-sealing", package_id=1)
    posted = _record_that_clears(host, entry)
    settled = dict(host.state["settled"])
    for _ in range(3):
        host.once()
    assert [(p["result"], p["step"]) for p in posted] == [("failed", "key")]
    assert host.state["settled"] == settled


def test_a_key_found_to_be_held_clears_the_failure_it_had(host):  # noqa: F811
    """Left behind, it would keep the next failure of the same sealing from being reported at all."""
    host.write_secret(_service_env(host), HELD)
    host.write_secret(host.path("etc/oap-apps/%s/app.env" % APP), HELD)
    host.state["key_failed"][APP] = "this-sealing"
    host.consider(_row(app_key=NEW, app_key_ref="this-sealing"))
    assert host.state["key_failed"] == {}
    assert _results(host) == ["ok"]


# ------------------------------------------------------------------------------ values that reach past a table
@pytest.mark.parametrize("key", ("team_key", "site_key"))
@pytest.mark.parametrize("raw", (b'{"base": 1e999}', b'{"base": -1e999}', b'{"base": 30, "users": [1e999]}', b'{"base": 30, "teams": [1e999]}'),
                         ids=("base", "negative-base", "in-users", "in-teams"))
def test_a_number_too_large_to_read_gets_the_one_refusal(client, reach, key, raw):
    h = dict(reach.acting(getattr(reach, key), "admin"), **{"Content-Type": "application/json"})
    answer = client.post(ENTRIES, content=b'{"title": "Refused", "canwrite": ' + raw + b"}", headers=h)
    assert _fingerprint(answer) == _fingerprint(client.post(ENTRIES, json={"title": "Refused", "canwrite": {"base": 50}}, headers=h))


@pytest.mark.parametrize("name", ("users", "teams", "teamgroups"))
@pytest.mark.parametrize("number", (0, -1), ids=("zero", "negative"))
def test_a_site_scope_key_gets_the_one_refusal_for_an_id_nothing_has(client, pool, reach, name, number):
    _refused_create(client, pool, reach.acting(reach.site_key, "alice"), {"canwrite": {"base": 30, name: [number]}})


@pytest.mark.parametrize("key", ("team_key", "site_key"))
def test_a_template_no_table_can_hold_answers_as_one_that_does_not_exist(client, reach, key):
    h = reach.acting(getattr(reach, key), "alice")
    answer = client.post(ENTRIES, json={"title": "Refused", "template": TOO_BIG}, headers=h)
    assert _fingerprint(answer) == _fingerprint(client.post(ENTRIES, json={"title": "Refused", "template": NO_SUCH_ID}, headers=h))


def _no_server_error(pool, r, top):
    assert r.status_code < 500, r.text
    assert _top(pool) == top


@pytest.mark.parametrize("key", ("team_key", "site_key"))
@pytest.mark.parametrize("name", ("category", "status"))
def test_a_lookup_no_table_can_hold_is_no_server_error_when_making_a_record(client, pool, reach, key, name):
    title, top = _next("Must not exist"), _top(pool)
    r = client.post(ENTRIES, json={"title": title, name: TOO_BIG}, headers=reach.acting(getattr(reach, key), "alice"))
    _no_server_error(pool, r, top)
    assert _how_many(pool, title) == 0


@pytest.mark.parametrize("name", ("category", "status"))
def test_a_lookup_no_table_can_hold_is_no_server_error_when_changing_a_record(client, pool, reach, name):
    eid = reach.record(_next("In Team A"), "alice", ENTRIES, 30, 30)
    top = _top(pool)
    _no_server_error(pool, client.patch("%s/%d" % (ENTRIES, eid), json={name: TOO_BIG}, headers=reach.acting(reach.team_key, "alice")), top)


def test_a_person_no_table_can_hold_is_no_server_error(client, pool, reach):
    eid = reach.record(_next("In Team A"), "alice", ENTRIES, 30, 30)
    top = _top(pool)
    body = {"target_userid": TOO_BIG, "target_action": 10}
    _no_server_error(pool, client.post("%s/%d/request_actions" % (ENTRIES, eid), json=body, headers=reach.acting(reach.team_key, "alice")), top)


def test_a_link_target_no_table_can_hold_is_no_server_error(client, pool, reach):
    eid = reach.record(_next("In Team A"), "alice", ENTRIES, 30, 30)
    top = _top(pool)
    _no_server_error(pool, client.post("%s/%d/items_links/%d" % (ENTRIES, eid, TOO_BIG), headers=reach.acting(reach.team_key, "alice")), top)


@pytest.mark.parametrize("method, tail, kw", (("patch", "", {"json": {"title": "Changed"}}), ("post", "/comments", {"json": {"comment": "A comment"}}),
                                              ("post", "/uploads", {"files": {"file": ("a.txt", b"a small file", "text/plain")}}),
                                              ("post", "/items_links/1", {}), ("post", "/request_actions", {"json": {"target_userid": 1, "target_action": 10}})),
                         ids=("change", "comment", "upload", "link", "request"))
def test_a_record_no_table_can_hold_is_no_server_error(client, pool, reach, method, tail, kw):
    top = _top(pool)
    _no_server_error(pool, getattr(client, method)("%s/%d%s" % (ENTRIES, TOO_BIG, tail), headers=reach.acting(reach.team_key, "alice"), **kw), top)
