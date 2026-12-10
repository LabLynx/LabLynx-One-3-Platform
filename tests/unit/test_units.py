# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Units: services an application asks the Host to start and stop, one per team. Written with the build.

  THE MANIFEST. units lists kinds: kind, for (team), runtime with memory_mb and tasks, entry (a file of the package's server
  folder), health, ceiling, and key (act_for team, jobs). backup may be quiesced. Both sides read them word for word, and
  asks() adds each kind's words, so an update that adds a kind or raises its limits stops for a new approval.
  THE PLATFORM. A package's first approval approves each kind's ceiling; a ceiling past the installation's units total is
  refused; a site administrator changes one later, audited. The application's own key asks for its own units (GET, PUT,
  DELETE /api/v2/oap/units...), and the platform refuses an undeclared kind, a team that is not there, two teams without a
  sharing approval, and a new unit past the ceiling, each in words. A unit's key is its own, bound to one team, never
  site-wide, act-for only where its kind says. The wanted row carries the units and, for the Host alone, their sealed keys.
  The wanted read can be held open until the record changes.
  THE HOST. Starts a unit as its own account, folder, limits, reach, secret file and keys, reports it with its address,
  stops and removes it, refuses past the ceiling, past the installation's total and on a validated installation without a
  ceiling approved on record, restarts a unit that fails its health check, and across an update stops, backs up and starts
  every unit on the new version, putting everything back when that fails. A rollback states per folder what it loses.
  THE DEPLOY FILES. The unit templates are the application templates with four differences only; the root step names a
  unit's account as the Host does, gives reach only as pairs, and never joins two units.

Scratch database, a temporary folder and the Host's stand-ins only. Nothing here reaches a live installation.
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import time

import pytest

from host_stand_in import APP, Server
from oap_host import commands
from oap_host import package as host_package
from oap_host import units as host_units
from oap.packages import manifest as M
from test_application_outside import ADDRESS, OUTSIDE, RELAY_PORT
from test_application_reach import approve_all, put_wanted
from test_packages_api import PACKAGES, WANTED, host_key, package, upload, uploaded, wanted_row  # noqa: F401  (host_key is a fixture)
from test_swarm_driver import SwarmServer, provisioner, stand_in  # noqa: F401  (fixtures)

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEPLOY = os.path.join(HERE, "deploy")
UNITS = "/api/v2/oap/units"
CEILINGS = "/api/v2/oap/unit-ceilings"
SHARING = "/api/v2/oap/unit-sharing"
FILES = {"server/app.py": b"print('app')\n", "server/run.py": b"print('run')\n", "server/edit.js": b"// edit\n",
         "browser/index.html": b"<p>hello</p>\n"}
RUN = {"kind": "run", "for": "team", "runtime": {"language": "python", "memory_mb": 8, "tasks": 32}, "entry": "server/run.py",
       "health": "/healthz", "ceiling": 3}
EDIT = {"kind": "edit", "for": "team", "runtime": {"language": "node", "memory_mb": 16, "tasks": 32}, "entry": "server/edit.js",
        "health": "/healthz", "ceiling": 2, "key": {"act_for": "team"}}
KINDS = [RUN, EDIT]
RUNTIMES = {"python": {"version": "3.12.3"}, "node": {"version": "22.22.1"}}
_serial = iter(range(1, 100000))


def _next(stem):
    return "%s-%d" % (stem, next(_serial))


# ------------------------------------------------------------------------------------------------ the manifest
def manifest_of(units=KINDS, files=FILES, **more):
    return dict({"permissions": [], "files": {k: "0" * 64 for k in files}, "units": units}, **more)


BAD_KINDS = [
    "run",
    [dict(RUN, kind="Run")],
    [dict(RUN, kind="a" * 25)],
    [dict(RUN, **{"for": "site"})],
    [dict(RUN, runtime={"language": "python"})],
    [dict(RUN, runtime={"language": "ruby", "memory_mb": 8, "tasks": 8})],
    [dict(RUN, runtime={"language": "python", "memory_mb": 0, "tasks": 8})],
    [dict(RUN, entry="server/missing.py")],
    [dict(RUN, entry="server/edit.js")],
    [dict(RUN, entry="browser/index.html")],
    [dict(RUN, entry="server/../server/run.py")],
    [dict(RUN, health="healthz")],
    [dict(RUN, ceiling=0)],
    [dict(RUN, ceiling=True)],
    [dict(RUN, key={"act_for": "site"})],
    [dict(RUN, key={"site_wide": True})],
    [dict(RUN, service={"user": "root"})],
    [RUN, dict(EDIT, kind="run")],
]


@pytest.mark.parametrize("units", BAD_KINDS, ids=range(len(BAD_KINDS)))
def test_a_unit_kind_that_is_not_one_is_refused_on_both_sides(units):
    m = manifest_of(units)
    assert M.units_problems(m) and host_package.units_problems(m)
    assert M.unit_kinds(m) == {} == host_package.unit_kinds(m)


def test_two_kinds_are_read_the_same_on_both_sides_with_their_asks():
    m = manifest_of()
    assert M.units_problems(m) == [] == host_package.units_problems(m)
    assert sorted(M.unit_kinds(m)) == ["edit", "run"]
    asks = M.units_asks(m)
    assert asks == host_package.units_asks(m)
    assert {"unit:run", "unit:run:runtime:python", "unit:run:memory:8", "unit:run:tasks:32", "unit:edit", "unit:edit:runtime:node",
            "unit:edit:opens:MemoryDenyWriteExecute", "unit:edit:act-for:team", "unit:edit:memory:16", "unit:edit:tasks:32"} == asks


@pytest.mark.parametrize("value", ["paused", True, ""])
def test_backup_may_only_be_quiesced_on_both_sides(value):
    assert M.units_problems(manifest_of([], backup=value)) and host_package.units_problems(manifest_of([], backup=value))
    assert M.units_problems(manifest_of([], backup="quiesced")) == [] == host_package.units_problems(manifest_of([], backup="quiesced"))


def test_the_two_readers_say_it_word_for_word():
    def block(path):
        text = open(path, encoding="utf-8").read()
        return text[text.index("# Units."):text.index("\n\ndef extras_problems(m):")]
    assert block(os.path.join(HERE, "oap", "packages", "manifest.py")) == block(os.path.join(HERE, "host", "oap_host", "package.py"))


# ------------------------------------------------------------------------------------------------ the platform
def unit_package(client, world, app, version="1.0.0", permissions=(), kinds=KINDS, **extra):
    return uploaded(client, world, app, version, tuple(permissions), files=FILES, extra=dict({"units": kinds}, **extra))


def running_app(client, world, host_key, permissions=(), kinds=KINDS, ceilings=None, **extra):  # noqa: F811
    """An application with unit kinds, approved and wanted: its name and its own key."""
    app = _next("units-app")
    pkg = unit_package(client, world, app, permissions=permissions, kinds=kinds, **extra)
    body = {"permissions": pkg["permissions"], "asks": pkg["asks"]}
    if ceilings is not None:
        body["ceilings"] = ceilings
    r = client.post("%s/%d/approve" % (PACKAGES, pkg["id"]), json=body, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    assert put_wanted(client, world, app, pkg).status_code == 200
    return app, wanted_row(client, {"Authorization": host_key}, app)["app_key"]


def ask(client, key, kind, name, teams, state="running"):
    return client.put("%s/%s/%s" % (UNITS, kind, name), json={"teams": teams, "state": state}, headers={"Authorization": key})


def test_the_approval_screen_shows_each_kind_its_limits_and_the_ceiling(client, world):
    pkg = unit_package(client, world, _next("shown"))
    shown = {k["kind"]: k for k in pkg["unit_kinds"]}
    assert shown["run"]["runtime"] == RUN["runtime"] and shown["run"]["suggested"] == 3 and shown["run"]["memory_mb_at_most"] == 24
    assert shown["edit"]["key"] == {"act_for": "team"} and shown["edit"]["memory_mb_at_most"] == 32
    assert set(M.units_asks(manifest_of())) <= set(pkg["asks"])


def test_the_first_approval_approves_the_suggested_ceiling_or_the_one_it_names(client, world, host_key):  # noqa: F811
    app, _key = running_app(client, world, host_key, ceilings={"edit": 1})
    rows = {r["kind"]: r for r in client.get(CEILINGS, headers=world.h("sys")).json()["kinds"] if r["app"] == app}
    assert rows["run"]["ceiling"] == 3 and rows["edit"]["ceiling"] == 1 and rows["run"]["approval"]["by"]


def test_a_ceiling_past_the_installations_total_is_refused(client, world, host_key):  # noqa: F811
    pkg = unit_package(client, world, _next("too-many"))
    r = client.post("%s/%d/approve" % (PACKAGES, pkg["id"]), json={"permissions": [], "asks": pkg["asks"], "ceilings": {"run": 10000}},
                    headers=world.h("sys"))
    assert r.status_code == 422 and "MB" in r.text
    app, _key = running_app(client, world, host_key)
    r = client.put("%s/%s" % (CEILINGS, app), json={"kind": "run", "ceiling": 10000}, headers=world.h("sys"))
    assert r.status_code == 422 and "MB" in r.text


def test_an_update_adding_a_kind_stops_for_a_new_approval(client, world, host_key):  # noqa: F811
    app, _key = running_app(client, world, host_key, kinds=[RUN])
    bigger = unit_package(client, world, app, "2.0.0", kinds=[RUN, EDIT])
    r = put_wanted(client, world, app, bigger)
    assert r.status_code == 409 and "unit:edit" in r.text
    raised = unit_package(client, world, app, "2.0.1", kinds=[dict(RUN, runtime=dict(RUN["runtime"], memory_mb=9))])
    assert put_wanted(client, world, app, raised).status_code == 409


def test_a_ceiling_change_is_audited_and_says_whether_it_is_on_record(client, world, host_key):  # noqa: F811
    app, _key = running_app(client, world, host_key)
    assert client.put("%s/%s" % (CEILINGS, app), json={"kind": "run", "ceiling": 2}, headers=world.h("sys")).json()["approval"] is None
    assert client.put("%s/%s" % (CEILINGS, app), json={"kind": "run", "ceiling": 2, "approve": True}, headers=world.h("sys")).json()["approval"]
    assert client.put("%s/%s" % (CEILINGS, app), json={"kind": "nope", "ceiling": 2}, headers=world.h("sys")).status_code == 422
    for who in ("admin", "alice"):
        assert client.put("%s/%s" % (CEILINGS, app), json={"kind": "run", "ceiling": 1}, headers=world.h(who)).status_code == 403
    events = client.get("/api/v2/oap/audit", headers=world.h("sys"), params={"category": "application.unit_ceiling"}).json()["events"]
    mine = [e["detail"] for e in events if e["detail"]["app"] == app]
    assert [(d["kind"], d["ceiling"], d["on_record"]) for d in mine if not d.get("by_package_approval")] == [("run", 2, True), ("run", 2, False)]


def test_the_screen_reads_who_changed_each_ceiling_and_who_approved_each_sharing(client, world, host_key):  # noqa: F811
    """The Applications screen shows each change with who made it and when, from GET /unit-ceilings alone."""
    app, _key = running_app(client, world, host_key)
    assert client.put("%s/%s" % (CEILINGS, app), json={"kind": "run", "ceiling": 2}, headers=world.h("sys")).status_code == 200
    both = sorted([world.teams["A"], world.teams["B"]])
    assert client.put("%s/%s" % (SHARING, app), json={"unit": "shared", "teams": both}, headers=world.h("sys")).status_code == 200
    got = client.get(CEILINGS, headers=world.h("sys")).json()
    rows = {r["kind"]: r for r in got["kinds"] if r["app"] == app}
    assert rows["run"]["made_by"] == "Sys Test" and rows["run"]["made_at"] and rows["run"]["approval"] is None
    assert rows["edit"]["act_for"] == "team" and rows["run"]["act_for"] is None
    shared = [s for s in got["sharing"] if s["app"] == app]
    assert shared == [{"app": app, "unit": "shared", "teams": both, "approval": {"by": "Sys Test", "at": shared[0]["approval"]["at"]}}]
    assert client.request("DELETE", "%s/%s" % (SHARING, app), json={"unit": "shared"}, headers=world.h("sys")).status_code == 200
    assert not [s for s in client.get(CEILINGS, headers=world.h("sys")).json()["sharing"] if s["app"] == app]


def test_with_its_own_key_an_application_starts_and_stops_a_unit(client, world, host_key):  # noqa: F811
    app, key = running_app(client, world, host_key)
    team = world.teams["A"]
    r = ask(client, key, "run", "team-a-run", [team])
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "running" and r.json()["teams"] == [team]
    row = wanted_row(client, {"Authorization": host_key}, app)
    unit = next(u for u in row["units"] if u["name"] == "team-a-run")
    assert unit["state"] == "running" and set(unit["unit_keys"]) == {str(team)} and unit["unit_keys_ref"]
    assert "unit_keys" not in json.dumps(wanted_row(client, world.h("sys"), app)), "only the Host's read carries a unit's keys"
    assert row["unit_ceilings"]["run"] == {"ceiling": 3, "approved": True}
    assert ask(client, key, "run", "team-a-run", [team], "stopped").json()["state"] == "stopped"
    listed = client.get(UNITS, headers={"Authorization": key}).json()
    assert [(u["name"], u["state"]) for u in listed] == [("team-a-run", "stopped")]


@pytest.mark.parametrize("kind, teams, words", [("nope", "A", "declares no unit kind"), ("run", [999999], "no team"),
                                                ("run", "AB", "sharing")])
def test_each_refusal_says_why(client, world, host_key, kind, teams, words):  # noqa: F811
    _app, key = running_app(client, world, host_key)
    named = [world.teams[t] for t in teams] if isinstance(teams, str) else teams
    r = ask(client, key, kind, "some-unit", named)
    assert r.status_code == 422 and words in r.text


def test_two_teams_share_a_unit_only_with_a_sharing_approval_of_exactly_those_teams(client, world, host_key):  # noqa: F811
    app, key = running_app(client, world, host_key)
    both = sorted([world.teams["A"], world.teams["B"]])
    assert ask(client, key, "run", "shared", both).status_code == 422
    assert client.put("%s/%s" % (SHARING, app), json={"unit": "shared", "teams": both}, headers=world.h("admin")).status_code == 403
    assert client.put("%s/%s" % (SHARING, app), json={"unit": "shared", "teams": both}, headers=world.h("sys")).status_code == 200
    assert ask(client, key, "run", "shared", both + [world.teams["C"]]).status_code == 422
    assert ask(client, key, "run", "shared", both).status_code == 200
    keys = next(u for u in wanted_row(client, {"Authorization": host_key}, app)["units"] if u["name"] == "shared")["unit_keys"]
    assert set(keys) == {str(t) for t in both} and len(set(keys.values())) == 2, "one key for each team"


def test_a_new_unit_past_the_ceiling_is_refused(client, world, host_key):  # noqa: F811
    _app, key = running_app(client, world, host_key, ceilings={"edit": 1})
    assert ask(client, key, "edit", "one", [world.teams["A"]]).status_code == 200
    r = ask(client, key, "edit", "two", [world.teams["B"]])
    assert r.status_code == 422 and "ceiling" in r.text
    assert ask(client, key, "edit", "one", [world.teams["A"]], "stopped").status_code == 200, "a unit that exists still changes"


def test_the_units_routes_are_the_applications_own(client, world, host_key):  # noqa: F811
    app, key = running_app(client, world, host_key)
    other, other_key = running_app(client, world, host_key, kinds=[EDIT])
    assert ask(client, key, "run", "mine", [world.teams["A"]]).status_code == 200
    assert client.get(UNITS, headers={"Authorization": other_key}).json() == []
    assert ask(client, other_key, "run", "mine", [world.teams["A"]]).status_code == 422, "the other application has no run kind"
    assert client.delete("%s/run/mine" % UNITS, headers={"Authorization": other_key}).status_code == 404
    for who in ("alice", "admin"):
        assert client.get(UNITS, headers=world.h(who)).status_code == 403
        assert ask(client, world.keys[who], "run", "mine", [world.teams["A"]]).status_code == 403
    assert client.get(UNITS, headers={"Authorization": host_key}).status_code == 403
    assert any(u["app"] == app for u in client.get(UNITS, headers=world.h("sys")).json()), "a site administrator reads every unit"


@pytest.mark.parametrize("more", [{"version": "9.0.0"}, {"kind": "edit"}, {"ceiling": 99}, {"address": ADDRESS}])
def test_the_units_routes_cannot_change_a_version_kind_ceiling_or_address(client, world, host_key, more):  # noqa: F811
    _app, key = running_app(client, world, host_key)
    r = client.put("%s/run/u" % UNITS, json=dict({"teams": [world.teams["A"]], "state": "running"}, **more), headers={"Authorization": key})
    assert r.status_code == 400


def test_an_application_key_cannot_reach_the_ceilings_or_sharing(client, world, host_key):  # noqa: F811
    app, key = running_app(client, world, host_key)
    h = {"Authorization": key}
    assert client.get(CEILINGS, headers=h).status_code == 403
    assert client.put("%s/%s" % (CEILINGS, app), json={"kind": "run", "ceiling": 3}, headers=h).status_code == 403
    assert client.put("%s/%s" % (SHARING, app), json={"unit": "x", "teams": [1, 2]}, headers=h).status_code == 403


def unit_key(client, host_key, app, name, team):  # noqa: F811
    return next(u for u in wanted_row(client, {"Authorization": host_key}, app)["units"] if u["name"] == name)["unit_keys"][str(team)]


def test_a_units_key_reads_its_own_teams_records_and_not_another(client, world, host_key):  # noqa: F811
    app, key = running_app(client, world, host_key, permissions=("api:teams.read",))
    a, b = world.teams["A"], world.teams["B"]
    assert ask(client, key, "run", "reader", [a]).status_code == 200
    k = {"Authorization": unit_key(client, host_key, app, "reader", a)}
    assert client.get("/api/v2/teams/%d" % a, headers=k).status_code == 200
    assert client.get("/api/v2/teams/%d" % b, headers=k).status_code == 403
    assert client.get(UNITS, headers=k).status_code == 403, "a unit asks for no units"
    assert client.get(WANTED, headers=k).status_code == 403


def test_a_units_key_is_never_site_wide(client, world, host_key):  # noqa: F811
    app, key = running_app(client, world, host_key, permissions=("api:users.read",), key={"site_wide": True})
    assert client.get("/api/v2/users", headers={"Authorization": key}).status_code == 200, "the control: the application's key is"
    assert ask(client, key, "run", "plain", [world.teams["A"]]).status_code == 200
    k = {"Authorization": unit_key(client, host_key, app, "plain", world.teams["A"])}
    assert client.get("/api/v2/users", headers=k).status_code == 403


def test_a_units_key_carries_act_for_only_where_its_kind_declares_it(client, world, host_key, pool):  # noqa: F811
    app, key = running_app(client, world, host_key)
    assert ask(client, key, "run", "r", [world.teams["A"]]).status_code == 200
    assert ask(client, key, "edit", "e", [world.teams["A"]]).status_code == 200
    with pool.tx(readonly=True) as tx:
        scopes = {r["unit"]: r["act_for_scope"] for r in tx.all("SELECT unit, act_for_scope FROM oap.key_limits WHERE role = 'unit' AND app = :a", a=app)}
        teams = {r["team_id"] for r in tx.all("SELECT k.team_id FROM oap.api_keys k JOIN oap.key_limits l ON l.api_key_id = k.id "
                                               "WHERE l.role = 'unit' AND l.app = :a", a=app)}
    assert scopes == {"r": None, "e": "team"} and teams == {world.teams["A"]}


def test_removing_a_unit_keeps_its_folder_kills_its_keys_and_takes_its_addresses(client, world, host_key):  # noqa: F811
    app, key = running_app(client, world, host_key, outside=[dict(OUTSIDE[0], **{"for": ["run"]})])
    a = world.teams["A"]
    assert ask(client, key, "run", "gone", [a]).status_code == 200
    k = unit_key(client, host_key, app, "gone", a)
    r = client.put("/api/v2/oap/outside-addresses/%s" % app, json={"address": ADDRESS, "unit": "gone"}, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    r = client.put("/api/v2/oap/outside-addresses/%s" % app, json={"address": ADDRESS, "unit": "nobody"}, headers=world.h("sys"))
    assert r.status_code == 422
    r = client.delete("%s/run/gone" % UNITS, headers={"Authorization": key})
    assert r.status_code == 200 and r.json()["state"] == "removed" and r.json()["left_behind"] is True
    assert client.get("/api/v2/teams/%d" % a, headers={"Authorization": k}).status_code == 401
    assert [x for x in client.get("/api/v2/oap/outside-addresses", headers=world.h("sys")).json() if x["app"] == app and x["unit"]] == []
    events = client.get("/api/v2/oap/audit", headers=world.h("sys"), params={"category": "application.unit"}).json()["events"]
    assert [e["detail"]["change"] for e in events if e["detail"]["app"] == app] == ["removed", "start"]
    assert ask(client, key, "run", "gone", [a]).status_code == 200, "asked for again, it comes back on its folder"


def test_an_address_is_approved_for_a_unit_only_of_a_kind_its_for_names(client, world, host_key):  # noqa: F811
    app, key = running_app(client, world, host_key, outside=[dict(OUTSIDE[0], **{"for": ["run"]})])
    assert ask(client, key, "edit", "editor", [world.teams["A"]]).status_code == 200
    r = client.put("/api/v2/oap/outside-addresses/%s" % app, json={"address": ADDRESS, "unit": "editor"}, headers=world.h("sys"))
    assert r.status_code == 422 and "edit" in r.text


def test_the_hosts_report_of_a_unit_reads_back_and_clears_its_keys(client, world, host_key):  # noqa: F811
    app, key = running_app(client, world, host_key)
    assert ask(client, key, "run", "told", [world.teams["A"]]).status_code == 200
    row = wanted_row(client, {"Authorization": host_key}, app)
    ref = next(u for u in row["units"] if u["name"] == "told")["unit_keys_ref"]
    body = {"app": app, "unit": "told", "unit_state": "running", "address": "unit-a.invalid:18300", "version": "1.0.0", "sha256": row["sha256"],
            "action": "install", "result": "ok", "step": "unit", "reason": "", "left_behind": [], "unit_keys_ref": ref}
    assert client.post("/api/v2/oap/reports", json=body, headers={"Authorization": host_key}).status_code == 201
    told = client.get(UNITS, headers={"Authorization": key}).json()[0]["reported"]
    assert told["state"] == "running" and told["address"] == "unit-a.invalid:18300"
    assert "unit_keys" not in next(u for u in wanted_row(client, {"Authorization": host_key}, app)["units"] if u["name"] == "told")
    last = next((r for r in client.get("/api/v2/oap/reported", headers=world.h("sys")).json() if r["app"] == app), None)
    assert last is None or last["unit"] is None, "a unit's report never stands for the application's"
    body["unit"] = "no-such-unit"
    assert client.post("/api/v2/oap/reports", json=body, headers={"Authorization": host_key}).status_code == 422


def test_the_wanted_read_waits_for_a_change_and_answers_at_once_when_there_is_one(client, world, host_key):  # noqa: F811
    h = {"Authorization": host_key}
    first = client.get(WANTED, headers=h)
    stamp = first.headers["X-OAP-Wanted-Stamp"]
    started = time.monotonic()
    held = client.get(WANTED, headers=h, params={"wait": 1, "since": stamp})
    assert time.monotonic() - started >= 0.9 and held.headers["X-OAP-Wanted-Stamp"] == stamp
    started = time.monotonic()
    assert client.get(WANTED, headers=h, params={"wait": 20, "since": "something-else"}).status_code == 200
    assert time.monotonic() - started < 5
    _app, key = running_app(client, world, host_key)
    assert ask(client, key, "run", "news", [world.teams["A"]]).status_code == 200
    started = time.monotonic()
    after = client.get(WANTED, headers=h, params={"wait": 20, "since": stamp})
    assert time.monotonic() - started < 5 and after.headers["X-OAP-Wanted-Stamp"] != stamp
    assert client.get(WANTED, headers=h, params={"wait": 26}).status_code == 400


# ------------------------------------------------------------------------------------------------ the Host
def host_server(tmp_path, **conf):
    """A server whose host.json names the account steps, so the Host runs them; the stand-in answers every command."""
    conf.setdefault("commands", {"unit_account": ["unit-account"], "app_account": ["account"]})
    return Server(tmp_path, runtimes=RUNTIMES, limits={"memory_mb": 2048, "tasks": 512, "units_memory_mb": conf.pop("units_memory_mb", 4096)}, **conf)


def unit_row(name, kind="run", teams=(12,), state="running", at="2026-11-04T10:00:00", keys=True):
    row = {"name": name, "kind": kind, "teams": list(teams), "state": state, "requested_at": at}
    if keys:
        row.update(unit_keys={str(t): "key-%s-%d" % (name, t) for t in teams}, unit_keys_ref="ref-" + name)
    return row


CEILINGS_OK = {"run": {"ceiling": 3, "approved": True}, "edit": {"ceiling": 2, "approved": True}}


def sealed(server, version="1.0.0", kinds=KINDS, **keys):
    return server.seal(version, files=FILES, units=kinds, **keys)


def with_units(server, package, rows, ceilings=CEILINGS_OK, **more):
    return server.entry(package, approved_asks=host_package.asks(package.manifest), units=rows, unit_ceilings=ceilings, **more)


def install_with(server, rows, version="1.0.0", ceilings=CEILINGS_OK, **more):
    p = sealed(server, version, **more.pop("keys", {}))
    h = server.host()
    h.keys[APP] = "the-applications-key"
    h.consider(with_units(server, p, rows, ceilings, **more))
    return h, p


def unit_reports(h, name=None):
    return [r for r in h.state["pending"] if r.get("unit") and (name is None or r["unit"] == name)]


def service_of(name, version="1.0.0", template="oap-unit"):
    return "%s@%s--%s--%s.service" % (template, APP, version, name)


def test_the_host_starts_a_unit_as_its_own_account_folder_limits_reach_and_secret(tmp_path):
    server = host_server(tmp_path)
    h, _p = install_with(server, [unit_row("team-12-run")])
    service = service_of("team-12-run")
    assert service in server.running
    names = [row[0] for row in server.ran]
    order = [names.index(n) for n in ("unit_account", "unit_limits", "unit_reach")] + [server.ran.index(("service", "start", service))]
    assert order == sorted(order)
    assert ("unit_limits", service, "8", "32") in server.ran
    port = h.units.port(APP, "team-12-run")
    assert ("unit_reach", "add", APP, "team-12-run", str(port), str(h.state["ports"]["%s--1.0.0" % APP])) in server.ran
    [said] = unit_reports(h)
    assert said["unit_state"] == "running" and said["result"] == "ok" and said["address"] == "127.0.0.1:%d" % port
    assert said["unit_keys_ref"] == "ref-team-12-run"
    env = dict(line.split("=", 1) for line in open(h.units.env_file(APP, "1.0.0", "team-12-run")).read().splitlines())
    secret = open(h.units.secret_file(APP, "1.0.0", "team-12-run")).read().strip()
    assert env["OAP_UNIT_ENTRY"] == "/opt/lablynx/app/server/run.py" and env["OAP_API_KEY"] == "key-team-12-run-12" and env["OAP_UNIT_TEAMS"] == "12"
    assert env["OAP_APP_SERVICE"].startswith("127.0.0.1:") and secret and secret not in json.dumps(env), "the secret is in no environment"
    assert os.stat(h.units.secret_file(APP, "1.0.0", "team-12-run")).st_mode & 0o777 == 0o600
    assert os.path.isdir(server.path("var/lib/oap-apps/%s--team-12-run" % APP))
    # 6.2 review P62-08: the unit's data folder is never world-writable, not even until its account step runs
    assert os.stat(server.path("var/lib/oap-apps/%s--team-12-run" % APP)).st_mode & 0o777 == 0o700
    assert secret not in open(server.path("etc/oap-apps/%s--1.0.0.env" % APP)).read(), "the application never receives it"


def test_a_units_account_is_its_own_and_the_same_for_every_version():
    assert host_units.unit_account(APP, "team-12-run") == "oap-unit-%s--team-12-run" % APP
    long_one = host_units.unit_account("a-very-long-application-name", "team-12-run")
    assert len(long_one) <= 32 and long_one != host_units.unit_account("a-very-long-application-name", "team-13-run")
    assert host_units.unit_account(APP, "a") != host_units.unit_account(APP, "b") != "oap-app-" + APP


def test_a_unit_has_a_secret_of_its_own_the_same_for_every_version(tmp_path):
    server = host_server(tmp_path)
    h, _p = install_with(server, [unit_row("a"), unit_row("b", teams=(13,))])
    a, b = h.units.secret(APP, "a"), h.units.secret(APP, "b")
    assert a != b and server.host().units.secret(APP, "a") == a, "a new Host process derives the same secret"
    newer = sealed(server, "2.0.0")
    server.host().consider(with_units(server, newer, [unit_row("a", keys=False), unit_row("b", teams=(13,), keys=False)], requested_at="2026-11-05"))
    assert open(server.path("etc/oap-apps/%s--2.0.0--a.secret" % APP)).read().strip() == a
    assert os.stat(server.path(host_units.MASTER_KEY)).st_mode & 0o777 == 0o600


def test_a_stopped_unit_stops_and_loses_its_reach(tmp_path):
    server = host_server(tmp_path)
    h, p = install_with(server, [unit_row("u")])
    h.consider(with_units(server, p, [unit_row("u", state="stopped", at="2026-11-04T11:00:00", keys=False)]))
    assert service_of("u") not in server.running and ("unit_reach", "remove", APP, "u") in server.ran
    assert unit_reports(h, "u")[-1]["unit_state"] == "stopped"


def test_a_removed_unit_stops_and_its_folder_is_left_behind(tmp_path):
    server = host_server(tmp_path)
    h, p = install_with(server, [unit_row("u")])
    h.consider(with_units(server, p, [unit_row("u", state="removed", at="2026-11-04T11:00:00", keys=False)]))
    last = unit_reports(h, "u")[-1]
    assert service_of("u") not in server.running and last["unit_state"] == "removed" and last["left_behind"] == ["var/lib/oap-apps/%s--u" % APP]
    assert os.path.isdir(server.path("var/lib/oap-apps/%s--u" % APP))


def test_a_kind_the_sealed_package_does_not_declare_is_refused(tmp_path):
    server = host_server(tmp_path)
    h, _p = install_with(server, [unit_row("u", kind="other")])
    assert not any(s.startswith("oap-unit") for s in server.running)
    assert [r["result"] for r in unit_reports(h, "u")] == ["refused"]


def test_the_host_holds_a_kind_to_its_ceiling(tmp_path):
    server = host_server(tmp_path)
    rows = [unit_row(n, kind="edit", at="2026-11-04T10:0%d:00" % i) for i, n in enumerate(("e1", "e2", "e3"))]
    h, _p = install_with(server, rows)
    assert {s for s in server.running if s.startswith("oap-unit")} == {service_of("e1", template="oap-unit-node"), service_of("e2", template="oap-unit-node")}
    assert "ceiling" in unit_reports(h, "e3")[-1]["reason"]


def test_a_validated_installation_holds_a_unit_to_a_ceiling_approved_on_record(tmp_path):
    server = host_server(tmp_path, validated=True)
    h, _p = install_with(server, [unit_row("u")], ceilings={"run": {"ceiling": 3, "approved": False}})
    assert service_of("u") not in server.running and "approval on record" in unit_reports(h, "u")[-1]["reason"]


def test_the_installations_total_for_units_holds(tmp_path):
    server = host_server(tmp_path, units_memory_mb=20)
    h, _p = install_with(server, [unit_row("a", at="1"), unit_row("b", at="2"), unit_row("c", at="3")])
    assert {s for s in server.running if s.startswith("oap-unit")} == {service_of("a"), service_of("b")}
    assert "MB" in unit_reports(h, "c")[-1]["reason"]


def test_a_unit_whose_health_check_fails_is_restarted(tmp_path):
    server = host_server(tmp_path)
    h, p = install_with(server, [unit_row("u")])
    server.unhealthy.add("%s--u" % APP)
    restarts = len([r for r in server.ran if r == ("service", "restart", service_of("u"))])
    h.consider(with_units(server, p, [unit_row("u", keys=False)]))
    assert len([r for r in server.ran if r == ("service", "restart", service_of("u"))]) == restarts + 1
    assert unit_reports(h, "u")[-1]["result"] == "failed"
    server.unhealthy.clear()


def test_after_the_server_restarts_a_unit_wanted_running_runs_again(tmp_path):
    server = host_server(tmp_path)
    _h, p = install_with(server, [unit_row("u")])
    server.running.clear()                      # the server restarted: nothing runs
    h = server.host()
    h.consider(with_units(server, p, [unit_row("u", keys=False)]))
    assert service_of("u") in server.running and unit_reports(h, "u")[-1]["result"] == "ok"


def test_an_update_stops_backs_up_and_starts_every_unit_on_the_new_version_and_never_runs_two(tmp_path):
    server = host_server(tmp_path)
    h, _p = install_with(server, [unit_row("a"), unit_row("b", kind="edit", teams=(13,))])
    with open(server.path("var/lib/oap-apps/%s--a/kept.txt" % APP), "w") as fh:
        fh.write("written by 1.0.0")
    newer = sealed(server, "2.0.0")
    mark = len(server.ran)
    h = server.host()
    h.consider(with_units(server, newer, [unit_row("a", keys=False), unit_row("b", kind="edit", teams=(13,), keys=False)], requested_at="2026-11-05"))
    after = server.ran[mark:]
    new_app = after.index(("service", "start", "oap-app@%s--2.0.0.service" % APP))
    for name, template in (("a", "oap-unit"), ("b", "oap-unit-node")):
        backup = next(i for i, r in enumerate(after) if r[0] == "unit_backup" and r[1] == "%s--%s" % (APP, name))
        stop = after.index(("service", "stop", service_of(name, template=template)))
        start = after.index(("service", "start", service_of(name, "2.0.0", template)))
        assert stop < backup < new_app < start
        assert service_of(name, template=template) not in server.running and service_of(name, "2.0.0", template) in server.running
    assert open(server.path("var/lib/oap-apps/%s--a/kept.txt" % APP)).read() == "written by 1.0.0", "the next version reads what the last wrote"
    assert {r["unit_state"] for r in unit_reports(h)} == {"running"}


def test_a_unit_backup_that_fails_stops_the_update_with_the_old_version_and_units_serving(tmp_path):
    server = host_server(tmp_path)
    install_with(server, [unit_row("a")])
    server.failing.add("unit_backup")
    newer = sealed(server, "2.0.0")
    h = server.host()
    h.consider(with_units(server, newer, [unit_row("a", keys=False)], requested_at="2026-11-05"))
    assert h.state["apps"][APP]["version"] == "1.0.0" and service_of("a") in server.running
    assert not any("2.0.0" in s for s in server.running)
    assert any(r.get("step") == "data_backup" and r["result"] == "failed" for r in h.state["pending"] if not r.get("unit"))


def test_a_unit_that_will_not_start_on_the_new_version_puts_every_folder_back(tmp_path):
    server = host_server(tmp_path)
    install_with(server, [unit_row("a"), unit_row("b", at="2026-11-04T10:30:00")])
    with open(server.path("var/lib/oap-apps/%s--a/kept.txt" % APP), "w") as fh:
        fh.write("before")
    server.unhealthy.add("%s--2.0.0--b" % APP)
    newer = sealed(server, "2.0.0")
    h = server.host()
    real_start = h.units.start

    def start_and_write(app, version, name, u, kind):
        real_start(app, version, name, u, kind)
        if version == "2.0.0" and name == "a":
            with open(server.path("var/lib/oap-apps/%s--a/kept.txt" % APP), "w") as fh:
                fh.write("changed by 2.0.0")
    h.units.start = start_and_write
    h.consider(with_units(server, newer, [unit_row("a", keys=False), unit_row("b", at="2026-11-04T10:30:00", keys=False)], requested_at="2026-11-05"))
    assert h.state["apps"][APP]["version"] == "1.0.0"
    assert {service_of("a"), service_of("b"), "oap-app@%s--1.0.0.service" % APP} <= server.running
    assert not any("2.0.0" in s for s in server.running)
    assert open(server.path("var/lib/oap-apps/%s--a/kept.txt" % APP)).read() == "before"


def test_a_unit_whose_folder_cannot_be_put_back_is_reported_and_left_stopped(tmp_path):
    """The Host once said every folder was put back when the restore had failed, and started the unit on it."""
    server = host_server(tmp_path)
    install_with(server, [unit_row("a"), unit_row("b", at="2026-11-04T10:30:00")])
    server.unhealthy.add("%s--2.0.0--b" % APP)
    server.failing.add("unit_restore")
    newer = sealed(server, "2.0.0")
    h = server.host()
    h.consider(with_units(server, newer, [unit_row("a", keys=False), unit_row("b", at="2026-11-04T10:30:00", keys=False)], requested_at="2026-11-05"))
    assert h.state["apps"][APP]["version"] == "1.0.0"
    assert service_of("a") not in server.running and not any("--a.service" in s for s in server.running), "a stays stopped"
    assert {service_of("b"), "oap-app@%s--1.0.0.service" % APP} <= server.running
    whole = [r for r in h.state["pending"] if not r.get("unit") and r["result"] == "failed"]
    assert whole and "could not be put back" in whole[-1]["reason"] and "was put back" not in whole[-1]["reason"]
    assert any(r["unit_state"] == "failed" and "could not be put back" in r["reason"] for r in unit_reports(h, "a"))
    # and the next pass does not start it either
    h = server.host()
    h.consider(with_units(server, sealed(server, "1.0.0"), [unit_row("a", keys=False), unit_row("b", at="2026-11-04T10:30:00", keys=False)]))
    assert not any("--a.service" in s for s in server.running)


def test_a_rollback_states_per_folder_what_it_would_lose_and_puts_the_units_folders_back(tmp_path):
    server = host_server(tmp_path)
    install_with(server, [unit_row("a")])
    with open(server.path("var/lib/oap-apps/%s--a/kept.txt" % APP), "w") as fh:
        fh.write("before")
    older = server.seal("1.0.0", files=FILES, units=KINDS)      # the same bytes, sealed again for the rollback command
    newer = sealed(server, "2.0.0")
    server.host().consider(with_units(server, newer, [unit_row("a", keys=False)], requested_at="2026-11-05"))
    with open(server.path("var/lib/oap-apps/%s--a/kept.txt" % APP), "w") as fh:
        fh.write("after")
    h = server.host()
    view, _m, _sha = h.rollback_view(older.path)
    folders = view["would_lose_folders"]
    assert set(folders) == {"var/lib/oap-apps/" + APP, "var/lib/oap-apps/%s--a" % APP} and "unit a" in folders["var/lib/oap-apps/%s--a" % APP]
    assert h.rollback(older.path, view["token"], "A. Person") == 0
    assert open(server.path("var/lib/oap-apps/%s--a/kept.txt" % APP)).read() == "before"
    assert service_of("a") in server.running and service_of("a", "2.0.0") not in server.running


def test_removing_the_application_leaves_every_units_folder_behind(tmp_path):
    server = host_server(tmp_path)
    h, p = install_with(server, [unit_row("a"), unit_row("b", teams=(13,))])
    h.consider(dict(with_units(server, p, [unit_row("a", keys=False), unit_row("b", teams=(13,), keys=False)]), action="remove", requested_at="later"))
    removal = [r for r in h.state["pending"] if r.get("action") == "remove" and not r.get("unit")][-1]
    assert {"var/lib/oap-apps/%s--a" % APP, "var/lib/oap-apps/%s--b" % APP} <= set(removal["left_behind"])
    assert not any(s.startswith("oap-unit") for s in server.running)


def test_each_unit_is_a_caller_of_its_own_on_the_relays_list(tmp_path):
    server = host_server(tmp_path, relay_port=RELAY_PORT)
    approved = {"address": ADDRESS, "purpose": None, "unit": "a", "approval": {"by": "A. Admin", "at": "2026-11-04"}}
    wrong = dict(approved, unit="e")
    h, _p = install_with(server, [unit_row("a"), unit_row("e", kind="edit", teams=(13,))], approved_addresses=[approved, wrong],
                         keys={"outside": [dict(OUTSIDE[0], **{"for": ["run"]})]})
    with open(server.path("etc/oap-host/relay.json"), encoding="utf-8") as fh:
        listed = json.load(fh)["apps"][APP]
    assert listed["addresses"] == [], "an address approved for a unit does not open for the application's own service"
    assert [a["address"] for a in listed["units"]["a"]["addresses"]] == [ADDRESS] and listed["units"]["e"]["addresses"] == []
    assert listed["units"]["a"]["account"] == host_units.unit_account(APP, "a") and listed["units"]["a"]["token"] != listed["units"]["e"]["token"]
    env = dict(line.split("=", 1) for line in open(h.units.env_file(APP, "1.0.0", "a")).read().splitlines())
    assert env["OAP_RELAY_URL"].startswith("http://" + APP + "--a:" + listed["units"]["a"]["token"] + "@")
    assert any("for the edit unit e" in r["reason"] for r in h.state["pending"] if r.get("step") == "relay")


def test_under_swarm_a_unit_of_an_application_not_installed_asks_nothing(tmp_path, stand_in):  # noqa: F811
    """Units under the Swarm driver are tests/unit/test_swarm_units.py; here, only that nothing is asked before an install."""
    server = SwarmServer(tmp_path, stand_in)
    h = server.host()
    h.units.pass_({"app": APP, "units": [unit_row("u")]})
    assert unit_reports(h) == [] and stand_in.requests == []


def test_a_quiesced_backup_pauses_the_applications_writes_and_lets_it_resume(tmp_path):
    server = host_server(tmp_path)
    install_with(server, [], keys={"backup": "quiesced"})
    h = server.host()
    asked = []
    h.ask_app = lambda app, version, path: asked.append((path, len(server.ran))) or True
    newer = sealed(server, "2.0.0", backup="quiesced")
    h.consider(with_units(server, newer, [], requested_at="2026-11-05"))
    backup = next(i for i, r in enumerate(server.ran) if r[0] == "data_backup")
    assert [p for p, _ in asked] == ["/oap/quiesce", "/oap/resume"] and asked[0][1] <= backup < asked[1][1]
    assert ("service", "stop", "oap-app@%s--1.0.0.service" % APP) not in server.ran[:backup], "paused, so not stopped for the copy"


def test_a_quiesced_backup_stops_the_service_when_it_does_not_answer(tmp_path):
    server = host_server(tmp_path)
    install_with(server, [], keys={"backup": "quiesced"})
    h = server.host()
    h.ask_app = lambda app, version, path: False
    newer = sealed(server, "2.0.0", backup="quiesced")
    h.consider(with_units(server, newer, [], requested_at="2026-11-05"))
    backup = next(i for i, r in enumerate(server.ran) if r[0] == "data_backup")
    stop = server.ran.index(("service", "stop", "oap-app@%s--1.0.0.service" % APP))
    start_again = max(i for i, r in enumerate(server.ran) if r == ("service", "start", "oap-app@%s--1.0.0.service" % APP))
    assert stop < backup < start_again


def test_a_sqlite_database_a_rollback_restores_opens_and_passes_its_own_integrity_check(tmp_path):
    """An application's database is in its data folder, so the folder's backup and restore cover it."""
    import sqlite3
    server = host_server(tmp_path)
    install_with(server, [], keys={"backup": "quiesced"})
    db = server.path("var/lib/oap-apps/%s/runs.sqlite" % APP)
    with sqlite3.connect(db) as con:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("CREATE TABLE runs (id INTEGER PRIMARY KEY, what TEXT)")
        con.executemany("INSERT INTO runs (what) VALUES (?)", [("run %d" % i,) for i in range(50)])
    con.close()
    older = server.seal("1.0.0", files=FILES, units=KINDS, backup="quiesced")
    h = server.host()
    h.ask_app = lambda app, version, path: True
    h.consider(with_units(server, sealed(server, "2.0.0", backup="quiesced"), [], requested_at="2026-11-05"))
    with sqlite3.connect(db) as con:
        con.executemany("INSERT INTO runs (what) VALUES (?)", [("later %d" % i,) for i in range(10)])
    con.close()
    h = server.host()
    view, _m, _sha = h.rollback_view(older.path)
    assert h.rollback(older.path, view["token"], "A. Person") == 0
    with sqlite3.connect(db) as con:
        assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert con.execute("SELECT count(*) FROM runs").fetchone()[0] == 50
    con.close()


def test_the_host_asks_the_record_to_wait_once_it_has_a_stamp(tmp_path):
    server = host_server(tmp_path, long_poll_seconds=40)
    h = server.host()
    assert h.long_poll() == ""
    h.state["wanted_stamp"] = "abc"
    assert h.long_poll() == "?wait=25&since=abc"
    h.state["pending"].append({"app": APP})
    assert h.long_poll() == "", "a report waiting to go means a plain read"


# ------------------------------------------------------------------------------------------- the deploy files
def read(name):
    """A deploy file. The public copy holds back this server's own (oap-host.json among them), so a test of one skips there."""
    if not os.path.exists(os.path.join(DEPLOY, name)):
        pytest.skip("a published copy: %s is not part of it" % name)
    with open(os.path.join(DEPLOY, name), encoding="utf-8") as fh:
        return fh.read()


def settings_of(text):
    return [line for line in text.splitlines() if line and not line.startswith("#")]


@pytest.mark.parametrize("app_template, unit_template", [("oap-app@.service", "oap-unit@.service"), ("oap-app-node@.service", "oap-unit-node@.service")])
def test_a_unit_template_is_the_application_template_with_four_differences(app_template, unit_template):
    app, unit = settings_of(read(app_template)), settings_of(read(unit_template))
    gone, added = sorted(set(app) - set(unit)), sorted(set(unit) - set(app))
    assert [line.split("=", 1)[0] for line in gone] == ["Description", "ExecStart"]
    assert sorted(line.split("=", 1)[0] for line in added) == ["Description", "Environment", "ExecStart", "LoadCredential"]
    assert "ExecStart=" in "".join(added) and "${OAP_UNIT_ENTRY}" in next(line for line in added if line.startswith("ExecStart="))
    assert "LoadCredential=unit-secret:/etc/oap-apps/%i.secret" in added and "Environment=OAP_UNIT_SECRET_FILE=%d/unit-secret" in added
    assert len(unit) == len(app) + 2


def test_the_host_may_start_and_stop_unit_instances_and_the_unit_verbs_and_nothing_else_new():
    rules = read("50-oap-host.rules")
    assert re.search(r"oap-unit\(-node\)\?@", rules) and "unit\\\\x2daccount" in rules and "reach" in rules
    assert "daemon-reload" not in rules and "enable" not in rules


@pytest.mark.skipif(not shutil.which("systemd-escape"), reason="systemd-escape is not on this machine")
@pytest.mark.parametrize("verb, args", [("account", ["oap-app@sample-units--1.0.0.service"]),
                                        ("limits", ["oap-app@sample-units--1.0.0.service", "256", "64"]),
                                        ("backup", ["sample-units", "/x/sample-units--1.0.0.tar.gz"]),
                                        ("unit_account", ["oap-unit@sample-units--1.0.0--run-a.service"]),
                                        ("unit_limits", ["oap-unit-node@sample-units--1.0.0--run-a.service", "256", "64"]),
                                        ("unit_backup", ["sample-units--run-a", "/x/sample-units--run-a--1.0.0.tar.gz"]),
                                        ("unit_restore", ["sample-units--run-a", "/x/sample-units--run-a--1.0.0.tar.gz"]),
                                        ("unit_reach", ["add", "sample-units", "run-a", "9001", "8001"]),
                                        ("unit_reach", ["remove", "sample-units", "run-a"])])
def test_the_rule_lets_the_host_start_every_step_it_asks_for(verb, args, monkeypatch):
    """The unit the Host starts is named by systemd-escape, which writes the dash in unit-account as \\x2d. A rule that
    matched only the plain spelling refused every unit step on the demo server (task 751, 2026-11-06)."""
    started = []
    real_run = commands.subprocess.run

    def fake_run(argv, **kw):
        if argv[0] == "systemd-escape":
            return real_run(argv, **kw)
        started.append(argv[-1])
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(commands.subprocess, "run", fake_run)
    assert commands.app_step({"commands": {"service": ["systemctl"]}}, verb, args)
    rule = re.search(r"if \(/(\^oap-app-step@.*?)/\.test\(unit\)", read("50-oap-host.rules")).group(1)
    assert re.match(rule, started[0]), started[0]


def test_the_firewall_service_puts_the_kept_reach_back_at_boot():
    unit = read("oap-apps-firewall.service")
    load = unit.index("ExecStart=/usr/sbin/nft -f")
    assert unit.index("ExecStartPost=/usr/local/lib/oap/oap-app-step.py reach-load") > load


def test_the_root_step_sets_reach_in_the_servers_own_port_limit_and_opens_no_network_connection():
    """The step's nft adds a unit's reach to the server's oap_apps table. Under PrivateNetwork the step runs in a network
    of its own, whose limit is empty, so nft refused every reach on the demo server (task 751, 2026-11-07:
    "the port limit would not take the unit's reach"). The step must share the server's network and still open nothing."""
    unit = settings_of(read("oap-app-step@.service"))
    keys = dict(line.split("=", 1) for line in unit if "=" in line)
    assert keys.get("PrivateNetwork", "false").lower() not in ("true", "yes", "1", "on")
    assert "NetworkNamespacePath" not in keys and "JoinsNamespaceOf" not in keys
    assert keys.get("IPAddressDeny") == "any"
    families = keys.get("RestrictAddressFamilies", "").split()
    assert "AF_NETLINK" in families and not any(f in families for f in ("AF_INET", "AF_INET6", "AF_PACKET"))


def test_the_hosts_settings_name_every_unit_command():
    conf = json.loads(read("oap-host.json"))
    for name in ("unit_account", "unit_limits", "unit_backup", "unit_restore", "unit_reach", "unit_alive"):
        assert name in conf["commands"]
    assert conf["limits"]["units_memory_mb"] >= 0 and 0 < conf["long_poll_seconds"] <= 25


SEARCHED = ["oap-app@.service", "oap-app-node@.service", "oap-unit@.service", "oap-unit-node@.service", "oap-app-step.py",
            "50-oap-host.rules", "oap-apps.nft", "oap-apps-firewall.service", "oap-host.json"]


def test_nothing_makes_an_application_a_database_server_login_or_schema():
    """The Host, the deploy files an application runs under and the Swarm requests make no database for an application."""
    words = re.compile(r"CREATE\s+(DATABASE|ROLE|USER|SCHEMA)|createdb|createuser|pg_hba|postgres(ql)?://|mysql", re.I)
    host_dir = os.path.join(HERE, "host", "oap_host")
    texts = {name: open(os.path.join(host_dir, name), encoding="utf-8").read() for name in os.listdir(host_dir) if name.endswith(".py")}
    texts.update({name: read(name) for name in SEARCHED if os.path.exists(os.path.join(DEPLOY, name))})
    found = {name: words.findall(text) for name, text in texts.items() if words.search(text)}
    assert found == {}


# ------------------------------------------------------------------------------------------------ the root step
SCRIPT = os.path.join(DEPLOY, "oap-app-step.py")
if not os.path.exists(SCRIPT):
    pytest.skip("a published copy without the deploy folder", allow_module_level=True)
_spec = importlib.util.spec_from_file_location("oap_app_step_units", SCRIPT)
S = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(S)


@pytest.mark.parametrize("app, unit", [(APP, "team-12-run"), ("a-very-long-application-name", "team-12-run"), ("x", "y")])
def test_the_root_step_names_a_units_account_as_the_host_does(app, unit):
    assert S.unit_account_of(app, unit) == host_units.unit_account(app, unit)


@pytest.mark.parametrize("text", ["sample-app--1.0.0", "sample-app--1.0.0--", "sample-app--x--u", "Sample--1.0.0--u", "a--1.0.0--u--v",
                                  "a--1.0.0--u\nExecStart=/bin/sh"])
def test_the_root_step_refuses_what_is_not_a_units_instance(text):
    with pytest.raises(S.Bad):
        S.unit_instance_of(text)


def test_unit_limits_are_written_for_that_one_unit_instance(tmp_path):
    host_json = tmp_path / "host.json"
    host_json.write_text(json.dumps({"limits": {"memory_mb": 2048, "tasks": 512}}))
    (tmp_path / "units").mkdir()
    S.unit_limits(["node", "sample-app--1.0.0--e", "64", "32"], str(host_json), str(tmp_path / "units"))
    path = tmp_path / "units" / ("oap-unit-node@%s--1.0.0--e.service.d" % APP) / "60-oap-limits.conf"
    assert path.read_text() == "[Service]\nMemoryMax=64M\nTasksMax=32\n"
    with pytest.raises(S.Bad):
        S.unit_limits(["python", "sample-app--1.0.0--e", "4096", "32"], str(host_json), str(tmp_path / "units"))


class Nft:
    def __init__(self):
        self.elements, self.calls = set(), []

    def __call__(self, verb, pairs):
        self.calls.append((verb, tuple(pairs)))
        (self.elements.update if verb == "add" else self.elements.difference_update)(pairs)
        return True


@pytest.fixture
def reach_bench(tmp_path, monkeypatch):
    import pwd
    me = pwd.getpwuid(os.getuid())
    monkeypatch.setattr(S, "unit_account_of", lambda app, unit: me.pw_name)
    monkeypatch.setattr(S, "account_of", lambda app: me.pw_name)
    return str(tmp_path / "reach" / "pairs.json"), Nft(), me.pw_uid


def test_reach_gives_a_unit_and_its_application_each_others_port_and_takes_it_back(reach_bench):
    path, nft, uid = reach_bench
    S.reach(["add", APP, "a", "18300", "18201"], path, nft)
    assert nft.elements == {(uid, 18201), (uid, 18300)}
    S.reach_load([], path, nft)
    S.reach(["remove", APP, "a"], path, nft)
    assert nft.elements == set() and json.load(open(path)) == {}


def test_reach_never_joins_two_units(reach_bench):
    path, nft, _uid = reach_bench
    S.reach(["add", APP, "a", "18300", "18201"], path, nft)
    with pytest.raises(S.Bad):
        S.reach(["add", APP, "b", "18301", "18300"], path, nft)      # unit a's port given as an application's
    with pytest.raises(S.Bad):
        S.reach(["add", APP, "b", "18201", "18201"], path, nft)
    with pytest.raises(S.Bad):
        S.reach(["add", "other-app", "c", "18300", "18202"], path, nft)
    S.reach(["add", APP, "b", "18301", "18201"], path, nft)          # a second unit of the same application, its own port
    assert set(json.load(open(path))) == {APP + "--a", APP + "--b"}


@pytest.mark.parametrize("parts", [["add", APP, "a", "22", "18201"], ["add", APP, "a", "18300", "5432"], ["add", APP, "a", "18300"],
                                   ["open", APP, "a"], ["add", "../x", "a", "18300", "18201"], ["remove", APP, "a", "18300"]])
def test_reach_refuses_anything_but_its_own_shapes(reach_bench, parts):
    path, nft, _uid = reach_bench
    with pytest.raises(S.Bad):
        S.reach(parts, path, nft)
    assert nft.elements == set()


def test_reach_keeps_its_record_where_only_root_reads_it(reach_bench):
    path, nft, _uid = reach_bench
    S.reach(["add", APP, "a", "18300", "18201"], path, nft)
    assert os.stat(path).st_mode & 0o777 == 0o600 and os.stat(os.path.dirname(path)).st_mode & 0o777 == 0o700


def test_a_units_backup_name_belongs_to_that_unit():
    assert S.unit_backup_name(APP + "--a", APP + "--a--1.0.0.tar.gz")
    for bad in (APP + "--b--1.0.0.tar.gz", APP + "--a--x.tar.gz", APP + "--a--1.0.0.tar", "../" + APP + "--a--1.0.0.tar.gz"):
        with pytest.raises(S.Bad):
            S.unit_backup_name(APP + "--a", bad)


def test_a_units_folder_is_given_to_its_account_alone(tmp_path, monkeypatch):
    import pwd
    me = pwd.getpwuid(os.getuid())
    data = tmp_path / "data"
    folder = data / ("%s--a" % APP)
    folder.mkdir(parents=True)
    os.chmod(folder, 0o777)
    (tmp_path / "units").mkdir()
    monkeypatch.setattr(S, "unit_account_of", lambda app, unit: me.pw_name)
    S.unit_account(["python", "%s--1.0.0--a" % APP], str(tmp_path / "units"), str(data))
    assert os.stat(folder).st_mode & 0o777 == 0o700 and os.stat(folder).st_uid == me.pw_uid
    dropin = tmp_path / "units" / ("oap-unit@%s--1.0.0--a.service.d" % APP) / "50-oap-account.conf"
    assert dropin.read_text() == "[Service]\nUser=%s\nGroup=%s\n" % (me.pw_name, me.pw_name)


def test_the_host_leaves_the_backup_folder_to_the_root_step(tmp_path):
    """The root step (oap-app-step.py backups()) makes the backup folder and refuses one owned by any other account. A Host
    that made it first stopped every update on the demo at data_backup (task 497, 2026-11-06)."""
    server = host_server(tmp_path)
    install_with(server, [unit_row("a")])
    newer = sealed(server, "2.0.0")
    h = server.host()
    h.consider(with_units(server, newer, [unit_row("a", keys=False)], requested_at="2026-11-06"))
    assert server.backup_folder_found and server.backup_folder_found[0] is False
    assert h.state["apps"][APP]["version"] == "2.0.0"
