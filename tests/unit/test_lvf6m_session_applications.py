# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#64 LVF6m (John 2026-12-29 1:11 PM: apps install through the Platform, then are switched on per team).

GET /api/v2/oap/session answers `applications`: every application package the Host reports running, that the current team may
use, with an address on this server, as {app, brand, version, address}. The product's team menu draws them, so an application
installed through the Platform reaches a team's menu with no product change. Not listed: one only asked for (no Host report),
one removed, one outside a team's app list, one with no address. Scratch database only; touches no live system."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_packages_api import HOST_KEYS, approve, ready, report, uploaded, want  # noqa: E402

SESSION = "/api/v2/oap/session"


@pytest.fixture(scope="module")
def web(cfg, tmp_path_factory):
    f = tmp_path_factory.mktemp("lvf6m") / "web.json"
    f.write_text(json.dumps({"apps_domain": "apps.example.test", "host_prefix": "site-", "platform_host": "lab.other.test"}))
    keep = cfg.web_settings_file
    cfg.web_settings_file = str(f)
    yield f
    cfg.web_settings_file = keep


@pytest.fixture(scope="module")
def host(client, world):
    return client.post(HOST_KEYS, json={"name": "LVF6m Host"}, headers=world.h("sys")).json()["key"]


def listed(client, world, who="alice"):
    r = client.get(SESSION, headers=world.h(who))
    assert r.status_code == 200, r.text
    return {a["app"]: a for a in r.json()["applications"]}


def test_an_installed_application_is_listed_with_its_brand_and_address(client, world, web, host):
    pkg = uploaded(client, world, "lvf6m-reports", "1.0.3", extra={"brand": "Reports Plus"})
    assert approve(client, world, pkg).status_code == 200 and want(client, world, "lvf6m-reports", pkg).status_code == 200
    assert "lvf6m-reports" not in listed(client, world)            # asked for and approved, not yet installed by the Host
    assert report(client, host, "lvf6m-reports", pkg).status_code in (200, 201)
    got = listed(client, world)["lvf6m-reports"]
    assert got == {"app": "lvf6m-reports", "brand": "Reports Plus", "version": "1.0.3",
                   "address": "https://site-lvf6m-reports.apps.example.test/"}


def test_a_team_whose_app_list_leaves_it_out_is_not_offered_it(client, world, pool, web, host):
    pkg = ready(client, world, "lvf6m-listed")
    assert report(client, host, "lvf6m-listed", pkg).status_code in (200, 201)
    assert "lvf6m-listed" in listed(client, world, "bea")
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, 'lvf6m-other')", n="team_apps_%d" % world.teams["B"])
    try:
        assert "lvf6m-listed" not in listed(client, world, "bea")
        assert "lvf6m-listed" in listed(client, world, "alice")      # another team is not changed
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = :n", n="team_apps_%d" % world.teams["B"])


def test_a_removed_application_is_not_listed(client, world, web, host):
    pkg = ready(client, world, "lvf6m-gone")
    assert report(client, host, "lvf6m-gone", pkg).status_code in (200, 201)
    assert "lvf6m-gone" in listed(client, world)
    assert report(client, host, "lvf6m-gone", pkg, action="remove").status_code in (200, 201)
    assert "lvf6m-gone" not in listed(client, world)


def test_without_an_address_nothing_is_listed(client, world, cfg, host):
    pkg = ready(client, world, "lvf6m-nowhere")
    assert report(client, host, "lvf6m-nowhere", pkg).status_code in (200, 201)
    keep = cfg.web_settings_file
    cfg.web_settings_file = ""
    try:
        assert "lvf6m-nowhere" not in listed(client, world)
    finally:
        cfg.web_settings_file = keep


# #64 LVF6m review (12-30): the team's app list is the one switch for an application installed through the Platform, so a
# product's administration must know which applications those are, whatever any team's list says. GET /api/v2/oap/team-apps
# names them ("installed"): every application the Host reports running, including one a team's list leaves out; never one only
# asked for, nor one removed.
TEAM_APPS = "/api/v2/oap/team-apps"


def installed(client, world, who="sys"):
    r = client.get(TEAM_APPS, headers=world.h(who))
    assert r.status_code == 200, r.text
    got = r.json()
    assert isinstance(got.get("installed"), list), got
    return got["installed"]


def test_team_apps_names_every_installed_application_whatever_a_team_list_says(client, world, pool, web, host):
    pkg = uploaded(client, world, "lvf6m-inst", "1.0.0")
    assert approve(client, world, pkg).status_code == 200 and want(client, world, "lvf6m-inst", pkg).status_code == 200
    assert "lvf6m-inst" not in installed(client, world)             # asked for and approved, not yet running
    assert report(client, host, "lvf6m-inst", pkg).status_code in (200, 201)
    assert "lvf6m-inst" in installed(client, world)
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, 'lvf6m-other')", n="team_apps_%d" % world.teams["B"])
    try:
        assert "lvf6m-inst" not in listed(client, world, "bea")       # the team's list leaves it out: not offered to the team
        assert "lvf6m-inst" in installed(client, world)              # and still named as installed, for administration
        assert "lvf6m-inst" in installed(client, world, "bea")       # a member reads the names too (names only, no secret)
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = :n", n="team_apps_%d" % world.teams["B"])
    assert report(client, host, "lvf6m-inst", pkg, action="remove").status_code in (200, 201)
    assert "lvf6m-inst" not in installed(client, world)


def test_a_list_removed_with_null_gives_the_team_every_app_in_every_answer(client, world, pool, web, host):
    """#64 LVF6m review, rc11 walk on lablynxone-test: PATCH /config {team_apps_<team>: null} is the documented way to remove a
    team's list ("which gives the team every app"). It left a row whose value is null, which the team app list answer read
    as an EMPTY list (the team has no app), while the session's `applications` read it as no list (every app)."""
    pkg = ready(client, world, "lvf6m-null")
    assert report(client, host, "lvf6m-null", pkg).status_code in (200, 201)
    name, team = "team_apps_%d" % world.teams["B"], str(world.teams["B"])
    try:
        assert client.patch("/api/v2/config", json={name: "lvf6m-other"}, headers=world.h("sys")).status_code == 200
        assert client.get("/api/v2/oap/team-apps", headers=world.h("sys")).json()["teams"].get(team) == ["lvf6m-other"]
        assert "lvf6m-null" not in listed(client, world, "bea")
        assert client.patch("/api/v2/config", json={name: None}, headers=world.h("sys")).status_code == 200
        assert team not in client.get("/api/v2/oap/team-apps", headers=world.h("sys")).json()["teams"]   # no list: every app
        assert "lvf6m-null" in listed(client, world, "bea")                                             # and the session agrees
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = :n", n=name)
        report(client, host, "lvf6m-null", pkg, action="remove")
