# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names
"""Work list D.3084a, #103 R125 (John Jones, Home 1380 q742, 2026-12-10): a new team starts with the four experiment
statuses a new 2.x team gets, in 2.x's order and colors: Running (29AEB9), Success (54AA08), Need to be redone (C0C0C0)
and Fail (C24F3D). Each is private to the team, as 2.x makes them (is_private 1), none is the default (2.x's status table
has no default), and each is one audit entry. Every way the platform makes a team does it: POST /teams, the first
administrator's Home team and `oap bootstrap`. Resource statuses and categories start empty, as on 2.x. A team that
already exists is not touched."""
import os

from oap import db
from oap import start
from oap.db import scratch

DEFAULTS = [("Running", "29AEB9"), ("Success", "54AA08"), ("Need to be redone", "C0C0C0"), ("Fail", "C24F3D")]


def _statuses(tx, team_id, group=1):
    return [(r["title"], r["color"].upper(), r["is_private"], r["is_default"], r["state"]) for r in tx.all(
        "SELECT title, color, is_private, is_default, state FROM oap.statuses WHERE team_id = :t AND lookup_group = :g "
        "ORDER BY ordering NULLS LAST, id", t=team_id, g=group)]


def _expected():
    return [(t, c, True, False, 1) for t, c in DEFAULTS]


def test_a_team_made_through_the_api_starts_with_the_four_statuses(client, world, pool):
    r = client.post("/api/v2/teams", json={"name": "D3084a new team"}, headers=world.h("sys"))
    assert r.status_code == 201, r.text
    tid = int(r.headers["location"].rsplit("/", 1)[-1])
    with pool.tx(readonly=True) as tx:
        assert _statuses(tx, tid) == _expected()
        assert _statuses(tx, tid, 2) == []                                            # resource statuses: none, as 2.x
        assert tx.val("SELECT count(*) FROM oap.categories WHERE team_id = :t", t=tid) == 0
        rows = tx.all("SELECT target, new_value, team_id FROM oap.audit_events WHERE category = "
                      "'team.experiments_status.create' AND team_id = :t ORDER BY id", t=tid)
    assert [r["new_value"] for r in rows] == [t for t, _c in DEFAULTS]
    # The team's own list, as a member reads it, offers them in that order (a new team's Status filter is not empty)
    listed = client.get("/api/v2/teams/%d/experiments_status" % tid, headers=world.h("sys")).json()
    assert [x["title"] for x in listed if x.get("team") == tid] == [t for t, _c in DEFAULTS]


def test_a_team_that_already_exists_is_not_given_statuses(client, world, pool):
    with pool.tx(readonly=True) as tx:
        assert _statuses(tx, world.teams["A"]) == []          # made by the world fixture before any of this, untouched


def test_a_refused_team_makes_no_statuses(client, world, pool):
    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT count(*) FROM oap.statuses")
    assert client.post("/api/v2/teams", json={"name": "D3084a refused"}, headers=world.h("admin")).status_code == 403
    assert client.post("/api/v2/teams", json={"name": "Team A"}, headers=world.h("sys")).status_code == 400
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.statuses") == before


def test_the_first_administrators_home_team_starts_with_them(base_params):
    with scratch.scratch(base_params, suffix="d3084a_%d" % os.getpid()) as name:
        p = db.Pool(scratch.params_for(base_params, name), size=1)
        try:
            uid = start.first_admin(p, "first@example.org")
            with p.tx(readonly=True) as tx:
                team = tx.val("SELECT team_id FROM oap.memberships WHERE user_id = :u", u=uid)
                assert _statuses(tx, team) == _expected()
        finally:
            p.close()


def test_bootstrap_makes_its_team_with_them(base_params, tmp_path):
    from oap import cli, settings as settings_mod
    from oap.auth import apikeys
    with scratch.scratch(base_params, suffix="d3084b_%d" % os.getpid()) as name:
        c = settings_mod.Settings(database_url="postgresql:///%s" % name, api_key_pepper_file=str(tmp_path / "pepper"),
                                  files_root=str(tmp_path / "files"), base_url="http://testserver")
        apikeys.make_pepper_file(c.api_key_pepper_file)
        out = cli.bootstrap(c, "boot@example.org", "Boot", "Strap", "Lab", str(tmp_path / "key"))
        p = db.Pool(c.db_params(), size=1)
        try:
            with p.tx(readonly=True) as tx:
                assert _statuses(tx, out["team"]) == _expected()
        finally:
            p.close()
