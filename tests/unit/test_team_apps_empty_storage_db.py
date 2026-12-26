# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#152 T23 (found live 12-25 9:15 PM): a team whose storage setting is empty must not break GET /api/v2/oap/team-apps.

On teams.lablynx.one one team's team_storage_mb_<id> row had no value. storage() then gives no limit for that team, and
all_plans() worded that missing limit, so the whole answer was a 500 for every team (the Teams page's plan figures and
app search depend on it). The team now reads with no limit and the answer is 200.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.people import freelimits as FL  # noqa: E402
from test_free_limits_db import free_on  # noqa: E402,F401
from test_signup import open_site  # noqa: E402,F401
from test_sso import app, cfg, idp  # noqa: E402,F401

GHOST = 987654321


def test_an_empty_team_storage_setting_does_not_break_team_apps(client, world, pool, free_on):
    name = FL.TEAM_STORAGE + str(GHOST)
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=name)
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, NULL)", n=name)
    try:
        got = client.get("/api/v2/oap/team-apps", headers=world.h("sys_site"))
        assert got.status_code == 200, got.text
        plan = got.json()["plans"].get(str(GHOST))
        assert plan is None or (plan["storage_limit"] is None and plan["storage_limit_bytes"] is None), plan
        with pool.tx() as tx:
            assert FL.all_plans(tx, [GHOST])[GHOST]["storage_limit"] is None
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = :n", n=name)
