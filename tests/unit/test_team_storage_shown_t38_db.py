# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#152 T38 (R8, A8): the storage a team is shown follows what is really stored.

Team administration draws its "Storage: <used> used of <limit>" line from GET /api/v2/oap/team-apps ("plans"), the
Platform's per-team storage answer. These tests prove that read against the real scratch database, through HTTP and the
local test identity provider:

  * a fresh Free team reads 0 used of its owner's 10 GB; each real upload raises the used figure by exactly its bytes, and
    the per-team answer and the person's own session answer ("limits") always give the same figures;
  * a Free team with no owner reads its own per-team limit (1 GB, as shipped), and an upload raises its used figure too;
  * a person reads only their own team's figures; a team with no storage limit (Enterprise) is not named.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.people import freelimits as FL  # noqa: E402
from test_free_limits_db import (GB, _free_apps_named, _owner_key, _record, _upload, email_at, free_on,  # noqa: E402,F401
                                 new_address, new_domain, sign_in_from, team_of)
from test_signup import open_site  # noqa: E402,F401
from test_sso import app, cfg, idp  # noqa: E402,F401


def _plan(b, team):
    got = b.get("/api/v2/oap/team-apps")
    assert got.status_code == 200, got.text
    return got.json()["plans"].get(str(team))


def _limits(b):
    return b.get("/api/v2/oap/session").json()["limits"]


def test_each_upload_raises_the_used_figure_the_team_is_shown(app, idp, client, cfg, world, pool, free_on):
    e = email_at(new_domain("t38"))
    b, r = sign_in_from(app, idp, e, new_address())
    assert r.status_code == 302, r.text
    uid, team = team_of(pool, e)
    first = _plan(b, team)
    assert first == {"plan": FL.PLAN_FREE, "storage_limit_bytes": 10 * GB, "storage_limit": "10 GB",
                     "storage_used_bytes": 0, "storage_scope": "owner"}
    h = _owner_key(cfg, pool, uid, team)
    eid = _record(client, h, "T38 storage")
    sizes = (300 * 1024, 1024 * 1024 + 7)
    total = 0
    for i, n in enumerate(sizes):
        assert _upload(client, h, eid, os.urandom(n), "t38-%d.bin" % i).status_code == 201
        total += n
        now = _plan(b, team)
        assert now["storage_used_bytes"] == total, (now, total)              # real bytes, exactly
        assert now["storage_limit_bytes"] == 10 * GB and now["storage_limit"] == "10 GB"
        lim = _limits(b)                                                     # the session says the same
        assert (lim["storage_used_bytes"], lim["storage_limit_bytes"]) == (total, 10 * GB), lim
    # a site administrator reads the same figure for the team; a member of an Enterprise team does not see it
    site = client.get("/api/v2/oap/team-apps", headers=world.h("sys_site")).json()["plans"]
    assert site[str(team)]["storage_used_bytes"] == total
    assert all(str(t) not in site for t in world.teams.values())
    assert str(team) not in client.get("/api/v2/oap/team-apps", headers=world.h("alice")).json()["plans"]


def test_a_free_team_with_no_owner_is_shown_its_own_1_gb(app, idp, client, cfg, world, pool, free_on):
    e = email_at(new_domain("t38n"))
    b, r = sign_in_from(app, idp, e, new_address())
    assert r.status_code == 302, r.text
    uid, team = team_of(pool, e)
    h = _owner_key(cfg, pool, uid, team)
    eid = _record(client, h, "T38 no owner")
    with pool.tx() as tx:
        tx.run("UPDATE oap.memberships SET is_owner = false WHERE team_id = :t", t=team)
    try:
        before = _plan(b, team)
        assert (before["storage_limit"], before["storage_limit_bytes"], before["storage_scope"]) == ("1 GB", GB, "team")
        assert _upload(client, h, eid, os.urandom(200 * 1024), "own.bin").status_code == 201
        after = _plan(b, team)
        assert after["storage_used_bytes"] - before["storage_used_bytes"] == 200 * 1024, (before, after)
        assert after["storage_limit"] == "1 GB"
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.memberships SET is_owner = true WHERE team_id = :t AND is_admin", t=team)
