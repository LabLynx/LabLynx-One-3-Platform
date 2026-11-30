# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives statuses and categories through the Compatibility API's own paths
"""A status or category made without is_private is the team's own, as on 2.x.

2.x's column defaults to 1, and every status its API makes, or a new team is given, is private (seen on a 2.x
site: the newest 15 statuses, a check's API-made one among them, are all is_private 1). The Platform made
them shared, so every other team's list carried them: on a stack, a newcomer alone in a new, empty team was
offered another team's Planned, Running and Done. A team that asks for a shared entry still gets one, and other
teams still see it, as 2.x shows them."""
import pytest

LOOKUPS = ("experiments_status", "items_status", "experiments_categories", "resources_categories")


def _made(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rstrip("/").rsplit("/", 1)[-1])


@pytest.mark.parametrize("lookup", LOOKUPS)
def test_a_lookup_made_without_is_private_stays_in_its_team(client, world, lookup):
    path = "/api/v2/teams/current/" + lookup
    own = _made(client.post(path, json={"name": "D3084 own", "color": "29AEB9"}, headers=world.h("admin")))
    shared = _made(client.post(path, json={"name": "D3084 shared", "color": "29AEB9", "is_private": 0},
                               headers=world.h("admin")))
    mine = {x["id"]: x for x in client.get(path, headers=world.h("alice")).json()}
    assert mine[own]["is_private"] == 1 and mine[shared]["is_private"] == 0
    theirs = {x["id"] for x in client.get(path, headers=world.h("bea")).json()}     # bea is in team B only
    assert own not in theirs, "another team is offered an entry made without is_private"
    assert shared in theirs, "another team is not offered an entry made shared"
