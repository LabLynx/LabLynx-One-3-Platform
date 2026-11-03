# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""A team's status and category lists are in one stated order: by ordering with empty first, then
by id. The order does not change with who is looking."""


def test_lists_sort_by_ordering_with_empty_first_then_id(client, world):
    h = world.h("admin")
    ids = []
    for name in ("Order A", "Order B", "Order C"):
        r = client.post("/api/v2/teams/current/experiments_status",
                        json={"name": name, "color": "29AEB9"}, headers=h)
        assert r.status_code == 201
        ids.append(int(r.headers["location"].rsplit("/", 1)[-1]))
    r = client.patch("/api/v2/teams/current/experiments_status/%d" % ids[0], json={"ordering": 5}, headers=h)
    assert r.status_code == 200
    rows = client.get("/api/v2/teams/current/experiments_status", headers=h).json()
    got = [x["id"] for x in rows]
    assert got.index(ids[1]) < got.index(ids[2]) < got.index(ids[0])
    keys = [(x.get("ordering") is not None, x.get("ordering") or 0, x["id"]) for x in rows]
    assert keys == sorted(keys)


def test_the_order_is_the_same_on_every_read(client, world):
    h = world.h("admin")
    first = client.get("/api/v2/teams/current/experiments_status", headers=h).json()
    assert first == client.get("/api/v2/teams/current/experiments_status", headers=h).json()
