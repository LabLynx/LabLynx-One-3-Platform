# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""The list filter related + related_origin answers as 2.x does: the records that link TO the named record.

experiments?related=I&related_origin=items lists the experiments whose links name item I (2.x's experiments2items,
link_id = I). The Entries and Items grid reads an item's 'Used in' with it. Scratch databases only:
one for this file from conftest, dropped when it finishes."""


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _new(client, world, kind, title):
    rid = _id(client.post("/api/v2/%s" % kind, json={}, headers=world.h("alice")))
    assert client.patch("/api/v2/%s/%d" % (kind, rid), json={"title": title}, headers=world.h("alice")).status_code == 200
    return rid


def _ids(client, world, path):
    r = client.get(path, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    return sorted(x["id"] for x in r.json())


def test_related_lists_the_records_that_link_to_the_named_one(client, world):
    item = _new(client, world, "items", "Related: the instrument")
    other = _new(client, world, "items", "Related: another item")
    users = [_new(client, world, "experiments", "Related: used it %d" % i) for i in range(3)]
    stranger = _new(client, world, "experiments", "Related: did not use it")
    for e in users:
        assert client.post("/api/v2/experiments/%d/items_links/%d" % (e, item), json={}, headers=world.h("alice")).status_code == 201
    assert client.post("/api/v2/experiments/%d/items_links/%d" % (stranger, other), json={}, headers=world.h("alice")).status_code == 201
    # the item links to an experiment of its own: that is the other direction, and not 'used in'
    back = _new(client, world, "experiments", "Related: the item links to this one")
    assert client.post("/api/v2/items/%d/experiments_links/%d" % (item, back), json={}, headers=world.h("alice")).status_code == 201
    got = _ids(client, world, "/api/v2/experiments?related=%d&related_origin=items&limit=50" % item)
    assert got == sorted(users)
    assert _ids(client, world, "/api/v2/experiments?related=%d&related_origin=items&limit=50" % other) == [stranger]


def test_related_between_experiments_reads_the_same_way(client, world):
    target = _new(client, world, "experiments", "Related: linked experiment")
    a = _new(client, world, "experiments", "Related: links to it")
    assert client.post("/api/v2/experiments/%d/experiments_links/%d" % (a, target), json={}, headers=world.h("alice")).status_code == 201
    assert _ids(client, world, "/api/v2/experiments?related=%d&related_origin=experiments&limit=50" % target) == [a]
    assert _ids(client, world, "/api/v2/experiments?related=%d&related_origin=experiments&limit=50" % a) == []
