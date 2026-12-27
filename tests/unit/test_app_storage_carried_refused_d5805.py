# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server
"""Shared app storage (3.0.3, D.5805; specification 142-app-storage-spec v2 R8, approved by John 2026-12-26): the fourteen
tables 0050 carried into oap.app_records are reached only through the Platform's own feature routes (LabPortal's and the
core app's), never through the general store routes /api/v2/apps/{app}/collections/{collection}/... (oap/appstore/store.py
CARRIED).

  * the CARRIED list names exactly the fourteen carried tables, each with its owning app;
  * a key holding read and write on a carried collection, for the owning app, is refused on every general store route
    (list, read one, export, create, change, remove, restore) with "No such app collection", and nothing is written;
  * the same key on an ordinary collection it holds is served, so the refusal is the carried rule, not a missing permission.

Scratch database only; nothing here reaches a live installation."""
import types

import pytest

from oap.appstore import store as S
from oap.audit import writer as audit
from oap.auth import apikeys
from oap.packages import record as R

BASE = "/api/v2/apps/%s/collections/%s"
FOURTEEN = {
    "labportal": ("labportal_requests", "labportal_messages", "lab_staff"),
    "lablynx-one": ("resource_booking", "events", "storage_units", "record_containers", "compounds", "record_compounds",
                    "procurement_requests", "todo_items", "favorite_tags", "pins", "request_actions"),
}
ORDINARY = "carried_control"


def _key(cfg, pool, world, app, collections):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    perms = [S.permission(c, w) for c in collections for w in ("read", "write")]
    with pool.tx() as tx:
        return R.make_acting_key(tx, audit.Actor(kind="system"),
                                 types.SimpleNamespace(user_id=world.users["sys"], team_id=world.teams["C"]), pepper,
                                 {"app": app, "scope": "site", "name": "carried refusal test " + app,
                                  "permissions": perms})[1]


@pytest.fixture(scope="module")
def keys(cfg, pool, world):
    return {app: _key(cfg, pool, world, app, colls + (ORDINARY,)) for app, colls in FOURTEEN.items()}


def _count(pool):
    with pool.tx() as tx:
        return tx.val("SELECT count(*) FROM oap.app_records")


def test_the_carried_list_is_exactly_the_fourteen_tables():
    want = {(app, c) for app, colls in FOURTEEN.items() for c in colls}
    assert len(want) == 14
    assert set(S.CARRIED) == want


@pytest.mark.parametrize("app,coll", [(a, c) for a, cs in FOURTEEN.items() for c in cs])
def test_every_general_store_route_refuses_a_carried_table(client, pool, world, keys, app, coll):
    a = world.teams["A"]
    h = {"Authorization": keys[app]}
    base = BASE % (app, coll)
    before = _count(pool)
    calls = [
        ("get", base + "/records", {}),
        ("get", base + "/records/1", {}),
        ("get", base + "/export", {}),
        ("post", base + "/records", {"json": {"content": {"title": "planted"}}}),
        ("patch", base + "/records/1", {"json": {"content": {"title": "planted"}, "version": 1}}),
        ("delete", base + "/records/1", {"params": {"team": a, "version": 1}}),
        ("post", base + "/records/1/restore", {"json": {"version": 1}}),
    ]
    for method, path, more in calls:
        more = dict(more)
        more.setdefault("params", {"team": a})
        r = getattr(client, method)(path, headers=h, **more)
        assert r.status_code == 404, (method, path, r.status_code, r.text)
        assert "No such app collection" in r.text, (method, path, r.text)
    assert _count(pool) == before, "a refused call wrote to the store"


@pytest.mark.parametrize("app", sorted(FOURTEEN))
def test_the_same_key_is_served_on_an_ordinary_collection(client, world, keys, app):
    a = world.teams["A"]
    h = {"Authorization": keys[app]}
    r = client.post(BASE % (app, ORDINARY) + "/records", params={"team": a}, json={"content": {"n": 1}}, headers=h)
    assert r.status_code == 201, r.text
    r = client.get(BASE % (app, ORDINARY) + "/records", params={"team": a}, headers=h)
    assert r.status_code == 200 and r.json()["records"], r.text
