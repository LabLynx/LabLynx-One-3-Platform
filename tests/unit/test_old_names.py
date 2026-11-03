# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The platform's old names for 90 days, then not at all (Charter Article 4.3, 7.1, 7.2; api/old_names.py).

The old routes under /api/v2/occ redirect to /api/v2/oap until the end of settings.old_names_until
(301 for GET, 308 for the rest, so a POST arrives with its method and body) and answer 404 after it;
the old record kind values are mapped until then and refused after; a person who has only the old
session cookie is not signed in, so the screen sends them through single sign-on once; and no route
of the Compatibility API is touched by any of it. The clock is injected (app.state.today)."""
import datetime as dt

import pytest
from fastapi.testclient import TestClient

from oap.api import old_names
from oap.auth import apikeys, sessions
from oap.main import create_app

UNTIL = dt.date(2027, 1, 28)
BEFORE = dt.date(2026, 11, 2)
LAST_DAY = UNTIL
AFTER = UNTIL + dt.timedelta(days=1)


@pytest.fixture(scope="module")
def app(cfg, world):
    cfg.old_names_until = UNTIL
    a = create_app(cfg)
    a.state.today = lambda: BEFORE
    return a


@pytest.fixture(scope="module")
def raw(app):
    """A client that does not follow redirects, so the redirect itself is what is read."""
    with TestClient(app, follow_redirects=False) as c:
        yield c


@pytest.fixture()
def on(app):
    def set_day(day):
        app.state.today = lambda: day
    yield set_day
    app.state.today = lambda: BEFORE


def _eid(raw, world, title="old names"):
    r = raw.post("/api/v2/experiments", json={"title": title}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def test_the_end_date_is_one_setting_90_days_after_the_switch():
    from oap import settings
    assert settings.OLD_NAMES_UNTIL == dt.date(2026, 10, 30) + dt.timedelta(days=90)
    assert settings.Settings().old_names_until == settings.OLD_NAMES_UNTIL


def test_an_old_get_redirects_301_with_its_query_before_the_end(raw, world, on):
    for day in (BEFORE, LAST_DAY):
        on(day)
        r = raw.get("/api/v2/occ/write-policy?x=1", headers=world.h("alice"))
        assert r.status_code == 301 and r.headers["location"] == "/api/v2/oap/write-policy?x=1"
    on(BEFORE)
    r = raw.get(r.headers["location"], headers=world.h("alice"))
    assert r.status_code == 200 and "read_only" in r.json()


def test_an_old_post_redirects_308_and_arrives_with_its_method_and_body(raw, world):
    eid = _eid(raw, world)
    body = {"target": "title", "text": "after the redirect"}
    r = raw.post("/api/v2/occ/experiments/%d/notes" % eid, json=body, headers=world.h("alice"))
    assert r.status_code == 308 and r.headers["location"] == "/api/v2/oap/entries/%d/notes" % eid
    for method in ("PUT", "PATCH", "DELETE"):
        assert raw.request(method, "/api/v2/occ/session", headers=world.h("alice")).status_code == 308
    # a client that follows the redirect (as a browser's fetch does) repeats the POST with its body
    with TestClient(raw.app) as follow:
        r = follow.post("/api/v2/occ/experiments/%d/notes" % eid, json=body, headers=world.h("alice"))
        assert r.status_code == 201 and r.history and r.history[0].status_code == 308
        log = follow.get("/api/v2/oap/entries/%d/changelog" % eid, headers=world.h("alice")).json()["entries"]
        assert any(e.get("new_value") == "after the redirect" or e.get("new") == "after the redirect"
                   or "after the redirect" in str(e) for e in log)


def test_old_kind_values_in_a_path_and_query_are_mapped_by_the_redirect(raw, world):
    r = raw.get("/api/v2/occ/audit?kind=experiments&record_id=5", headers=world.h("sys"))
    assert r.status_code == 301
    assert r.headers["location"] == "/api/v2/oap/audit?kind=entries&record_id=5"
    r = raw.put("/api/v2/occ/teams/1/experiments_status/order", json={"ids": []}, headers=world.h("admin"))
    assert r.status_code == 308 and r.headers["location"] == "/api/v2/oap/teams/1/entries_status/order"
    r = raw.get("/api/v2/occ/changes?kinds=experiments,items&cursor=0", headers=world.h("sys"))
    assert r.headers["location"] == "/api/v2/oap/changes?kinds=entries%2Citems&cursor=0"


def test_after_the_end_an_old_route_answers_404_get_and_post(raw, world, on):
    eid = _eid(raw, world, "after the end")
    on(AFTER)
    r = raw.get("/api/v2/occ/write-policy", headers=world.h("alice"))
    assert r.status_code == 404 and r.json()["code"] == 404 and "location" not in r.headers
    r = raw.post("/api/v2/occ/entries/%d/notes" % eid, json={"text": "x"}, headers=world.h("alice"))
    assert r.status_code == 404
    assert raw.get("/api/v2/occ", headers=world.h("alice")).status_code == 404
    # the new routes answer as before
    assert raw.get("/api/v2/oap/write-policy", headers=world.h("alice")).status_code == 200


def test_old_kind_values_in_bodies_and_answers_are_honored_until_the_end(raw, world, on):
    q = {"from": "experiments", "select": ["id", "links.experiments.title"], "limit": 5}
    r = raw.post("/api/v2/oap/query", json=q, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    new = raw.post("/api/v2/oap/query", json={"from": "entries", "select": ["id", "links.entries.title"],
                                                "limit": 5}, headers=world.h("alice"))
    assert new.status_code == 200 and new.json()["rows"] == r.json()["rows"]
    s = raw.get("/api/v2/oap/teams/%d/stats" % world.teams["A"], headers=world.h("admin")).json()
    assert s["entries"] == s["experiments"] and s["items_types"] == s["resource_templates"]
    on(AFTER)
    assert raw.post("/api/v2/oap/query", json=q, headers=world.h("alice")).status_code == 400
    s = raw.get("/api/v2/oap/teams/%d/stats" % world.teams["A"], headers=world.h("admin")).json()
    assert "entries" in s and "experiments" not in s and "resource_templates" not in s
    assert raw.get("/api/v2/oap/audit", params={"kind": "experiments"}, headers=world.h("sys")).status_code == 400
    assert raw.get("/api/v2/oap/audit", params={"kind": "entries"}, headers=world.h("sys")).status_code == 200


def test_the_own_routes_answer_the_platforms_own_kind_names(raw, world):
    eid = _eid(raw, world, "own names")
    r = raw.post("/api/v2/oap/entries/batch-read", json={"ids": [eid], "fields": ["title"]}, headers=world.h("alice"))
    assert r.status_code == 200 and r.json()["records"] == [{"title": "own names"}]
    # the stored code is not one of the own routes' names
    assert raw.post("/api/v2/oap/experiments/batch-read", json={"ids": [eid]},
                    headers=world.h("alice")).status_code == 400
    r = raw.post("/api/v2/oap/entries/%d/notes" % eid, json={"text": "own"}, headers=world.h("alice"))
    assert r.status_code == 201 and "/api/v2/oap/entries/%d/changelog?cursor=" % eid in r.headers["location"]
    feed = raw.get("/api/v2/oap/changes", params={"cursor": "0", "kinds": "entries"}, headers=world.h("alice")).json()
    assert feed["changes"] and {c["kind"] for c in feed["changes"]} == {"entries"}


def _old_key(pool, cfg, world, can_write=False):
    """A key as one was minted before the prefix changed: the row and the hash of the whole old text."""
    with pool.tx() as tx:
        kid = tx.val("SELECT nextval(pg_get_serial_sequence('oap.api_keys', 'id'))")
        key = "occ_%d_%s" % (kid, "B" * 43)
        tx.run("INSERT INTO oap.api_keys (id, user_id, team_id, name, hash_scheme, hash, can_write, site_scope) "
               "VALUES (:id, :u, :t, 'old prefix', 'hmac-sha256', :h, :w, false)", id=kid, u=world.users["alice"],
               t=world.teams["A"], h=apikeys.digest(apikeys.read_pepper(cfg.api_key_pepper_file), key), w=can_write)
    return kid, key


def test_a_new_key_is_minted_under_the_new_prefix_and_works_on_both_sides_of_the_date(raw, world, pool, cfg, on):
    with pool.tx() as tx:
        _kid, key = apikeys.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["alice"], world.teams["A"], "new")
    assert key.startswith("oap_")
    assert raw.get("/api/v2/users/me", headers={"Authorization": key}).status_code == 200
    on(AFTER)
    assert raw.get("/api/v2/users/me", headers={"Authorization": key}).status_code == 200


def test_an_old_prefix_key_works_through_the_last_day_and_is_refused_after_it(raw, world, pool, cfg, on):
    _kid, key = _old_key(pool, cfg, world)
    head = {"Authorization": key}
    assert raw.get("/api/v2/users/me", headers=head).status_code == 200
    on(LAST_DAY)
    assert raw.get("/api/v2/users/me", headers=head).status_code == 200
    on(AFTER)
    assert raw.get("/api/v2/users/me", headers=head).status_code == 401


def test_an_old_key_cannot_be_presented_under_the_new_prefix(raw, world, pool, cfg):
    _kid, key = _old_key(pool, cfg, world)
    assert raw.get("/api/v2/users/me", headers={"Authorization": "oap_" + key[4:]}).status_code == 401


def test_info_carries_the_old_fields_through_the_last_day_and_not_after(raw, world, on):
    head = world.h("alice")
    old = {"occ_version": "oap_version", "occ_api_revision": "oap_api_revision", "occ_source_url": "oap_source_url"}
    on(LAST_DAY)
    info = raw.get("/api/v2/info", headers=head).json()
    for was, now in old.items():
        assert was in info and info[was] == info[now]
    on(AFTER)
    info = raw.get("/api/v2/info", headers=head).json()
    assert not any(k.startswith("occ_") for k in info)
    assert info["oap_version"] and info["oap_api_revision"] and "oap_source_url" in info


def test_a_person_with_only_the_old_cookie_is_sent_to_sign_in(raw, world, pool, cfg):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users["bea"], world.teams["B"])
    assert sessions.COOKIE == "oap_session" and old_names.OLD_COOKIE != sessions.COOKIE
    raw.cookies.clear()
    raw.cookies.set(old_names.OLD_COOKIE, cookie)
    r = raw.get("/api/v2/oap/session")
    assert r.status_code == 401          # not signed in: the screen's answer to 401 is single sign-on
    raw.cookies.clear()
    raw.cookies.set(sessions.COOKIE, cookie)
    assert raw.get("/api/v2/oap/session").json()["userid"] == world.users["bea"]
    raw.cookies.clear()


def _routes(routes):
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:
            yield from _routes(inner.routes)
        else:
            yield r


def test_no_compatibility_api_route_is_touched(app, raw, world, on):
    own, compat = [], []
    for r in _routes(app.routes):
        p = getattr(r, "path", "")
        if p.startswith(("/api/v2/oap", "/auth/")):
            own.append(p)
        elif p.startswith(("/api/v2/", "/app/")) and p != "/api/v2/openapi.json":
            compat.append(p)
    assert len(compat) > 100 and len(own) > 20
    for p in compat:
        assert not old_names.is_old_route({"path": p, "root_path": ""}), p
        assert not p.startswith("/api/v2/oap") and not p.startswith(old_names.OLD_PREFIX), p
    # a Compatibility API request is answered by its route, never redirected, before or after the end
    for day in (BEFORE, AFTER):
        on(day)
        assert raw.get("/api/v2/users/me", headers=world.h("alice")).status_code == 200
        assert raw.get("/api/v2/experiments", headers=world.h("alice")).status_code == 200
        assert raw.get("/api/v2/info", headers=world.h("alice")).status_code == 200


def test_the_redirect_keeps_the_root_path(cfg, world):
    from oap import settings
    c2 = settings.Settings(**{k: getattr(cfg, k) for k in cfg.__dataclass_fields__ if k != "extra"})
    c2.root_path = "/occ"
    a = create_app(c2)
    a.state.today = lambda: BEFORE
    with TestClient(a, follow_redirects=False, root_path="/occ") as c:
        r = c.get("/api/v2/occ/write-policy", headers=world.h("alice"))
        assert r.status_code == 301 and r.headers["location"] == "/occ/api/v2/oap/write-policy"
