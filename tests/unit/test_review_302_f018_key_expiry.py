# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - keys are made and listed through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names
"""An API key a person makes has an
end. It ends on the day they choose, never later than the site's api_key_max_days (365 by default), and a key past its
end is refused like a revoked one. Keys made before (and keys carried from 2.x, the Host's, application and unit keys)
have no end and keep working. Each test fails on the code before migration 0025."""
import datetime as dt

from oap import timefmt


def _make(client, world, who="bea", **body):
    return client.post("/api/v2/apikeys", json={"name": "expiry-test", **body}, headers=world.h(who))


def _listed(client, world, kid, who="bea"):
    rows = client.get("/api/v2/apikeys", headers=world.h(who)).json()
    return next(r for r in rows if r["id"] == kid)


def _set_max(pool, value):
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('api_key_max_days', :v) "
               "ON CONFLICT (name) DO UPDATE SET value = :v", v=value)


def _clear_max(pool):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = 'api_key_max_days'")


def test_f018_a_new_key_ends_after_365_days_by_default(client, world, pool):
    _clear_max(pool)
    r = _make(client, world)
    assert r.status_code == 201, r.text
    row = _listed(client, world, r.json()["id"])
    end = timefmt.parse_datetime(row["valid_until"])
    days = (end - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400
    assert 364.9 < days <= 365.01, row


def test_f018_a_key_past_its_end_is_refused(client, world, pool):
    r = _make(client, world)
    kid, key = r.json()["id"], r.json()["key"]
    assert client.get("/api/v2/users/me", headers={"Authorization": key}).status_code == 200
    with pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET expires_at = now() - interval '1 second' WHERE id = :k", k=kid)
    assert client.get("/api/v2/users/me", headers={"Authorization": key}).status_code == 401
    # a key with no end, made before, still works
    assert client.get("/api/v2/users/me", headers=world.h("bea")).status_code == 200


def test_f018_a_person_may_choose_an_earlier_day_but_not_a_later_one(client, world, pool):
    _set_max(pool, "30")
    try:
        day = (timefmt.today() + dt.timedelta(days=10)).isoformat()
        r = _make(client, world, valid_until=day)
        assert r.status_code == 201, r.text
        assert _listed(client, world, r.json()["id"])["valid_until"] == day + " 23:59:59"
        late = (timefmt.today() + dt.timedelta(days=40)).isoformat()
        r = _make(client, world, valid_until=late)
        assert r.status_code == 400 and "at most 30 days" in r.text, r.text
        r = _make(client, world, valid_until=(timefmt.today() - dt.timedelta(days=1)).isoformat())
        assert r.status_code == 400 and "passed" in r.text, r.text
        assert _make(client, world, valid_until="next week").status_code == 400
    finally:
        _clear_max(pool)


def test_f018_a_site_may_allow_keys_with_no_end(client, world, pool):
    _set_max(pool, "0")
    try:
        r = _make(client, world)
        assert r.status_code == 201, r.text
        assert _listed(client, world, r.json()["id"])["valid_until"] is None
    finally:
        _clear_max(pool)


def test_f018_the_setting_takes_whole_days_only(client, world, pool):
    r = client.patch("/api/v2/config", json={"api_key_max_days": "a year"}, headers=world.h("sys"))
    assert r.status_code == 400 and "whole number" in r.text, r.text
    r = client.patch("/api/v2/config", json={"api_key_max_days": "90"}, headers=world.h("sys"))
    assert r.status_code in (200, 204), r.text
    assert client.get("/api/v2/config", headers=world.h("sys")).json()["api_key_max_days"] == "90"
    _clear_max(pool)
