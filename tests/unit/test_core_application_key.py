# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabLynx.One's key on an installation with no Host: an application key made by the acting-key rule, never a person's
site-wide key (6.0 security review of the 3.x demo).

The demo's setup gave LabLynx.One (Core) its first site administrator's own site-scope key. Ticket redeem refuses such a
key (tickets.fits: only an application's or a unit's key), so nobody could sign in, and Core held a site administrator's
power. The demo now makes LabLynx.One an application key the way POST /api/v2/oap/application-keys does
(record.make_acting_key: app, scope site, the permissions LabLynx.One's own package asks for), on the server, while the
installation is still write-locked. Ticket start then has to accept an application whose identity.read a site
administrator approved with its key (no package on the record), which it did not.

Scratch database only. Nothing here reaches a live installation."""
import types
from urllib.parse import parse_qs, urlsplit

import pytest

from oap import writelock
from oap.audit import writer as audit
from oap.auth import apikeys, sessions
from oap.packages import record as R
from oap.packages import tickets as T

START = "/api/v2/oap/application-tickets/start"
REDEEM = "/api/v2/oap/application-tickets/redeem"
APP_KEYS = "/api/v2/oap/application-keys"
SITE = "https://demo.lablynx.one"
# LabLynx.One's own package manifest (Products build/one-package/manifest.json), what the demo's setup names
CORE_PERMISSIONS = ["api:entries.read", "api:entries.write", "api:events.read", "api:identity.read", "api:items.read",
                    "api:items.write", "api:jobs.write", "api:mail.write", "api:query.read", "api:site.read",
                    "api:teams.read", "api:teams.write", "api:templates.read", "api:templates.write", "api:users.read"]


@pytest.fixture
def demo_site(cfg):
    keep = (cfg.web_settings_file, getattr(cfg, "site_app", ""), getattr(cfg, "site_address", ""))
    cfg.web_settings_file, cfg.site_app, cfg.site_address = "", "lablynx-one", SITE
    try:
        yield cfg
    finally:
        cfg.web_settings_file, cfg.site_app, cfg.site_address = keep


def _session(cfg, pool, world, who="alice", team="A"):
    with pool.tx() as tx:
        return sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users[who], world.teams[team])


def _start(client, cookie, state="s1"):
    return client.get(START, params={"app": "lablynx-one", "state": state}, headers={"Cookie": "oap_session=" + cookie},
                      follow_redirects=False)


def _ticket(answer):
    where = urlsplit(answer.headers["location"])
    assert (where.scheme, where.netloc, where.path) == ("https", "demo.lablynx.one", "/"), answer.headers["location"]
    return parse_qs(where.fragment)["ticket"][0]


def _make_core_key_as_the_demo_does(cfg, pool, world):
    """tools/demo_setup.py core-key: the first site administrator approves, on the server, in-process."""
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        return R.make_acting_key(tx, audit.Actor(kind="system"),
                                 types.SimpleNamespace(user_id=world.users["sys"], team_id=world.teams["C"]), pepper,
                                 {"app": "lablynx-one", "scope": "site", "name": "LabLynx.One Core (demo)",
                                  "permissions": CORE_PERMISSIONS})[1]


def test_a_persons_site_key_is_refused_at_redeem(client, cfg, pool, world, demo_site):
    """What the demo had: the first administrator's own site-scope, write-capable key."""
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        _kid, site_key = apikeys.create(tx, pepper, world.users["sys"], world.teams["C"], "LabLynx.One Core (demo)",
                                        can_write=True, site_scope=True)
    cookie = _session(cfg, pool, world)
    ticket = T.make(pepper, "lablynx-one", world.users["alice"], "s1", cookie)
    r = client.post(REDEEM, json={"ticket": ticket, "state": "s1"}, headers={"Authorization": site_key})
    assert r.status_code == 403 and "not good for this application" in r.text
    # and it holds a site administrator's power: an administrator-only read answers it
    assert client.get("/api/v2/oap/addresses", headers={"Authorization": site_key}).status_code == 200


def test_core_signs_people_in_with_its_application_key_on_a_locked_installation(client, cfg, pool, world, demo_site,
                                                                                monkeypatch):
    writelock.lock_before_restore(pool)              # the demo's first start: locked, the API's key route refused
    assert writelock.is_locked(pool, cfg)
    r = client.post(APP_KEYS, json={"app": "lablynx-one", "scope": "site", "name": "x", "permissions": CORE_PERMISSIONS},
                    headers=world.h("sys"))
    assert r.status_code == 403                      # why the demo's setup makes it on the server
    key = _make_core_key_as_the_demo_does(cfg, pool, world)

    # plant: ticket start as it was (only a package's permissions count) refuses the demo's LabLynx.One
    monkeypatch.setattr(T, "may_ask", lambda tx, app: T.limits.IDENTITY in T.limits.held(tx, app))
    cookie = _session(cfg, pool, world)
    refused = _start(client, cookie)
    assert refused.status_code == 403 and "cannot ask who is signed in" in refused.text
    monkeypatch.undo()                               # revert: the fixed rule
    # plant: redeem as it was (a key alone held only a package's permissions) refuses the key
    early = _ticket(_start(client, cookie, "s0"))
    monkeypatch.setattr(T.limits, "held_for_a_person", T.limits.held)
    planted = client.post(REDEEM, json={"ticket": early, "state": "s0"}, headers={"Authorization": key})
    assert planted.status_code == 403 and "approved permissions do not cover" in planted.text
    monkeypatch.undo()

    answer = _start(client, cookie)
    assert answer.status_code == 302, answer.text
    redeemed = client.post(REDEEM, json={"ticket": _ticket(answer), "state": "s1"}, headers={"Authorization": key})
    assert redeemed.status_code == 200, redeemed.text
    who = redeemed.json()
    assert who["userid"] == world.users["alice"] and who.get("app_session")
    # the same ticket twice: refused
    assert client.post(REDEEM, json={"ticket": _ticket(answer), "state": "s1"},
                       headers={"Authorization": key}).status_code == 403


def test_core_application_key_is_not_a_site_administrator(client, cfg, pool, world, demo_site):
    with pool.tx() as tx:
        key_id = tx.val("SELECT l.api_key_id FROM oap.key_limits l JOIN oap.api_keys k ON k.id = l.api_key_id "
                        "WHERE l.app = 'lablynx-one' AND l.role = 'application' AND k.revoked_at IS NULL")
        assert key_id is not None
        limit = apikeys.key_limit(tx, key_id)
        site_scope = tx.val("SELECT site_scope FROM oap.api_keys WHERE id = :k", k=key_id)
        owner = tx.one("SELECT u.email, u.is_sysadmin FROM oap.api_keys k JOIN oap.users u ON u.id = k.user_id "
                       "WHERE k.id = :k", k=key_id)
        held = T.limits.held_for_a_person(tx, "lablynx-one")
    assert limit["role"] == "application" and limit["app"] == "lablynx-one" and limit["act_for_scope"] == "site"
    assert not site_scope and not owner["is_sysadmin"] and owner["email"] == "app-lablynx-one@oap-service.invalid"
    assert held == set(CORE_PERMISSIONS)


def test_an_application_with_no_identity_permission_still_cannot_ask(client, cfg, pool, world, demo_site):
    """The fix widens nothing else: a key approved without api:identity.read gets no ticket."""
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        R.make_acting_key(tx, audit.Actor(kind="system"),
                          types.SimpleNamespace(user_id=world.users["sys"], team_id=world.teams["C"]), pepper,
                          {"app": "no-identity-app", "scope": "site", "name": "n", "permissions": ["api:entries.read"]})
        assert not T.may_ask(tx, "no-identity-app")
        assert T.may_ask(tx, "lablynx-one")
