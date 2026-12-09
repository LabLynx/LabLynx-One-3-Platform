# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""D.4017 (found by the 6.0 review's sign-in proof): the stack site's ticket comes back to a path the stack names.

A ticket always went back to https://<site>/#ticket=..., the site's root. Where the site's root is a page of its own (the
demo's Welcome Page) and the application's ticket page is elsewhere (/eln-ai/one/ticket), the person landed on that page
and the ticket was never used: signed in to the Platform, but not to the application until the next click.
OAP_SITE_TICKET_PATH names the path on the stack's site that a ticket for the stack's own application comes back to.
Empty (the default) keeps the site's root, as before. It is a setting of the stack file, never of an API caller, and only
the application OAP_SITE_APP names gets it.

Scratch database only. Nothing here reaches a live installation.
"""
import os
import sys
from urllib.parse import parse_qs, urlsplit

import pytest

from oap import settings as settings_mod
from oap.auth import apikeys, sessions

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_packages_api import HOST_KEYS, ready, wanted_row  # noqa: E402

START = "/api/v2/oap/application-tickets/start"
REDEEM = "/api/v2/oap/application-tickets/redeem"
SITE = "https://site-teams.example.org"
PATH = "/eln-ai/one/ticket"


def _start(client, cfg, pool, world, app):
    with pool.tx() as tx:
        cookie = sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["alice"], world.teams["A"])
    return client.get(START, params={"app": app, "state": "s"}, headers={"Cookie": "oap_session=" + cookie},
                      follow_redirects=False)


def test_the_stack_sites_ticket_comes_back_to_the_named_path(client, cfg, pool, world):
    keep = (cfg.web_settings_file, cfg.site_app, cfg.site_address, getattr(cfg, "site_ticket_path", ""))
    try:
        cfg.web_settings_file = ""
        host_key = client.post(HOST_KEYS, json={"name": "the stack's Host"}, headers=world.h("sys")).json()["key"]
        ready(client, world, "lablynx-one", permissions=("api:identity.read",))
        key = wanted_row(client, {"Authorization": host_key}, "lablynx-one")["app_key"]
        cfg.site_app, cfg.site_address = "lablynx-one", SITE
        for path, landing in (("", "/"), (PATH, PATH)):
            cfg.site_ticket_path = path
            answer = _start(client, cfg, pool, world, "lablynx-one")
            assert answer.status_code == 302, answer.text
            where = urlsplit(answer.headers["location"])
            assert (where.scheme, where.netloc, where.path, where.query) == ("https", "site-teams.example.org", landing, "")
            ticket = parse_qs(where.fragment)["ticket"][0]
            assert parse_qs(where.fragment)["state"] == ["s"]
            r = client.post(REDEEM, json={"ticket": ticket, "state": "s"}, headers={"Authorization": key})
            assert r.status_code == 200, r.text
    finally:
        cfg.web_settings_file, cfg.site_app, cfg.site_address, cfg.site_ticket_path = keep


@pytest.mark.parametrize("bad", ["eln-ai/one/ticket", "/eln-ai/one/ticket/", "/a/../b", "/a?x=1", "/a#b", "//evil.example",
                                 "/a b", "/a\\b", "/%2e%2e/x"])
def test_a_ticket_path_that_is_not_a_plain_path_stops_the_platform(tmp_path, bad):
    env = tmp_path / "oap.env"
    env.write_text("OAP_SITE_APP=lablynx-one\nOAP_SITE_ADDRESS=%s\nOAP_BASE_URL=https://site-platform.example.org\n"
                   "OAP_SESSION_COOKIE_HOST_PREFIX=1\nOAP_SITE_TICKET_PATH=%s\n" % (SITE, bad))
    with pytest.raises(ValueError, match="OAP_SITE_TICKET_PATH"):
        settings_mod.load(env_file=str(env))


def test_a_ticket_path_without_a_stack_site_stops_the_platform(tmp_path):
    env = tmp_path / "oap.env"
    env.write_text("OAP_SITE_TICKET_PATH=%s\n" % PATH)
    with pytest.raises(ValueError, match="OAP_SITE_TICKET_PATH"):
        settings_mod.load(env_file=str(env))


def test_the_ticket_path_is_read_and_defaults_to_the_sites_root(tmp_path):
    assert settings_mod.Settings().site_ticket_path == ""
    env = tmp_path / "oap.env"
    env.write_text("OAP_SITE_APP=lablynx-one\nOAP_SITE_ADDRESS=%s\nOAP_BASE_URL=https://site-platform.example.org\n"
                   "OAP_SESSION_COOKIE_HOST_PREFIX=1\nOAP_SITE_TICKET_PATH=%s\n" % (SITE, PATH))
    assert settings_mod.load(env_file=str(env)).site_ticket_path == PATH
