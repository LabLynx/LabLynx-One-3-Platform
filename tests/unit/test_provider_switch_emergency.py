# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The provider switch (plan line T2 of #152, R12) and the emergency sign-in link (D.5707) together, on the test's own
scratch database: the link signs the site administrator in after the switch, while the old provider is disabled, and
again after the roll back. R12 names the link as the fallback if sign-in fails at go-live, so a switch must never take
it away. The link's code is on the Platform branch fix/d5707-emergency-signin; where it is not present yet this file
skips, and scripts/check_provider_switch.py --platform-branch runs it on that branch's tree."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

emergency = pytest.importorskip("oap.auth.emergency")

from oap.auth import apikeys, sessions, provider_switch as PS  # noqa: E402
from test_provider_switch import site, verified  # noqa: E402,F401  (the same scratch site: old A, new B, planted)


def signs_in(pool, cfg, client, email="sys@example.com"):
    from fastapi.testclient import TestClient
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        token, _ = emergency.issue(tx, pepper, email, "t2-provider-switch")
    b = TestClient(client.app, base_url="https://testserver", follow_redirects=False)
    r = b.post(emergency.PATH, data={"t": token})
    cookie = r.cookies.get(sessions.COOKIE)
    if r.status_code != 303 or not cookie:
        return False
    me = b.get("/api/v2/oap/session", headers={"Cookie": "%s=%s" % (sessions.COOKIE, cookie)})
    return me.status_code == 200


def test_the_emergency_link_works_after_the_switch_and_after_the_roll_back(pool, cfg, client, site):
    world, a, b, planted = site
    assert signs_in(pool, cfg, client)
    with pool.tx() as tx:
        PS.switch(tx, b.id, verified(), world.users["sys"])
    assert signs_in(pool, cfg, client)                     # old provider disabled, new one not used: still in
    with pool.tx() as tx:
        PS.rollback(tx, world.users["sys"])
    assert signs_in(pool, cfg, client)
