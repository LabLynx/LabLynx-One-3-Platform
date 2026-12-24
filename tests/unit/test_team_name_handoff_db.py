# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The team name page after a Free sign-up that started on LabLynx.One's site (#152 T6b), on the stack's settings: the
sign-in is handed over to the site (api/sso.py, auth/handoff.py) and lands on the site's /oap/welcome/team-name, which
goes on to the page the sign-in started from. The front publishes the Platform under /oap on the site; a test client has
no front, so a request to the site's /oap/... is sent as the front sends it on, without the prefix."""
import os
import sys
import uuid

import pytest
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from conftest import open_write_lock  # noqa: E402
from oap.api import teamname  # noqa: E402
from oap.auth import handoff  # noqa: E402
from test_signup import put  # noqa: E402
from test_sso_stack_handoff import SITE, app, browser, cfg, idp, redeem, walk_to_code  # noqa: E402,F401

FREE_APP = "lab-app"       # an app id the tests' site offers free


@pytest.fixture(autouse=True)
def _free_apps_named(pool):
    """The site names the app a new Free team may use (free_signup_apps): the Platform names no product of its own."""
    put(pool, "free_signup_apps", FREE_APP)
    yield
    put(pool, "free_signup_apps", None)

LIMITS = ("signup_limit_address_hour", "signup_limit_address_day", "signup_limit_domain_hour", "signup_limit_domain_day")


def through_front(url):
    """The site's /oap/<path> as the front hands it to the Platform."""
    u = urlparse(url)
    assert u.path.startswith(handoff.SITE_PREFIX + "/"), url
    return "%s://%s%s%s" % (u.scheme, u.netloc, u.path[len(handoff.SITE_PREFIX):], "?" + u.query if u.query else "")


def test_a_free_sign_up_on_the_site_lands_on_the_sites_team_name_page(app, cfg, idp, pool, world, tmp_path):
    # #103 R115 (3a): a new installation is locked and makes no account at sign-in; the stack's test settings open it
    cfg.write_lock_record_file = str(tmp_path / "write-lock-record.json")
    open_write_lock(cfg)
    put(pool, "free_signup", "on")
    for name in LIMITS:
        put(pool, name, "0")
    try:
        email = "handoff-%s@gmail-like.test" % uuid.uuid4().hex[:10]
        b = browser(app)
        _r, code, _action = walk_to_code(b, idp, "/one", email=email)
        got = redeem(b, code)
        assert got.status_code == 303, got.text
        loc = got.headers["location"]
        assert urlparse(loc).path == handoff.SITE_PREFIX + teamname.PATH and parse_qs(urlparse(loc).query)["next"] == ["/one"]
        page = b.get(through_front(SITE + loc))
        assert page.status_code == 200, page.text
        assert ('value="Team of %s"' % email) in page.text and 'href="/one"' in page.text
        assert "fetch('../api/v2/' + path" in page.text            # relative: the site's /oap/api/v2 under the front
    finally:
        put(pool, "free_signup", None)
        for name in LIMITS:
            put(pool, name, None)
