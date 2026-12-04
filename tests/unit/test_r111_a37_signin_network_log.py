# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform and the local test identity provider on a private PostgreSQL server (no network)
# oap-vocabulary: compatibility-api - reads the Compatibility API session path
"""A37 for 3 alone (#103 R111, R43, R22): signing in reaches the platform, with no page asking for credentials, and the
network log of the whole sign-in names only the platform and the test identity provider.

The sign-in is played end to end against the stand-in identity provider (tests/saml_idp_local.py), with a log of every request
the browser makes and every address a response sends it to. The log must hold only the platform's own address and the
provider's sign-in address, never a page of any other product (an /api/v2 of another system, /app/, a .php page), and no
response of the whole flow may carry a password field. The person ends signed in, with the platform's session, on the page
asked for. What the LabLynx.One switch itself does (its three positions, its audience setting, its labels, 'Not yet on
3.x') is that product's, and moves with the switch, not with the platform.
"""
import os
import re
import sys
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest  # noqa: E402

from test_sso import ACS, BASE, SP_ENTITY, app, browser, cfg, idp, start  # noqa: E402,F401

FOREIGN = re.compile(r"/app/|\.php(?:\?|$|/)|/api/v2/(?:experiments|items)\.php", re.I)
PASSWORD_FIELD = re.compile(r"type\s*=\s*[\"']?password|name\s*=\s*[\"']?(?:password|passwd|pwd)[\"']?", re.I)


class Logged:
    """A browser whose every request and every Location it is sent to is written down."""

    def __init__(self, b):
        self.b, self.log, self.responses = b, [], []

    def request(self, method, url, **kw):
        self.log.append((method, url))
        r = self.b.request(method, url, **kw)
        self.responses.append(r)
        if r.headers.get("location"):
            self.log.append(("REDIRECT", r.headers["location"]))
        return r

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)


def sign_in(app, idp, who="alice@example.com", nxt="/api/v2/oap/session"):
    lb = Logged(browser(app))
    r = lb.get("/auth/saml/login", params={"next": nxt})
    assert r.status_code == 302
    from urllib.parse import parse_qs
    from oap.auth import saml, xmldsig
    q = parse_qs(urlparse(r.headers["location"]).query)
    rid = xmldsig.parse(saml.inflate(q["SAMLRequest"][0])).get("ID")
    answer = lb.post("/auth/saml/acs", data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=rid,
                                                                       email=who), "RelayState": rid})
    assert answer.status_code == 302, answer.text
    landed = lb.get(answer.headers["location"])
    return lb, answer, landed


def foreign_entries(log, idp):
    own_hosts = {urlparse(BASE).netloc, urlparse(idp.sso_url).netloc}
    bad = []
    for kind, url in log:
        if url.startswith(idp.sso_url):
            continue                                  # the provider's own sign-in address, whatever it is called
        host = urlparse(url).netloc
        if (host and host not in own_hosts) or FOREIGN.search(url):
            bad.append((kind, url))
    return bad


def test_the_whole_sign_in_names_only_the_platform_and_the_provider(app, idp, world):
    lb, _answer, _landed = sign_in(app, idp)
    assert len(lb.log) >= 4
    assert foreign_entries(lb.log, idp) == []
    assert [u for k, u in lb.log if k == "REDIRECT"][0].startswith(idp.sso_url)        # the provider is where it is sent


def test_no_page_of_the_flow_asks_for_credentials(app, idp, world):
    lb, _answer, _landed = sign_in(app, idp)
    for r in lb.responses:
        assert not PASSWORD_FIELD.search(r.text), r.request.url


def test_the_person_ends_signed_in_with_the_platforms_session_on_the_page_asked_for(app, idp, world):
    lb, answer, landed = sign_in(app, idp, nxt="/api/v2/oap/session")
    assert answer.headers["location"].endswith("/api/v2/oap/session")
    assert landed.status_code == 200
    s = landed.json()
    assert s["userid"] == world.users["alice"] and s["via"] == "session" and s["team"] == world.teams["A"]


def test_the_platform_serves_every_call_for_a_contract_entry_itself(app, idp, world):
    """After sign-in a call for a contract entry is answered by the platform: no response sends the browser elsewhere."""
    lb, _answer, _landed = sign_in(app, idp)
    for path in ("/api/v2/users/me", "/api/v2/oap/session", "/api/v2/info", "/api/v2/experiments"):
        r = lb.get(path)
        assert r.status_code == 200 and not r.headers.get("location"), path
    assert foreign_entries(lb.log, idp) == []


# ---------------------------------------------------------------------------------------- planted faults
def test_planted_a_call_to_another_product_in_the_log_is_found(idp):
    log = [("GET", "/auth/saml/login"), ("REDIRECT", idp.sso_url + "?x=1"), ("GET", "/api/v2/oap/session")]
    assert foreign_entries(log, idp) == []
    for planted in (("GET", "https://other.example/api/v2/users/me"), ("GET", "/app/download.php?f=1"),
                    ("REDIRECT", "/login.php"), ("GET", "/api/v2/experiments.php")):
        assert foreign_entries(log + [planted], idp), planted


def test_planted_a_password_page_is_found():
    assert PASSWORD_FIELD.search('<form><input type="password" name="p"></form>')
    assert PASSWORD_FIELD.search("<input name=password>")
    assert not PASSWORD_FIELD.search("<p>Sign in through your identity provider</p>")
