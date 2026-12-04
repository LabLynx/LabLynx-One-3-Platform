# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""Sign-in, judged on the Platform alone with a stand-in identity provider (#103 R22, replacing the comparison of sign-in
across two products; John Jones, Home task 1222, question 573).

The stand-in provider (tests/saml_idp_local.py) signs its own answers with a throwaway key; the test client plays the
browser. What is proved, with no second product and no real provider anywhere:
(1) the Platform holds no passwords: no table has a password column, no route takes a password, and a login with an email
    address and a password in any header or body gets nothing;
(2) a person signs in only through the installation's identity provider, and is matched by email address (as R42 says):
    the same email in any case is the same person, a different name in the answer makes no second account, an unknown
    address makes no account and no session;
(3) no provider is built in: no migration or source file puts a provider into a new installation;
(4) the checks of R93 and R95 (a provider is checked before anyone signs in through it, multi-factor needed) are the tests
    named beside this one in the map, which run on the same stand-in provider.
No database but the scratch one the tests make."""
import os
import re
import subprocess

import pytest

from test_sso import (BASE, SP_ENTITY, ACS, app, browser, cfg, finish, idp, set_cookie_header, start, _refused)  # noqa: F401

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _users(pool):
    with pool.tx() as tx:
        return tx.val("SELECT count(*) FROM oap.users")


def test_the_platform_holds_no_passwords(app, pool, world):
    with pool.tx() as tx:
        cols = [(r["table_name"], r["column_name"]) for r in tx.all(
            "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'oap'")]
    assert len(cols) > 100
    assert [c for c in cols if re.search(r"passw|pwd", c[1], re.I)] == [], "a table has a password column"
    b = browser(app)
    for path in ("/auth/login", "/login", "/api/v2/oap/login", "/auth/password", "/api/v2/oap/password", "/auth/local", "/auth/saml/login", "/auth/saml/password"):
        for r in (b.post(path, data={"email": "alice@example.com", "password": "hunter2"}),
                  b.post(path, json={"email": "alice@example.com", "password": "hunter2"})):
            assert r.status_code in (400, 401, 404, 405) and not set_cookie_header(r, "oap_session"), path
    r = b.get("/api/v2/oap/session", headers={"Authorization": "alice@example.com:hunter2"})
    assert r.status_code == 401 and not set_cookie_header(r, "oap_session")


def test_the_same_email_address_in_any_case_is_the_same_person_and_no_second_account_is_made(app, idp, world, pool):
    before = _users(pool)
    for email in ("alice@example.com", "ALICE@EXAMPLE.COM", "Alice@Example.Com"):
        b = browser(app)
        _r, _l, _q, req = start(b)
        r = finish(b, idp, req.get("ID"), email=email)
        assert r.status_code == 302, r.text
        assert b.get("/api/v2/oap/session").json()["userid"] == world.users["alice"]
    assert _users(pool) == before


def test_a_different_name_in_the_providers_answer_does_not_make_a_second_account_or_another_person(app, idp, world, pool):
    before = _users(pool)
    b = browser(app)
    _r, _l, _q, req = start(b)
    r = finish(b, idp, req.get("ID"), email="bob@example.com",
                 attributes={"firstname": "Somebody", "lastname": "Else"})
    assert r.status_code == 302, r.text
    assert b.get("/api/v2/oap/session").json()["userid"] == world.users["bob"] and _users(pool) == before


def test_an_address_the_platform_does_not_know_makes_no_account_and_no_session(app, idp, pool):
    before = _users(pool)
    for email in ("nobody@example.com", "alice@example.org", "alice@example.com.evil.example"):
        _refused(app, idp, words="no LabLynx.One account", email=email)
    assert _users(pool) == before


def test_a_person_is_signed_in_only_by_the_installations_provider(app, idp, world):
    r = _refused(app, idp, words="does not trust", issuer="https://another-provider.example/metadata", email="alice@example.com")
    assert r.status_code == 403


def test_no_provider_is_built_in_to_a_new_installation():
    migrations = os.path.join(REPO, "oap", "migrations")
    for name in sorted(os.listdir(migrations)):
        with open(os.path.join(migrations, name), encoding="utf-8") as fh:
            assert not re.search(r"INSERT\s+INTO\s+oap\.idps\b", fh.read(), re.I), name
    files = subprocess.run(["git", "-C", REPO, "ls-files", "oap"], capture_output=True, text=True, check=True).stdout.split()
    held = [f for f in files if f.endswith(".py") and re.search(r"opensocial\.me|built_in_provider", open(os.path.join(REPO, f), encoding="utf-8").read(), re.I)]
    assert held == []
