# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The emergency sign-in link (D.5707): `oap emergency-signin` makes one address for an active site administrator, and
opening it signs that person in once, without the identity provider. Each rule is its own test; no identity provider
is set up in this file at all, which is the point: the link works when the provider's registration is wrong."""
import hashlib
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import cli  # noqa: E402
from oap.auth import apikeys, emergency, sessions  # noqa: E402

SYS = "sys@example.com"


@pytest.fixture(scope="module")
def pepper(cfg, world):
    return apikeys.read_pepper(cfg.api_key_pepper_file)


@pytest.fixture(scope="module")
def browser(client):
    from fastapi.testclient import TestClient
    return lambda: TestClient(client.app, base_url="https://testserver", follow_redirects=False)


def use(b, token):
    """What the browser does: the address shows a page with one button, and the button posts the token."""
    return b.post(emergency.PATH, data={"t": token})


def link(pool, pepper, email=SYS, **kw):
    with pool.tx() as tx:
        token, claims = emergency.issue(tx, pepper, email, "test-operator", **kw)
    return token, claims


def events(pool, category):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT actor_user_id, detail FROM oap.audit_events WHERE category = :c ORDER BY id", c=category)


def test_the_link_signs_the_site_administrator_in_once(pool, pepper, world, browser):
    token, claims = link(pool, pepper, next_path="/admin/")
    b = browser()
    r = use(b, token)
    assert r.status_code == 303 and r.headers["location"] == "/admin/", r.text
    cookie = r.cookies.get(sessions.COOKIE)
    assert cookie and "no-store" in r.headers["cache-control"]
    # the session is a normal one for that administrator: the API reads it as theirs
    me = b.get("/api/v2/oap/session", headers={"Cookie": "%s=%s" % (sessions.COOKIE, cookie)})
    assert me.status_code == 200, me.text
    with pool.tx(readonly=True) as tx:
        s = tx.one("SELECT user_id, idp_id, saml_name_id, user_agent FROM oap.sessions WHERE id_hash = :h",
                   h=sessions.hash_cookie(cookie))
    assert s["user_id"] == world.users["sys"] and s["idp_id"] is None and s["saml_name_id"] is None
    assert s["user_agent"].startswith(emergency.MARK)       # the session list and the audit show where it came from


def test_opening_the_address_shows_a_button_and_spends_nothing(pool, pepper, browser):
    token, claims = link(pool, pepper)
    r = browser().get(emergency.PATH, params={"t": token})
    assert r.status_code == 200 and "<button" in r.text and token in r.text and not r.cookies
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.saml_replay WHERE id_hash = :h",
                      h=hashlib.sha256(b"emergency sign-in\n" + claims["number"].encode()).digest()) == 0
    assert use(browser(), token).status_code == 303          # still good: the page used none of it


def test_the_second_use_is_refused_and_opens_nothing(pool, pepper, browser):
    token, _ = link(pool, pepper)
    assert use(browser(), token).status_code == 303
    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT count(*) FROM oap.sessions")
    r = use(browser(), token)
    assert r.status_code == 403 and "cannot be used" in r.text and not r.cookies
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.sessions") == before
    assert any(e["detail"]["why"] == "the link was used already" for e in events(pool, "auth.emergency_refused"))


def test_an_expired_link_is_refused(pool, pepper, world, browser):
    token, claims = emergency.make(pepper, world.users["sys"], "test-operator", 1, now=time.time() - 120)
    r = use(browser(), token)
    assert r.status_code == 403 and not r.cookies
    assert any(e["detail"]["why"] == "the link has ended" for e in events(pool, "auth.emergency_refused"))


@pytest.mark.parametrize("bad", ["", "x", "a.b", "e30.AAAA", "A" * 2000])
def test_a_token_this_server_did_not_make_is_refused(browser, bad):
    r = use(browser(), bad)
    assert r.status_code == 403 and not r.cookies


def test_a_token_signed_with_another_key_is_refused(pool, world, browser):
    token, _ = emergency.make(b"not the server's pepper", world.users["sys"], "x", 10)
    assert use(browser(), token).status_code == 403


def test_the_link_is_never_made_for_anyone_but_an_active_site_administrator(pool, pepper):
    for who in ("alice@example.com", "admin@example.com", "nobody@example.com", ""):
        with pytest.raises(emergency.Refused):
            link(pool, pepper, email=who)


def test_a_token_for_a_person_who_is_not_a_site_administrator_opens_nothing(pool, pepper, world, browser):
    token, _ = emergency.make(pepper, world.users["alice"], "forged", 10)        # signed correctly, but not an administrator
    r = use(browser(), token)
    assert r.status_code == 403 and not r.cookies
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.sessions WHERE user_id = :u", u=world.users["alice"]) == 0


def test_a_site_administrator_made_ordinary_after_the_link_is_refused(pool, pepper, world, browser):
    token, _ = link(pool, pepper)
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET is_sysadmin = false WHERE id = :u", u=world.users["sys"])
    try:
        assert use(browser(), token).status_code == 403
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET is_sysadmin = true WHERE id = :u", u=world.users["sys"])


def test_the_minutes_are_one_to_thirty(pool, pepper):
    for bad in (0, -1, 31, 600):
        with pytest.raises(emergency.Refused):
            link(pool, pepper, minutes=bad)
    _, c = link(pool, pepper, minutes=30)
    assert c["expires"] - c["at"] == 1800
    _, c = link(pool, pepper)
    assert c["expires"] - c["at"] == 600                  # ten by default


def test_the_audit_log_names_who_made_the_link_and_when_it_was_used(pool, pepper, world, browser):
    token, claims = link(pool, pepper)
    assert any(e["detail"]["by"] == "test-operator" for e in events(pool, "auth.emergency_issued"))
    use(browser(), token)
    used = [e for e in events(pool, "auth.emergency_signin") if e["actor_user_id"] == world.users["sys"]]
    assert used and used[-1]["detail"]["issued_by"] == "test-operator" and used[-1]["detail"]["issued_at"]
    assert len(used[-1]["detail"]["session"]) == 32


def test_only_a_hash_is_stored_and_nothing_with_the_token(pool, pepper, world, browser):
    token, claims = link(pool, pepper)
    use(browser(), token)
    want = hashlib.sha256(b"emergency sign-in\n" + claims["number"].encode()).digest()
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.saml_replay WHERE id_hash = :h", h=want) == 1
        for table in ("saml_replay", "site_config", "sessions", "audit_events"):
            dump = tx.val("SELECT string_agg(t::text, ' ') FROM oap.%s t" % table) or ""
            assert token not in dump and claims["number"] not in dump, table


def test_the_command_prints_one_address_and_refuses_the_rest(cfg, pool, pepper, world, capsys):
    import types
    cfg.root_path = ""
    ok = cli.emergency_signin(cfg, types.SimpleNamespace(email=SYS, minutes=5, next="/"))
    out = capsys.readouterr()
    assert ok == 0 and out.out.startswith("http://testserver" + emergency.PATH + "?t=") and out.out.count("\n") == 1
    token = out.out.strip().split("?t=")[1]
    claims, why = emergency.read(pepper, token)
    assert why is None and claims["expires"] - claims["at"] == 300
    for args in (types.SimpleNamespace(email="alice@example.com", minutes=5, next="/"),
                 types.SimpleNamespace(email=SYS, minutes=99, next="/"),
                 types.SimpleNamespace(email=SYS, minutes=5, next="https://elsewhere.example/")):
        assert cli.emergency_signin(cfg, args) == 1
        assert "?t=" not in capsys.readouterr().out


def test_it_works_with_no_identity_provider_set_up_at_all(pool, pepper, browser):
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.idps") == 0
    token, _ = link(pool, pepper)
    assert use(browser(), token).status_code == 303


def test_the_admin_guide_describes_the_command_as_it_works():
    """The guide's section says what the command does: the command, its limits and every audit event it writes."""
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(here, "docs", "admin-guide.md"), encoding="utf-8") as fh:
        text = fh.read()
    start = text.index("## The emergency sign-in link")
    section = text[start:text.index("\n## ", start + 3)]
    assert "oap emergency-signin --email" in section and "--minutes" in section and "--next" in section
    assert "10 minutes" in section and "never more than %d" % emergency.MAX_MINUTES in section
    assert emergency.DEFAULT_MINUTES == 10
    for category in ("auth.emergency_issued", "auth.emergency_signin", "auth.emergency_refused"):
        assert category in section
    assert emergency.MARK.strip() in section
    assert "emergency-signin" in cli.__doc__


def test_the_admin_screens_audit_filter_lists_the_events():
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(here, "admin", "js", "audit.js"), encoding="utf-8") as fh:
        js = fh.read()
    for category in ("auth.emergency_issued", "auth.emergency_signin", "auth.emergency_refused"):
        assert "'%s'" % category in js
