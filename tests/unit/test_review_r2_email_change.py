# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - the account is changed through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names
"""A sysadmin's change of
an account's email address, which selects the account at sign-in when binding is off, needed no recent sign-in, unlike
making an API key. From a browser it now needs a sign-in in the last 15 minutes; a key is not asked. The stale-session
test fails on the code before it."""
from oap.auth import apikeys, sessions


def _session(pool, cfg, world, created_ago, who="sys", team="C"):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users[who], world.teams[team])
        tx.run("UPDATE oap.sessions SET created_at = now() - CAST(:a AS interval), last_seen_at = now() - interval '2 minutes' "
               "WHERE id_hash = :h", a=created_ago, h=sessions.hash_cookie(cookie))
    return cookie


def _patch(client, cookie, user, body):
    jar = {sessions.COOKIE: cookie}
    token = client.get("/api/v2/oap/session", cookies=jar).json()["csrf_token"]
    return client.patch("/api/v2/users/%d" % user, json=body, cookies=jar, headers={"X-CSRF-Token": token})


def test_r2_v751_an_email_change_from_a_stale_browser_session_is_refused(client, pool, cfg, world):
    sessions._LIMITS.update(v=None)
    stale = _session(pool, cfg, world, "2 hours")
    r = _patch(client, stale, world.users["out"], {"email": "out-moved@example.com"})
    assert r.status_code == 403 and "Sign in again to change an email address" in r.text, r.text
    with pool.tx() as tx:
        assert tx.val("SELECT email FROM oap.users WHERE id = :u", u=world.users["out"]) == "out@example.com"


def test_r2_v751_a_fresh_sign_in_or_a_key_may_change_it_and_other_fields_need_no_sign_in(client, pool, cfg, world):
    sessions._LIMITS.update(v=None)
    fresh = _session(pool, cfg, world, "1 minute")
    r = _patch(client, fresh, world.users["out"], {"email": "out-two@example.com"})
    assert r.status_code == 200, r.text
    r = client.patch("/api/v2/users/%d" % world.users["out"], json={"email": "out@example.com"}, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    stale = _session(pool, cfg, world, "2 hours")
    r = _patch(client, stale, world.users["out"], {"orcid": ""})
    assert r.status_code == 200, r.text
