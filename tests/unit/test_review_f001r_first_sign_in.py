# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""First sign-ins: on a site with two or more enabled identity
providers, an account that has never signed in at any of them (one made ahead of its first sign-in, or carried over
from a 2.x whose providers arrive enabled) is no longer matched by email address at whichever provider asserts it
first. Its first sign-in goes through the provider a site administrator names (`oap sign-in-binding first-provider
--idp N`), with binding on or off; with none named it is refused and the refusal is audited. A site with one enabled
provider, an account already seen at a provider, and a new account made at sign-in are unchanged.

Driven end to end through HTTP against the local test identity provider, as test_review_302_findings.py does. The
tests that need the second provider fail on the code before the fix (bea signs in at whichever provider asks first)."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.auth import binding as B  # noqa: E402
from test_review_302_findings import app, browser, cfg, finish, idp, idp2, start  # noqa: E402,F401


def sign_in(app, at, email, name_id=None):
    b = browser(app)
    req = start(b, idp=at.id)
    r = finish(b, at, req.get("ID"), email=email, name_id=name_id or ("_nid" + os.urandom(4).hex()))
    return b, r


def first_refusals(pool):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT detail FROM oap.audit_events WHERE category = 'auth.bind_refused' "
                      "AND detail->>'why' = 'first sign-in at a provider not named for it' ORDER BY id")


@pytest.fixture
def two(pool, world, idp, idp2):
    """Both providers enabled, nothing named, nobody seen, binding off."""
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = ANY(:n)", n=sorted(B.NAMES))
        tx.run("DELETE FROM oap.user_identities")
        tx.run("UPDATE oap.idps SET enabled = true")
    return world


def test_an_account_never_signed_in_is_not_matched_by_address_at_either_provider(app, idp, idp2, two, pool):
    before = len(first_refusals(pool))
    for at in (idp2, idp):
        b, r = sign_in(app, at, "bea@example.com")
        assert r.status_code == 403, r.text
        assert b.get("/api/v2/oap/session").status_code == 401
    got = first_refusals(pool)
    assert len(got) == before + 2 and got[-1]["detail"]["user"] == two.users["bea"]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.user_identities WHERE user_id = :u", u=two.users["bea"]) == 0


def test_the_named_provider_takes_the_first_sign_in_and_no_other_does(app, idp, idp2, two, pool):
    with pool.tx() as tx:
        B.set_first_provider(tx, idp.id, two.users["sys"])
    _b, r = sign_in(app, idp2, "bea@example.com")
    assert r.status_code == 403, r.text
    b, r = sign_in(app, idp, "bea@example.com")
    assert r.status_code == 302, r.text
    assert b.get("/api/v2/oap/session").json()["userid"] == two.users["bea"]
    # seen at the named provider now, she is never signed in through the other (bound_elsewhere, as before)
    _b, r = sign_in(app, idp2, "bea@example.com")
    assert r.status_code == 403, r.text


def test_the_rule_holds_with_binding_on_too(app, idp, idp2, two, pool):
    with pool.tx() as tx:
        B.set_first_provider(tx, idp.id, two.users["sys"])
    sign_in(app, idp, "sys@example.com", name_id="u-sys")       # the preflight needs the administrator seen
    with pool.tx() as tx:
        B.record_preflight(tx, two.users["sys"])
        B.turn_on(tx, two.users["sys"])
    _b, r = sign_in(app, idp2, "bea@example.com", name_id="u-bea")
    assert r.status_code == 403, r.text
    _b, r = sign_in(app, idp, "bea@example.com", name_id="u-bea")
    assert r.status_code == 302, r.text


def test_one_enabled_provider_changes_nothing(app, idp, idp2, two, pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.idps SET enabled = false WHERE id = :i", i=idp2.id)
    b, r = sign_in(app, idp, "bea@example.com")
    assert r.status_code == 302, r.text
    assert b.get("/api/v2/oap/session").json()["userid"] == two.users["bea"]


def test_an_account_already_seen_at_a_provider_signs_in_there_as_before(app, idp, idp2, two, pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.idps SET enabled = false WHERE id = :i", i=idp2.id)
    sign_in(app, idp, "bea@example.com")                        # seen at idp while it was the only one
    with pool.tx() as tx:
        tx.run("UPDATE oap.idps SET enabled = true WHERE id = :i", i=idp2.id)
    _b, r = sign_in(app, idp, "bea@example.com")
    assert r.status_code == 302, r.text


def test_naming_the_provider_is_a_site_administrators_act_and_is_audited(two, idp, pool):
    with pool.tx() as tx:
        with pytest.raises(B.BindingError):
            B.set_first_provider(tx, idp.id, two.users["bea"])
    with pool.tx() as tx:
        with pytest.raises(B.BindingError):
            B.set_first_provider(tx, 999999, two.users["sys"])
    with pool.tx() as tx:
        B.set_first_provider(tx, idp.id, two.users["sys"])
        assert B.status(tx)["first_provider"] == idp.id
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'auth.binding' "
                      "AND target = 'first-provider'") >= 1
        with pytest.raises(B.BindingError):      # #103 R94: never cleared while a provider is enabled
            B.set_first_provider(tx, None, two.users["sys"])
        assert B.status(tx)["first_provider"] == idp.id
