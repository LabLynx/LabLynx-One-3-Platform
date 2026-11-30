# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An address asserted by one identity provider never signs in as an account another enabled provider
vouches for, with binding on or off. A disabled provider vouches for nobody. An account seen at no enabled provider
signs in for the first time only through the provider a site administrator names; a person new to the
installation, with no account, is unaffected (signup.create)."""
import datetime as dt
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.audit import writer as audit  # noqa: E402
from oap.auth import binding as B  # noqa: E402
from oap.auth.saml import Login  # noqa: E402
from saml_idp_local import CODE_REDIRECT, LocalIdP  # noqa: E402


def login(idp_id, email, uid):
    return Login(idp_id=idp_id, entity_id="x", assertion_id="a", name_id=uid, name_id_format="t", session_index="s",
                 email=email, attributes={"uid": [uid]}, expires=dt.datetime.now(dt.timezone.utc), in_response_to=None)


@pytest.fixture
def two(pool, world):
    """Two enabled providers (written straight to the store, as a migrated 2.x site's can be), binding off, and the
    site administrator and alice seen at provider A."""
    a, b = LocalIdP("https://idp-a.invalid/m"), LocalIdP("https://idp-b.invalid/m")
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = ANY(:n)", n=sorted(B.NAMES))
        tx.run("DELETE FROM oap.user_identities")
        tx.run("DELETE FROM oap.idps")
        a.install(tx, binding=CODE_REDIRECT, name="A")
        b.install(tx, binding=CODE_REDIRECT, name="B")
        B.set_attribute(tx, "uid", world.users["sys"])
        B.set_first_provider(tx, a.id, world.users["sys"])
    with pool.tx() as tx:
        assert B.admit(tx, login(a.id, "sys@example.com", "u-sys")) == world.users["sys"]
        assert B.admit(tx, login(a.id, "alice@example.com", "u-alice")) == world.users["alice"]
        for u in ("sys", "alice"):           # the sign-ins as the ACS route records them, for the preflight
            audit.write(tx, audit.Actor(kind="user", user_id=world.users[u]), "auth.signin", target="user",
                        detail={"identifier": True})
    return world, a, b


@pytest.mark.parametrize("on", [False, True], ids=["binding off", "binding on"])
def test_a_second_provider_cannot_sign_in_as_an_account_the_first_vouches_for(pool, two, on):
    world, a, b = two
    if on:
        with pool.tx() as tx:
            B.record_preflight(tx, world.users["sys"])
            B.turn_on(tx, world.users["sys"])
    for who, ident in (("sys", "attacker-at-b"), ("alice", "attacker2-at-b")):
        with pool.tx() as tx:
            with pytest.raises(B.Refused) as e:
                B.admit(tx, login(b.id, "%s@example.com" % who, ident))
        assert e.value.why == "bound at another provider" and e.value.user_id == world.users[who]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.user_identities WHERE idp_id = :i", i=b.id) == 0
    with pool.tx() as tx:                     # the real owners still sign in at A
        assert B.admit(tx, login(a.id, "alice@example.com", "u-alice")) == world.users["alice"]


def test_a_disabled_provider_vouches_for_nobody_so_moving_to_a_new_provider_needs_no_clearing(pool, two):
    world, a, b = two
    with pool.tx() as tx:
        tx.run("UPDATE oap.idps SET enabled = false WHERE id = :i", i=a.id)
        assert B.admit(tx, login(b.id, "alice@example.com", "alice-at-b")) == world.users["alice"]


def test_a_person_seen_at_no_enabled_provider_signs_in_first_only_through_the_named_one(pool, two):
    """Before first sign-ins went through one named provider, bob signed in at B, the provider that asserted his address first."""
    world, _a, b = two
    with pool.tx() as tx:
        with pytest.raises(B.Refused) as e:
            B.admit(tx, login(b.id, "bob@example.com", "bob-at-b"))
    assert e.value.why == "first sign-in at a provider not named for it" and e.value.user_id == world.users["bob"]
    with pool.tx() as tx:
        B.set_first_provider(tx, b.id, world.users["sys"])
        assert B.admit(tx, login(b.id, "bob@example.com", "bob-at-b")) == world.users["bob"]
