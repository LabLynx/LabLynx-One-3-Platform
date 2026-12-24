# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Provider switch tooling (plan line T2 of #152, R2 and R12), on the test's own scratch database: the before and after
counts, the rebind by verified email with no binding refusals, a planted account with a different email reported and
never merged, and the roll back that restores every identifier exactly."""
import datetime as dt
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.auth import binding as B, provider_switch as PS  # noqa: E402
from oap.auth.saml import Login  # noqa: E402
from saml_idp_local import CODE_REDIRECT, LocalIdP  # noqa: E402


def login(idp_id, email, uid):
    return Login(idp_id=idp_id, entity_id="x", assertion_id="a", name_id=uid, name_id_format="t", session_index="s",
                 email=email, attributes={"uid": [uid]}, expires=dt.datetime.now(dt.timezone.utc), in_response_to=None)


@pytest.fixture
def site(pool, world):
    """Old provider A (enabled, with sys, alice and bob bound), new provider B (enabled=false), and a planted account
    whose email at B differs from the one here."""
    a, b = LocalIdP("https://idp-old.invalid/m"), LocalIdP("https://idp-new.invalid/m")
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = ANY(:n)", n=sorted(B.NAMES) + [PS.RECORD])
        tx.run("DELETE FROM oap.user_identities")
        tx.run("DELETE FROM oap.idps")
        a.install(tx, binding=CODE_REDIRECT, name="Old")
        b.install(tx, binding=CODE_REDIRECT, name="New")
        tx.run("UPDATE oap.idps SET enabled = (id = :a)", a=a.id)
        B.set_attribute(tx, "uid", world.users["sys"])
        for who in ("sys", "alice", "bob"):
            assert B.admit(tx, login(a.id, who + "@example.com", "old-" + who)) == world.users[who]
        planted = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES "
                         "('planted@example.com', 'Plant', 'Ed', true) RETURNING id")
    yield world, a, b, planted
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.user_identities")
        tx.run("DELETE FROM oap.users WHERE id = :u", u=planted)


def verified():
    return {"SYS@example.com": "new-sys", "alice@example.com": "new-alice", "bob@example.com": None,
            "planted.alias@other.test": "new-planted", "nobody@example.com": "new-nobody"}


def test_counts_and_email_list_match_before_and_after_and_old_identifiers_stay(pool, site):
    world, a, b, planted = site
    with pool.tx(readonly=True) as tx:
        before = PS.snapshot(tx)
    with pool.tx() as tx:
        out = PS.switch(tx, b.id, verified(), world.users["sys"])
    with pool.tx(readonly=True) as tx:
        after = PS.snapshot(tx)
    assert out["before"]["counts"] == out["after"]["counts"] == before["counts"] == after["counts"]
    assert out["before"]["emails"] == out["after"]["emails"] == before["emails"] == after["emails"]
    assert "planted@example.com" in after["emails"]
    assert [i for i in after["identities"] if i[1] == a.id] == [i for i in before["identities"] if i[1] == a.id]
    assert after["providers"] == {str(a.id): False, str(b.id): True} and after["first_provider"] == b.id


def test_each_account_binds_by_the_same_email_with_no_refusals_and_the_planted_one_is_only_reported(pool, site):
    world, a, b, planted = site
    with pool.tx() as tx:
        out = PS.switch(tx, b.id, verified(), world.users["sys"])
    assert out["binding_refusals"] == []
    assert out["unmatched_reported"] and "planted@example.com" in [u["email"] for u in out["unmatched_reported"]]
    assert out["verified_without_account"] == ["nobody@example.com", "planted.alias@other.test"]
    with pool.tx() as tx:
        assert B.admit(tx, login(b.id, "sys@example.com", "new-sys")) == world.users["sys"]          # bound by switch
        assert B.admit(tx, login(b.id, "alice@example.com", "new-alice")) == world.users["alice"]
        assert B.admit(tx, login(b.id, "bob@example.com", "new-bob")) == world.users["bob"]         # at first sign-in
        assert tx.val("SELECT count(*) FROM oap.user_identities WHERE user_id = :u AND idp_id = :i", u=planted, i=b.id) == 0
        assert tx.val("SELECT count(*) FROM oap.users WHERE email IN ('nobody@example.com', 'planted.alias@other.test')") == 0


def test_a_failed_switch_changes_nothing(pool, site):
    world, a, b, planted = site
    with pool.tx(readonly=True) as tx:
        before = PS.snapshot(tx)
    with pytest.raises(PS.SwitchError):
        with pool.tx() as tx:
            PS.switch(tx, 999999, verified(), world.users["sys"])
    with pytest.raises(Exception):                                  # not a site administrator: refused, nothing kept
        with pool.tx() as tx:
            PS.switch(tx, b.id, verified(), world.users["alice"])
    with pool.tx(readonly=True) as tx:
        assert PS.snapshot(tx) == before and PS.recorded(tx) is None


def test_roll_back_restores_the_old_identifiers_exactly(pool, site):
    world, a, b, planted = site
    with pool.tx(readonly=True) as tx:
        before = PS.snapshot(tx)
    with pool.tx() as tx:
        PS.switch(tx, b.id, verified(), world.users["sys"])
        B.admit(tx, login(b.id, "bob@example.com", "new-bob"))
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.user_identities WHERE idp_id = :i AND name_id = 'old-alice'", i=a.id)   # a row lost since
    with pool.tx() as tx:
        out = PS.rollback(tx, world.users["sys"])
    assert out["restored_identities"] == len(before["identities"])
    with pool.tx(readonly=True) as tx:
        assert PS.snapshot(tx) == before and PS.recorded(tx) is None
    with pool.tx() as tx:                                           # the old provider signs in again
        assert B.admit(tx, login(a.id, "alice@example.com", "old-alice")) == world.users["alice"]
    with pytest.raises(PS.SwitchError):
        with pool.tx() as tx:
            PS.rollback(tx, world.users["sys"])


def test_the_command_writes_before_and_after_reports_switches_and_rolls_back(pool, site, scratchdb, tmp_path):
    """Done check 1, through `oap provider-switch` itself on this file's scratch database: plan changes nothing; switch
    writes the before file (counts and email list) and the after file, and they match; roll back puts it all back."""
    import json
    from oap import cli
    world, a, b, planted = site
    ver = tmp_path / "verified.csv"
    ver.write_text("# the new provider's verified emails\nsys@example.com,new-sys\nalice@example.com,new-alice\n"
                   "bob@example.com\nplanted.alias@other.test,new-planted\n", encoding="utf-8")
    db_args = ["--database", scratchdb, "provider-switch"]
    with pool.tx(readonly=True) as tx:
        before = PS.snapshot(tx)
    assert cli.main(db_args + ["plan", "--idp", str(b.id), "--verified", str(ver)]) == 0
    assert cli.main(db_args + ["switch", "--idp", str(b.id), "--verified", str(ver)]) == 1      # no --by: refused
    with pool.tx(readonly=True) as tx:
        assert PS.snapshot(tx) == before and PS.recorded(tx) is None
    report = str(tmp_path / "switch")
    assert cli.main(db_args + ["switch", "--by", "sys@example.com", "--idp", str(b.id), "--verified", str(ver),
                               "--report", report]) == 0
    got_before = json.load(open(report + ".before.json"))
    got_after = json.load(open(report + ".after.json"))
    assert set(got_before["counts"]) == {"accounts", "teams", "memberships"}
    assert got_before == got_after == {"counts": before["counts"], "emails": before["emails"]}
    assert "planted@example.com" in got_before["emails"]
    with pool.tx(readonly=True) as tx:
        assert PS.recorded(tx)["new_idp"] == b.id
        assert PS.snapshot(tx)["providers"] == {str(a.id): False, str(b.id): True}
    assert cli.main(db_args + ["status"]) == 0
    assert cli.main(db_args + ["switch", "--by", "sys@example.com", "--idp", str(b.id), "--verified", str(ver)]) == 1
    assert cli.main(db_args + ["rollback", "--by", "sys@example.com"]) == 0
    with pool.tx(readonly=True) as tx:
        assert PS.snapshot(tx) == before and PS.recorded(tx) is None


def test_roll_back_puts_a_changed_identifier_row_and_an_absent_setting_back_exactly(pool, site):
    world, a, b, planted = site
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=B.FIRST)
    with pool.tx(readonly=True) as tx:
        before = PS.snapshot(tx)
    assert before["first_provider_setting"] is None
    with pool.tx() as tx:
        PS.switch(tx, b.id, verified(), world.users["sys"])
    with pool.tx() as tx:                                          # an old identifier row is altered after the switch
        tx.run("UPDATE oap.user_identities SET last_seen_at = now() + interval '1 day', email_at_idp = 'x@y.test' "
               "WHERE idp_id = :i AND name_id = 'old-bob'", i=a.id)
    with pool.tx() as tx:
        PS.rollback(tx, world.users["sys"])
    with pool.tx(readonly=True) as tx:
        after = PS.snapshot(tx)
        assert after == before
        assert tx.val("SELECT count(*) FROM oap.site_config WHERE name = :n", n=B.FIRST) == 0
