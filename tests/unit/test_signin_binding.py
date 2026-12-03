# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Sign-in binds an account to the identity provider's stable identifier, end to end through HTTP
against the local test identity provider (tests/saml_idp_local.py). Nothing is sent to a real
identity provider. Each test starts with binding off and the identifier read from the 'uid'
attribute, so identifiers seen by earlier tests do not count."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.auth import binding as B  # noqa: E402
from test_sso import ACS, SP_ENTITY, app, browser, cfg, idp, start  # noqa: E402,F401


def sign_in(app, idp, email, uid=None, name_id=None):
    b = browser(app)
    _r, _loc, _q, req = start(b)
    attrs = {"uid": uid} if uid else None
    r = b.post("/auth/saml/acs", data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                   in_response_to=req.get("ID"), email=email,
                                                                   attributes=attrs, name_id=name_id),
                                       "RelayState": req.get("ID")})
    return b, r


def session_user(b):
    s = b.get("/api/v2/oap/session")
    return s.json()["userid"] if s.status_code == 200 else None


@pytest.fixture
def fresh(pool, world):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = ANY(:n)", n=sorted(B.NAMES))
        tx.run("DELETE FROM oap.user_identities")
        B.set_attribute(tx, "uid", world.users["sys"])
    return world


def refusals(pool, why=None):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT detail FROM oap.audit_events WHERE category = 'auth.bind_refused'"
                      + (" AND detail->>'why' = :w" if why else "") + " ORDER BY id", **({"w": why} if why else {}))


def turn_on(pool, world):
    with pool.tx() as tx:
        B.record_preflight(tx, world.users["sys"])
        B.turn_on(tx, world.users["sys"])


# ----------------------------------------------------------------------------- binding off
def test_off_signs_in_by_address_and_records_the_identifier(app, idp, fresh, pool):
    b, r = sign_in(app, idp, "alice@example.com", uid="alice.example.com@idp.test")
    assert r.status_code == 302, r.text
    assert session_user(b) == fresh.users["alice"]
    with pool.tx(readonly=True) as tx:
        assert B.bound(tx, fresh.users["alice"], idp.id) == ["alice.example.com@idp.test"]
        assert not B.is_on(tx)


def test_off_an_identifier_held_by_one_account_is_never_moved_to_another(app, idp, fresh, pool):
    sign_in(app, idp, "alice@example.com", uid="u-alice")
    before = len(refusals(pool))
    b, r = sign_in(app, idp, "bob@example.com", uid="u-alice")
    assert r.status_code == 403, r.text
    assert "oap_session" not in r.headers.get("set-cookie", "")
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT user_id FROM oap.user_identities WHERE name_id = 'u-alice'") == fresh.users["alice"]
    got = refusals(pool)
    assert len(got) == before + 1 and got[-1]["detail"]["holder"] == fresh.users["alice"]


def test_off_the_nameid_as_identifier_is_not_moved_either(app, idp, fresh, pool):
    """The fault this replaces: the same NameID arriving with another address moved the row."""
    with pool.tx() as tx:
        B.set_attribute(tx, "", fresh.users["sys"])
    _b, r = sign_in(app, idp, "alice@example.com", name_id="same-name-id")
    assert r.status_code == 302, r.text
    _b, r = sign_in(app, idp, "bob@example.com", name_id="same-name-id")
    assert r.status_code == 403, r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT user_id FROM oap.user_identities WHERE name_id = 'same-name-id'") == fresh.users["alice"]


def test_off_an_answer_without_the_identifier_still_signs_in_by_address(app, idp, fresh, pool):
    b, r = sign_in(app, idp, "bob@example.com")
    assert r.status_code == 302, r.text
    assert session_user(b) == fresh.users["bob"]
    with pool.tx(readonly=True) as tx:
        assert B.bound(tx, fresh.users["bob"], idp.id) == []
        assert B.preflight(tx)["sign_ins_without_it"] == 1


# ------------------------------------------------------------------------------ turning on
def test_turning_on_needs_a_recorded_preflight(fresh, pool):
    with pool.tx() as tx:
        with pytest.raises(B.BindingError, match="without a recorded preflight"):
            B.turn_on(tx, fresh.users["sys"])


def test_turning_on_names_each_site_administrator_not_seen(app, idp, fresh, pool):
    sign_in(app, idp, "alice@example.com", uid="u-alice")
    with pool.tx() as tx:
        rec = B.record_preflight(tx, fresh.users["sys"])
        assert rec["holds"] and rec["recorded_at"] and rec["site_administrators_not_seen"] == ["sys@example.com"]
        with pytest.raises(B.BindingError, match="sys@example.com"):
            B.turn_on(tx, fresh.users["sys"])
    with pool.tx(readonly=True) as tx:
        assert not B.is_on(tx)


def test_the_preflight_answers_are_recorded_with_the_date_and_a_failing_one_blocks(app, idp, fresh, pool):
    sign_in(app, idp, "sys@example.com", uid="u-sys")
    sign_in(app, idp, "alice@example.com")                      # one answer without the identifier
    with pool.tx() as tx:
        rec = B.record_preflight(tx, fresh.users["sys"])
        assert rec["every_sign_in_carried_it"] is False and rec["holds"] is False
        assert B.recorded_preflight(tx)["recorded_at"] == rec["recorded_at"]
        with pytest.raises(B.BindingError, match="does not hold"):
            B.turn_on(tx, fresh.users["sys"])


def test_the_preflight_sees_a_person_with_two_values_and_an_address_made_identifier(app, idp, fresh, pool):
    sign_in(app, idp, "sys@example.com", uid="sys.example.com@idp.test")
    sign_in(app, idp, "alice@example.com", uid="u-alice-1")
    sign_in(app, idp, "alice@example.com", uid="u-alice-2")
    with pool.tx(readonly=True) as tx:
        pf = B.preflight(tx)
    assert pf["people_with_more_than_one_value"] == ["alice@example.com"] and not pf["holds"]
    assert pf["follows_the_address"] == "mixed"


# ------------------------------------------------------------------------------- binding on
@pytest.fixture
def on(app, idp, fresh, pool):
    sign_in(app, idp, "sys@example.com", uid="u-sys")
    turn_on(pool, fresh)
    return fresh


def test_on_an_unbound_account_binds_at_its_first_sign_in(app, idp, on, pool):
    b, r = sign_in(app, idp, "bob@example.com", uid="u-bob")
    assert r.status_code == 302, r.text
    assert session_user(b) == on.users["bob"]
    with pool.tx(readonly=True) as tx:
        assert B.bound(tx, on.users["bob"], idp.id) == ["u-bob"]
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'auth.bind' "
                      "AND detail->>'identifier' = 'u-bob'") >= 1


def test_on_a_different_identifier_with_a_bound_address_is_refused_and_audited(app, idp, on, pool):
    sign_in(app, idp, "bob@example.com", uid="u-bob")
    b, r = sign_in(app, idp, "bob@example.com", uid="u-someone-else")
    assert r.status_code == 403, r.text
    assert session_user(b) is None
    got = refusals(pool, "a different identifier for a bound account")
    assert got and got[-1]["detail"]["identifier"] == "u-someone-else" and got[-1]["detail"]["user"] == on.users["bob"]


def test_on_an_identifier_held_by_one_account_never_binds_another_and_signs_in_as_its_holder(app, idp, on, pool):
    sign_in(app, idp, "bob@example.com", uid="u-bob")
    _b, r = sign_in(app, idp, "bea@example.com", uid="u-bob")
    # the identifier is bob's, so it signs in as bob whatever address it brings
    assert r.status_code == 302
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT user_id FROM oap.user_identities WHERE name_id = 'u-bob'") == on.users["bob"]
        assert B.bound(tx, on.users["bea"], idp.id) == []


def test_on_a_bound_person_whose_provider_address_changes_keeps_the_account_and_its_address(app, idp, on, pool):
    sign_in(app, idp, "bob@example.com", uid="u-bob")
    b, r = sign_in(app, idp, "robert@elsewhere.test", uid="u-bob")
    assert r.status_code == 302, r.text
    assert session_user(b) == on.users["bob"]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT email FROM oap.users WHERE id = :u", u=on.users["bob"]) == "bob@example.com"
        assert tx.val("SELECT firstname FROM oap.users WHERE id = :u", u=on.users["bob"]) == "Bob"


def test_on_an_answer_with_no_identifier_is_refused(app, idp, on, pool):
    b, r = sign_in(app, idp, "bob@example.com")
    assert r.status_code == 403, r.text
    assert refusals(pool, "no identifier")


def test_clearing_ends_the_sessions_and_lets_an_identifier_bind_again(app, idp, on, pool):
    b, _r = sign_in(app, idp, "bob@example.com", uid="u-bob")
    assert session_user(b) == on.users["bob"]
    with pool.tx() as tx:
        assert B.clear(tx, on.users["bob"], on.users["sys"]) == ["u-bob"]
    assert session_user(b) is None
    b2, r = sign_in(app, idp, "bob@example.com", uid="u-bob-new")
    assert r.status_code == 302 and session_user(b2) == on.users["bob"]


def test_a_rejected_identifier_binds_no_account_and_stays_refused_with_binding_off(app, idp, on, pool):
    b, _r = sign_in(app, idp, "bob@example.com", uid="u-bad")
    with pool.tx() as tx:
        assert B.reject(tx, on.users["sys"], idp.id, user_id=on.users["bob"]) == ["u-bad"]
    assert session_user(b) is None
    for email in ("bob@example.com", "bea@example.com"):
        _b, r = sign_in(app, idp, email, uid="u-bad")
        assert r.status_code == 403, r.text
    with pool.tx() as tx:
        B.turn_off(tx, on.users["sys"])
    _b, r = sign_in(app, idp, "bob@example.com", uid="u-bad")
    assert r.status_code == 403
    assert refusals(pool, "rejected")


def test_only_a_site_administrator_acts_on_binding(on, pool):
    with pool.tx() as tx:
        with pytest.raises(B.BindingError):
            B.turn_off(tx, on.users["alice"])
        with pytest.raises(B.BindingError):
            B.clear(tx, on.users["bob"], on.users["admin"])


def test_the_source_cannot_change_while_on_and_old_identifiers_stop_counting(app, idp, on, pool):
    with pool.tx() as tx:
        with pytest.raises(B.BindingError):
            B.set_attribute(tx, "other", on.users["sys"])
        B.turn_off(tx, on.users["sys"])
        assert B.bound(tx, on.users["sys"], idp.id) == ["u-sys"]
        B.set_attribute(tx, "other", on.users["sys"])
        assert B.bound(tx, on.users["sys"], idp.id) == [] and B.recorded_preflight(tx) is None


def test_binding_state_is_not_a_site_setting(client, on):
    r = client.get("/api/v2/config", headers=on.h("sys"))
    assert r.status_code == 200
    assert not set(r.json()) & B.NAMES
    r = client.patch("/api/v2/config", json={"signin_binding": "0"}, headers=on.h("sys"))
    assert r.status_code == 400


def test_the_terminal_acts_name_who_and_refuse_as_the_module_does(scratchdb, fresh, capsys, cfg, monkeypatch):
    from oap import cli
    monkeypatch.setenv("OAP_WRITE_LOCK_RECORD_FILE", cfg.write_lock_record_file)     # #103 R115: the open installation
    assert cli.main(["--database", scratchdb, "sign-in-binding", "on", "--by", "sys@example.com"]) == 1
    assert "without a recorded preflight" in capsys.readouterr().out
    assert cli.main(["--database", scratchdb, "sign-in-binding", "off", "--by", "alice@example.com"]) == 1
    assert "Only a site administrator" in capsys.readouterr().out
    assert cli.main(["--database", scratchdb, "sign-in-binding", "status"]) == 0
    assert '"source": "attribute uid"' in capsys.readouterr().out
