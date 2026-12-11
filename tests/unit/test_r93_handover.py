# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R93 (2), (4), (5), (5a), R95 (4), R97 (5), R116 (2): the setup record's contents and the handover check.
A record missing any part names the failed check and shows no value; a release installation (the image's flag, or a
named record) with a bad or missing record doesn't start; the database is checked against the record."""
import copy
import datetime as dt
import json

import pytest

from oap import settings as settings_mod
from oap.audit import writer as audit
from oap.people import handover as H

NOW = dt.datetime.now(dt.timezone.utc).isoformat()
ENTITY = "https://idp.customer.example/metadata"
MFA = "http://schemas.customer.example/mfa"


def complete():
    return {
        "installation": "customer-one", "client_name": "customer", "app_address": "https://app.customer.example",
        "addresses": {"one": "https://customer.lablynx.one", "oap": "https://oap.customer.lablynx.one"}, "dns_by": "LimStudio",
        "setup_by": "operator@lablynx.example", "asked_by": "asker@customer.example", "approved_by": "boss@customer.example",
        "checked_by": "checker@lablynx.example", "checked_at": NOW,
        "customer_contact": {"name": "Contact", "email": "contact@customer.example", "contact": "phone on file",
                             "confirmed_at": NOW, "confirmed": ["provider", "first_admin"]},
        "contact_told": ["the provider", "the first administrator"],
        "told_email_rules": {"told": True, "told_by": "operator@lablynx.example", "told_at": NOW},
        "provider": {"entityid": ENTITY, "check": {"way": "fingerprint", "confirmed_by": "checker@lablynx.example",
                                                   "confirmed_at": NOW, "fingerprint": "ab" * 32}},
        "providers": [{"entityid": ENTITY, "mfa_values": [{"value": MFA, "meaning": "two factors"}],
                       "mfa_confirmation": "letter-ref-1"}],
        "first_admin": {"email": "first.admin@customer.example", "identity_confirmed_by": "contact@customer.example",
                        "identity_confirmed_at": NOW},
        "approval_default": {"admin_validate": True},
        "access": {"requesters": [{"name": "R", "email": "r@customer.example", "contact": "on file"}],
                   "approvers": [{"name": "A1", "email": "a1@customer.example", "code_to": {"method": "mail", "address": "a1@customer.example"}},
                                 {"name": "A2", "email": "a2@customer.example", "code_to": {"method": "mail", "address": "a2@customer.example"}}]},
        "first_records": {"oap": {"fingerprint": "1a" * 32}, "stack": {"fingerprint": "2b" * 32},
                          "approved_by": "checker@lablynx.example", "approved_at": NOW},
        "emergency_process": {"name": "Lockout runbook", "owner": "it@customer.example", "date": NOW, "uses_grants": True},
        "test_sign_ins": [{"entityid": ENTITY, "with_proof": {"account": "first.admin@customer.example", "at": NOW,
                                                               "result": "signed_in", "value": MFA},
                           "without_proof": {"at": NOW, "result": "refused"}}],
    }


def checks(rec):
    return {c for c, _w in H.record_problems(rec)}


def test_a_complete_record_has_no_problems():
    assert H.record_problems(complete()) == []


@pytest.mark.parametrize("path,check", [
    (("installation",), "installation"), (("addresses", "oap"), "addresses"), (("addresses", "one"), "addresses"),
    (("client_name",), "client_name"), (("app_address",), "app_address"), (("dns_by",), "dns_by"),
    (("setup_by",), "setup_by"), (("asked_by",), "asked_by"), (("approved_by",), "approved_by"),
    (("checked_by",), "checked_by"), (("checked_at",), "checked_at"), (("customer_contact",), "customer_contact"),
    (("contact_told",), "contact_told"), (("told_email_rules",), "told_email_rules"), (("provider",), "provider"),
    (("provider", "check"), "provider_check"), (("first_admin",), "first_admin"),
    (("approval_default",), "approval_default"), (("access",), "access"), (("emergency_process",), "emergency_process"),
])
def test_a_record_missing_a_part_names_that_check(path, check):  # ("providers",) left this list in v41 (D.4712)
    rec = complete()
    cur = rec
    for p in path[:-1]:
        cur = cur[p]
    del cur[path[-1]]
    assert check in checks(rec)


def test_the_customer_must_have_been_told_the_two_email_rules():
    for bad in ({"told": False, "told_by": "x@y.z", "told_at": NOW}, {"told": True}, "yes"):
        rec = complete()
        rec["told_email_rules"] = bad
        assert "told_email_rules" in checks(rec)


def test_the_setup_person_is_never_the_only_checker_and_never_the_provider_confirmer():
    rec = complete()
    rec["checked_by"] = rec["setup_by"].upper()
    assert "checked_by" in checks(rec)
    rec = complete()
    rec["provider"]["check"]["confirmed_by"] = rec["setup_by"]
    assert "provider_check" in checks(rec)


def test_the_record_holds_no_password_or_private_key_and_shows_no_value():
    rec = complete()
    rec["db_password"] = "hunter2-SECRET"
    rec["notes"] = "-----BEGIN PRIVATE KEY-----"
    bad = H.record_problems(rec)
    assert ("no_secret" in {c for c, _ in bad}) and "hunter2" not in json.dumps(bad) and "BEGIN" not in json.dumps(bad)


def test_built_in_and_shared_values_are_refused():
    rec = complete()
    rec["first_admin"]["email"] = "admin@example.com"
    rec["provider"]["entityid"] = "urn:lablynx:demo"
    c = checks(rec)
    assert {"first_admin", "provider"} <= c
    rec = complete()
    rec["addresses"]["oap"] = rec["addresses"]["one"]
    assert "addresses" in checks(rec)


def test_the_requesters_and_approvers_rule_is_part_of_the_check():
    rec = complete()
    rec["access"]["approvers"] = rec["access"]["approvers"][:1]
    assert "access" in checks(rec)
    rec = complete()
    rec["access"]["requesters"].append({"name": "x", "email": "a1@customer.example"})
    assert "access" in checks(rec)


# ------------------------------------------------------------------------------------------------------- start-up
def cfg_with(cfg, tmp_path, rec, secure=True):
    f = tmp_path / "setup.json"
    if rec is not None:
        f.write_text(json.dumps(rec))
    extra = dict(cfg.extra, OAP_SETUP_RECORD_FILE=str(f)) if rec is not None else dict(cfg.extra)
    over = {"extra": extra}
    if secure:
        over.update(session_cookie_host_prefix=True, base_url="https://oap.customer.lablynx.one", session_cookie_path="/")
    return settings_mod.Settings(**{**cfg.__dict__, **over})


def test_an_installation_with_no_record_and_no_flag_starts_as_before(cfg):
    assert H.start_check(cfg) is None


def test_a_release_flag_with_no_record_refuses_to_start(cfg, tmp_path, monkeypatch):
    flag = tmp_path / "flag.txt"
    flag.write_text("# comment\nrelease\n")
    monkeypatch.setattr(H, "RELEASE_FLAG", str(flag))
    with pytest.raises(H.HandoverRefused, match="no setup record"):
        H.start_check(cfg)
    flag.write_text("# comment\ndevelopment\n")
    assert H.start_check(cfg) is None


def test_a_named_record_that_is_incomplete_or_unreadable_refuses_and_a_good_one_starts(cfg, tmp_path):
    bad = complete()
    del bad["told_email_rules"]
    with pytest.raises(H.HandoverRefused) as ex:
        H.start_check(cfg_with(cfg, tmp_path, bad))
    assert "told_email_rules" in str(ex.value) and "customer.example" not in str(ex.value)
    assert H.start_check(cfg_with(cfg, tmp_path, complete()))["installation"] == "customer-one"
    c = cfg_with(cfg, tmp_path, complete())
    (tmp_path / "setup.json").write_text("{not json")
    with pytest.raises(H.HandoverRefused, match="can't be read"):
        H.start_check(c)


def test_a_release_installation_needs_the_safer_cookie_form(cfg, tmp_path):
    with pytest.raises(H.HandoverRefused, match="session_cookie"):
        H.start_check(cfg_with(cfg, tmp_path, complete(), secure=False))


def test_the_api_does_not_start_and_the_command_refuses_on_a_bad_record(cfg, tmp_path, capsys, monkeypatch):
    from fastapi.testclient import TestClient
    from oap import cli
    from oap.main import create_app
    bad = complete()
    del bad["emergency_process"]
    c = cfg_with(cfg, tmp_path, bad)
    with pytest.raises(H.HandoverRefused, match="emergency_process"):
        with TestClient(create_app(c)):
            pass
    envf = tmp_path / "oap.env"
    envf.write_text("OAP_SETUP_RECORD_FILE=%s\nOAP_BASE_URL=https://lab.example.org\n" % (tmp_path / "setup.json"))  # a release: https, __Host- names (3.0.2 F-019)
    monkeypatch.setenv("OAP_ENV_FILE", str(envf))
    assert cli.main(["migrate"]) == 1
    assert "emergency_process" in capsys.readouterr().out


def test_the_release_flag_is_written_into_a_release_context_and_only_there():
    import os
    import tools.release.image_context as IC            # noqa: F401 - imported to prove it loads
    from oap.people import handover
    head = open(handover.RELEASE_FLAG, encoding="utf-8").read()
    assert head.startswith("# SPDX-License-Identifier: AGPL-3.0-only") and head.strip().endswith("development")
    assert os.path.basename(handover.RELEASE_FLAG) == "release_flag.txt"


def test_the_staged_release_flag_keeps_its_header_and_reads_release(tmp_path, monkeypatch):
    """D.3992: the staging opened the flag to write before reading it, which emptied it, so a release image's flag was
    the bare word. It keeps the development file's copyright and licence lines, says who wrote the word, and reads
    release."""
    import tools.release.image_context as IC
    from oap.people import handover
    dev = open(handover.RELEASE_FLAG, encoding="utf-8").read()
    staged = IC.release_flag_text(dev)
    lines = staged.splitlines()
    assert lines[0] == "# SPDX-License-Identifier: AGPL-3.0-only" and lines[1].startswith("# Copyright (c) 2026 LabLynx")
    assert lines[-1] == "release" and "development" not in staged and "image_context.py" in lines[-2]
    flag = tmp_path / "release_flag.txt"
    flag.write_text(staged, encoding="utf-8")
    monkeypatch.setattr(handover, "RELEASE_FLAG", str(flag))
    assert handover.is_release(type("C", (), {"extra": {}})())
    flag.write_text(dev, encoding="utf-8")
    assert not handover.is_release(type("C", (), {"extra": {}})())


# ------------------------------------------------------------------------------------------------------ the database
@pytest.fixture(scope="module")
def installed(cfg, pool):
    rec = complete()
    with pool.tx() as tx:
        iid = tx.val("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('Customer', :e, true) RETURNING id", e=ENTITY)
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                     "VALUES (:e, 'First', 'Admin', true, true) RETURNING id", e=rec["first_admin"]["email"])
        # R92 (2): two people can sign in as site administrators; each has a team to sign in to
        second = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                        "VALUES ('second.admin@customer.example', 'Second', 'Admin', true, true) RETURNING id")
        team = tx.val("INSERT INTO oap.teams (name) VALUES ('Handover') RETURNING id")
        for u in (uid, second):
            tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=u, t=team)
    return rec, iid, uid


def db_checks(pool, rec):
    with pool.tx(readonly=True) as tx:
        return {c for c, _w in H.database_problems(tx, rec)}


def test_the_database_check_names_what_is_missing_then_passes(pool, installed):
    rec, iid, uid = installed
    first = db_checks(pool, rec)
    assert {"first_admin", "approver_test_code"} <= first      # never signed in, no approver test code yet
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.user_identities (user_id, idp_id, name_id, email_at_idp) VALUES (:u, :i, 'n1', 'first.admin@customer.example')", u=uid, i=iid)
        assert "administrators" in {c for c, _w in H.database_problems(tx, rec)}      # R92 (2): only one has signed in
        tx.run("INSERT INTO oap.user_identities (user_id, idp_id, name_id, email_at_idp) "
               "SELECT id, :i, 'n2', 'second.admin@customer.example' FROM oap.users WHERE email = 'second.admin@customer.example'", i=iid)
        for who in ("a1@customer.example", "a2@customer.example"):
            audit.write(tx, audit.Actor(kind="system"), "access_grant.code_test", target="access_grant",
                        detail={"approver": who, "matched": who != "a2@customer.example", "sent_to": who})
    assert db_checks(pool, rec) == {"approver_test_code", "first_records"}       # a2's code didn't match; not in the audit log
    with pool.tx() as tx:
        audit.write(tx, audit.Actor(kind="system"), "access_grant.code_test", target="access_grant",
                    detail={"approver": "a2@customer.example", "matched": True, "sent_to": "a2@customer.example"})
    assert db_checks(pool, rec) == {"first_records"}            # R93 (12): the approval isn't in the audit log yet
    assert H.first_records_audit(pool, rec) is True
    assert db_checks(pool, rec) == set()


def test_a_provider_other_than_the_records_or_a_builtin_admin_fails(pool, installed):
    rec, iid, uid = installed
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('Other', 'https://other.example/md', true)")
    assert "provider_on" in db_checks(pool, rec)
    with pool.tx() as tx:
        tx.run("UPDATE oap.idps SET enabled = false WHERE entityid = 'https://other.example/md'")
        bid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                     "VALUES ('admin@example.com', 'B', 'I', true, true) RETURNING id")
    assert "builtin" in db_checks(pool, rec)
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET is_sysadmin = false WHERE id = :u", u=bid)
    assert db_checks(pool, rec) == set()


# D.4712 (#103 R95 v41; John Jones, 2026-12-09 9:47 PM CST: "MFA is controlled in OpenSocial and the customer can and
# should determine if they want MFA or not. That is not an enforcement you can dictate."): the handover check no longer
# requires multi-factor values, their confirmation or a refused sign-in without them.
def test_a_test_sign_in_is_required_and_its_class_is_a_note(pool, installed):
    rec = copy.deepcopy(installed[0])
    rec["test_sign_ins"][0]["with_proof"]["value"] = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
    del rec["test_sign_ins"][0]["without_proof"]
    assert "test_sign_ins" not in db_checks(pool, rec)
    rec["test_sign_ins"][0]["with_proof"]["result"] = "refused"
    assert "test_sign_ins" in db_checks(pool, rec)
    del rec["test_sign_ins"]
    assert "test_sign_ins" in db_checks(pool, rec)


def test_a_record_without_multi_factor_values_has_no_problems():
    rec = complete()
    del rec["providers"]
    assert H.record_problems(rec) == []


def test_the_handover_command_reads_only_and_says_ready_only_when_nothing_failed(cfg, pool, installed, tmp_path, capsys):
    from oap import cli
    rec = installed[0]
    c = cfg_with(cfg, tmp_path, rec)
    assert cli.handover_check_command(c) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"ready": True, "failed": []}
    bad = copy.deepcopy(rec)
    del bad["told_email_rules"]
    (tmp_path / "setup.json").write_text(json.dumps(bad))
    assert cli.handover_check_command(c) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ready"] is False and [f["check"] for f in out["failed"]] == ["told_email_rules"]


def test_each_approvers_test_code_must_have_reached_the_way_the_record_now_names(pool, installed):
    """R114 (8) (b), R93 (2): the check names the approver who lacks a received test code, and a changed way or contact
    needs a new test; another way the customer names counts the same as the installation's mail."""
    rec, _iid, _uid = installed
    rec = copy.deepcopy(rec)
    a1 = rec["access"]["approvers"][0]
    a1["code_to"] = {"method": "other", "via": "the customer's chat service", "address": "@a1"}

    def missing():
        with pool.tx(readonly=True) as tx:
            return [w for c, w in H.database_problems(tx, rec) if c == "approver_test_code"]
    with pool.tx() as tx:
        for who, to, m in (("a1@customer.example", "a1@customer.example", "mail"), ("a2@customer.example", "a2@customer.example", "mail")):
            audit.write(tx, audit.Actor(kind="system"), "access_grant.code_test", target="access_grant",
                        detail={"approver": who, "matched": True, "sent_to": to, "method": m})
    out = missing()
    assert len(out) == 1 and "A1" in out[0] and "A2" not in out[0]     # a1's test went by mail, the record says another way
    with pool.tx() as tx:
        audit.write(tx, audit.Actor(kind="system"), "access_grant.code_test", target="access_grant",
                    detail={"approver": "a1@customer.example", "matched": True, "sent_to": "@a1", "method": "other"})
    assert missing() == []
    a1["code_to"]["address"] = "@a1-new"                               # the contact changed: tested again
    assert len(missing()) == 1
