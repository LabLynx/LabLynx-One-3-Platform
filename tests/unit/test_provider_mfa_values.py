# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Multi-factor sign-in on an installation with a setup record, and `oap provider-mfa-values` (#103 R95 (1), (2), (5),
(6), (7); R114 (1)).

The values are the ones LabLynx OpenSocial's owner gave for its signed SAML assertions (task 1177 #444, task 1168 #428):
AuthnContextClassRef urn:oasis:names:tc:SAML:2.0:post:ac:classes:nist-800-63:3 when the sign-in passed multi-factor, and
urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport without it. They are sent here by the local test
identity provider (tests/saml_idp_local.py), a stand-in: no real provider is contacted, and codes go to a stand-in
mailbox. Runs against this file's own scratch database; touches no live system."""
import dataclasses
import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap import cli, settings as settings_mod  # noqa: E402
from oap.audit import writer as audit  # noqa: E402
from oap.auth import apikeys, grants, provider_mfa, saml, xmldsig  # noqa: E402
from oap.auth.saml import CODE_REDIRECT  # noqa: E402
from oap.people import setup_record as SR  # noqa: E402
from conftest import open_write_lock  # noqa: E402
from saml_idp_local import LocalIdP, make_keypair, write_keypair  # noqa: E402
from urllib.parse import parse_qs, urlparse  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def _setup_record_checked_elsewhere():
    """This file tests another requirement with a short setup record; the record's completeness and the start-up
    refusal are tested in test_r93_handover.py (#103 R93 (2), (5))."""
    from oap.people import handover
    mp = pytest.MonkeyPatch()
    mp.setattr(handover, "start_check", lambda cfg: None)
    yield
    mp.undo()

BASE = "https://testserver"
SP_ENTITY = BASE + "/auth/saml/metadata"
ACS = BASE + "/auth/saml/acs"
NIST_MFA = "urn:oasis:names:tc:SAML:2.0:post:ac:classes:nist-800-63:3"
PASSWORD_TRANSPORT = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
LISTED = "https://idp.listed.invalid/saml2/idp/metadata.php"
LATER = "https://idp.later.invalid/saml2/idp/metadata.php"
OS_CONFIRMATION = ("OpenSocial's owner, task 1177 #444: nist-800-63:3 is sent only when this sign-in passed MFA "
                   "(Google Authenticator or an email code); PasswordProtectedTransport without MFA.")
OS_VALUES = [{"value": NIST_MFA, "meaning": "this sign-in passed multi-factor (Google Authenticator or an email code)"}]


@pytest.fixture(scope="module")
def cfg(scratchdb, tmp_path_factory):
    t = tmp_path_factory.mktemp("provider_mfa")
    key, cert = make_keypair("LabLynx OAP test service provider")
    kp, cp = write_keypair(t, key, cert)
    c = settings_mod.Settings(database_url="postgresql:///%s" % scratchdb, api_key_pepper_file=str(t / "pepper"),
                              files_root=str(t / "files"), base_url=BASE, timezone="America/Chicago", pool_size=4,
                              rate_burst=0, saml_sp_key=kp, saml_sp_crt=cp)
    apikeys.make_pepper_file(c.api_key_pepper_file)
    c.write_lock_record_file = str(t / "write-lock-record.json")
    open_write_lock(c)          # the real write lock (#103 R115), open: a test of the lock itself locks it
    return c


@pytest.fixture(scope="module")
def record(cfg, tmp_path_factory):
    """A setup record that lists one provider's values (LISTED, as OpenSocial sends them) and names the people."""
    rec = {"installation": "provider-mfa-test",
           "providers": [{"entityid": LISTED, "mfa_values": OS_VALUES, "mfa_confirmation": "setup binder, tab 4"}],
           "access": {"requesters": [{"name": "Alice Test", "email": "alice@example.com", "contact": "+1 555 0100"}],
                      "approvers": [{"name": "Bob Test", "email": "bob@example.com",
                                     "code_to": {"method": "mail", "address": "bob-codes@example.com"}},
                                    {"name": "Bea Test", "email": "bea@example.com",
                                     "code_to": {"method": "mail", "address": "bea-codes@example.com"}}]}}
    path = tmp_path_factory.mktemp("setup") / "setup-record.json"
    path.write_text(json.dumps(rec))
    cfg.extra["OAP_SETUP_RECORD_FILE"] = str(path)
    yield rec
    cfg.extra.pop("OAP_SETUP_RECORD_FILE", None)


def _idp(pool, entityid):
    i = LocalIdP(entityid)
    with pool.tx() as tx:
        i.install(tx, binding=CODE_REDIRECT, name=entityid)
        tx.run("UPDATE oap.idps SET enabled = true WHERE id = :i", i=i.id)
    return i


@pytest.fixture(scope="module")
def listed(pool, world):
    return _idp(pool, LISTED)


@pytest.fixture(scope="module")
def later(pool, world):
    return _idp(pool, LATER)


@pytest.fixture(scope="module")
def app(cfg, world, record, listed, later, pool):
    from oap.auth import binding
    from oap.main import create_app
    with pool.tx() as tx:          # two providers: a first sign-in goes through the one named (R94)
        binding.set_first_provider(tx, listed.id, world.users["sys"])
    return create_app(cfg)


def browser(app):
    from fastapi.testclient import TestClient
    return TestClient(app, base_url=BASE, follow_redirects=False)


def sign_in(app, idp, cls, email="alice@example.com"):
    b = browser(app)
    r = b.get("/auth/saml/login?idp=%d" % idp.id)
    assert r.status_code == 302, r.text
    req = xmldsig.parse(saml.inflate(parse_qs(urlparse(r.headers["location"]).query)["SAMLRequest"][0]))
    rid = req.get("ID")
    return b.post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=rid,
                                                          email=email, authn_class=cls),
                             "RelayState": rid})


@pytest.fixture
def mailbox(monkeypatch):
    sent = []
    monkeypatch.setattr(grants, "DELIVER", lambda cfg, tx, method, address, subject, text: sent.append(
        {"to": address, "text": text}))
    return sent


@pytest.fixture
def run(cfg, monkeypatch, capsys):
    """The oap command against this file's database; returns (exit code, what it printed)."""
    monkeypatch.setattr(cli, "_cfg", lambda args: cfg)

    def go(argv, code=None):
        monkeypatch.setattr(cli, "_read_code", lambda: code)
        rc = cli.main(argv)
        return rc, capsys.readouterr().out
    return go


def _ends(minutes=60):
    import datetime as dt
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=minutes)).isoformat()


def details(provider=LATER, values=None, confirmation=OS_CONFIRMATION, **more):
    d = {"command": provider_mfa.COMMAND, "provider": provider, "values": values or OS_VALUES,
         "confirmation": confirmation, "customer_confirmation": "Customer's named contact, letter of 2026-12-03"}
    d.update(more)
    return d


def request_grant(run, mailbox, det, approve=True, operator="Olive Operator"):
    rc, out = run(["grant-request", "--requester", "alice@example.com", "--operator", operator,
                   "--identity-check", "called back on the number on file", "--reason", "a new provider's values",
                   "--access", json.dumps({"scope": {"site": True}, "routes": [], "details": det}),
                   "--ends-at", _ends()])
    assert rc == 0, out
    gid = json.loads(out)["grant"]
    if approve:
        code = re.search(r"\b(\d{8})\b", [m for m in mailbox if m["to"] == "bob-codes@example.com"][-1]["text"]).group(1)
        rc, out = run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", operator],
                      code=code)
        assert rc == 0, out
    return gid


def command(run, gid, provider=LATER, values=None, confirmation=OS_CONFIRMATION, operator="Olive Operator"):
    argv = ["provider-mfa-values", "--grant", str(gid), "--operator", operator, "--provider", provider,
            "--confirmation", confirmation]
    for v in values or OS_VALUES:
        argv += ["--value", v["value"], "--meaning", v["meaning"]]
    return run(argv)


def entries(pool):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT * FROM oap.provider_mfa_entries ORDER BY id")



def idp_read(app, world, idp):
    from fastapi.testclient import TestClient
    from unittest import mock       # the database account's start check has its own tests (test_r103_audit_account.py)
    with mock.patch("oap.db.audit_account.start_check", lambda pool, cfg: []), TestClient(app, base_url=BASE) as c:
        r = c.get("/api/v2/idps/%d" % idp.id, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------------------------------- sign-in (R95 (1), (2), (5))
def test_with_a_setup_record_the_provider_s_listed_multi_factor_value_signs_in(app, listed):
    r = sign_in(app, listed, NIST_MFA)
    assert r.status_code == 302, r.text


# D.4712 (#103 R95 v41; John Jones, 2026-12-09 9:47 PM CST: "MFA is controlled in OpenSocial and the customer can and
# should determine if they want MFA or not. That is not an enforcement you can dictate."): this test asserted a refusal
# the platform no longer makes, and now asserts the sign-in is accepted.
def test_opensocial_s_value_without_multi_factor_is_accepted(app, listed, pool):
    r = sign_in(app, listed, PASSWORD_TRANSPORT)
    assert r.status_code == 302, r.text


# D.4712 (#103 R95 v41; John Jones, 2026-12-09 9:47 PM CST: "MFA is controlled in OpenSocial and the customer can and
# should determine if they want MFA or not. That is not an enforcement you can dictate."): this test asserted a refusal
# the platform no longer makes, and now asserts the sign-in is accepted.
def test_with_a_setup_record_neither_the_setting_nor_the_list_refuses_a_class(cfg, world, record, listed):
    from oap.main import create_app
    a = create_app(dataclasses.replace(cfg, saml_mfa_classes="urn:example:mfa " + PASSWORD_TRANSPORT))
    assert sign_in(a, listed, "urn:example:mfa").status_code == 302
    assert sign_in(a, listed, PASSWORD_TRANSPORT).status_code == 302
    assert sign_in(a, listed, NIST_MFA).status_code == 302


# D.4712 (#103 R95 v41; John Jones, 2026-12-09 9:47 PM CST: "MFA is controlled in OpenSocial and the customer can and
# should determine if they want MFA or not. That is not an enforcement you can dictate."): this test asserted a refusal
# the platform no longer makes, and now asserts the sign-in is accepted.
def test_a_provider_with_no_listed_values_signs_people_in(app, later, listed, pool, world):
    # a person never seen before signs in first through the provider named for first sign-ins (R94), so name this one
    # for the test and put the module's choice back after
    from oap.auth import binding
    with pool.tx() as tx:
        binding.set_first_provider(tx, later.id, world.users["sys"])
    try:
        r = sign_in(app, later, PASSWORD_TRANSPORT, email="bea@example.com")
        assert r.status_code == 302, r.text
    finally:
        with pool.tx() as tx:
            binding.set_first_provider(tx, listed.id, world.users["sys"])


def test_a_value_that_never_means_multi_factor_never_counts_even_if_listed():
    rec = {"providers": [{"entityid": LISTED, "mfa_values": [{"value": PASSWORD_TRANSPORT, "meaning": "wrong"}]}]}
    assert SR.listed_values(rec, LISTED) == ()
    assert SR.mfa_state(rec, LISTED) == "not_listed"
    rec["providers"][0]["mfa_values"].append({"value": NIST_MFA, "meaning": "mfa"})
    assert SR.listed_values(rec, LISTED) == (NIST_MFA,)


# ----------------------------------------------------------------------------------- the command (R95 (6), R114 (1))
def test_a_grant_for_the_command_names_every_detail_and_gives_no_route_or_key(run, mailbox, world, record):
    base = {"scope": {"site": True}, "routes": []}
    bad = [dict(details(), values=[{"value": PASSWORD_TRANSPORT, "meaning": "x"}]),       # never multi-factor
           {k: v for k, v in details().items() if k != "confirmation"},                    # a detail missing
           {k: v for k, v in details().items() if k != "customer_confirmation"},
           dict(details(), extra="x"),                                                     # something else
           dict(details(), command="oap something-else")]
    for det in bad:
        rc, out = run(["grant-request", "--requester", "alice@example.com", "--operator", "Olive Operator",
                       "--identity-check", "call-back", "--reason", "r", "--access",
                       json.dumps(dict(base, details=det)), "--ends-at", _ends()])
        assert rc == 1, (det, out)
    rc, out = run(["grant-request", "--requester", "alice@example.com", "--operator", "Olive Operator",
                   "--identity-check", "call-back", "--reason", "r", "--ends-at", _ends(), "--access",
                   json.dumps({"scope": {"site": True}, "account": world.users["sys"],
                               "routes": [{"method": "GET", "path": "/api/v2/users/{id}"}], "details": details()})])
    assert rc == 1 and "no route and no key" in out


def test_under_an_approved_grant_the_command_adds_the_entry_and_the_provider_signs_in(run, mailbox, app, world, pool,
                                                                                    later):
    assert idp_read(app, world, later)["mfa_values"] == "not_listed"
    gid = request_grant(run, mailbox, details())
    before = entries(pool)
    rc, out = command(run, gid)
    assert rc == 0, out
    shown = json.loads(out)
    assert shown["provider"] == LATER and shown["values"] == OS_VALUES and shown["grant"] == gid
    assert OS_CONFIRMATION not in out                       # what the operator sees never repeats the confirmation
    rows = entries(pool)
    assert len(rows) == len(before) + 1
    e = rows[-1]
    assert (e["provider"], e["mfa_values"], e["confirmation"], e["grant_id"], e["operator"], e["approved_by"],
            e["requested_by"]) == (LATER, OS_VALUES, OS_CONFIRMATION, gid, "Olive Operator", "bob@example.com",
                                   "alice@example.com")
    # R95 (7): the read says listed, and never shows the confirmation
    got = idp_read(app, world, later)
    assert got["mfa_values"] == "listed" and OS_CONFIRMATION not in json.dumps(got)
    # the sign-in works with any class: the listed values are notes, never required (D.4712, #103 R95 v41; this line
    # asserted a refusal of PASSWORD_TRANSPORT until then)
    # (a person never seen before signs in first through the provider named for first sign-ins, R94)
    from oap.auth import binding
    with pool.tx() as tx:
        binding.set_first_provider(tx, later.id, world.users["sys"])
    r = sign_in(app, later, NIST_MFA, email="bea@example.com")
    assert r.status_code == 302, r.text
    assert sign_in(app, later, PASSWORD_TRANSPORT, email="bea@example.com").status_code == 302
    # each use is audited under the grant, and the grant's read lists it
    with pool.tx(readonly=True) as tx:
        cats = [r["category"] for r in tx.all("SELECT category FROM oap.audit_events WHERE category IN "
                                               "('provider_mfa.entry', 'access_grant.use') ORDER BY id DESC LIMIT 2")]
        uses = grants.read_one(tx, gid)["uses"]
    assert sorted(cats) == ["access_grant.use", "provider_mfa.entry"]
    assert [u["route"] for u in uses] == [provider_mfa.COMMAND] and uses[0]["status"] == "used"


@pytest.mark.parametrize("change", ["provider", "value", "meaning", "confirmation", "a value more"])
def test_any_detail_that_differs_from_the_grant_is_refused_and_adds_nothing(run, mailbox, pool, change):
    gid = request_grant(run, mailbox, details())
    kw = {}
    if change == "provider":
        kw["provider"] = LATER + "/other"
    elif change == "value":
        kw["values"] = [{"value": "urn:example:mfa", "meaning": OS_VALUES[0]["meaning"]}]
    elif change == "meaning":
        kw["values"] = [{"value": NIST_MFA, "meaning": "something else"}]
    elif change == "confirmation":
        kw["confirmation"] = OS_CONFIRMATION + " "
    else:
        kw["values"] = OS_VALUES + [{"value": "urn:example:mfa", "meaning": "x"}]
    before = entries(pool)
    rc, out = command(run, gid, **kw)
    assert rc == 1 and "nothing was added" in out, out
    assert entries(pool) == before
    with pool.tx(readonly=True) as tx:
        uses = grants.read_one(tx, gid)["uses"]
    assert [u["status"] for u in uses] == ["refused"]


def test_the_operator_can_t_be_the_approver(run, mailbox, pool):
    gid = request_grant(run, mailbox, details())
    before = entries(pool)
    for op in ("Bob Test", "bob@example.com", " BOB TEST "):
        rc, out = command(run, gid, operator=op)
        assert rc == 1 and "approved the grant" in out
    assert entries(pool) == before


def test_without_an_approved_grant_in_force_that_names_the_command_nothing_is_added(run, mailbox, pool, world):
    before = entries(pool)
    unapproved = request_grant(run, mailbox, details(), approve=False)
    assert command(run, unapproved)[0] == 1
    ended = request_grant(run, mailbox, details())
    assert run(["grant-end", "--grant", str(ended), "--operator", "Olive Operator"])[0] == 0
    assert command(run, ended)[0] == 1
    # a grant that names other access, not this command
    rc, out = run(["grant-request", "--requester", "alice@example.com", "--operator", "Olive Operator",
                   "--identity-check", "call-back", "--reason", "r", "--ends-at", _ends(), "--access",
                   json.dumps({"scope": {"site": True}, "account": world.users["sys"],
                               "routes": [{"method": "GET", "path": "/api/v2/users/{id}"}]})])
    other = json.loads(out)["grant"]
    code = re.search(r"\b(\d{8})\b", [m for m in mailbox if m["to"] == "bob-codes@example.com"][-1]["text"]).group(1)
    assert run(["grant-approve", "--grant", str(other), "--approver", "bob@example.com", "--operator", "Olive Operator"],
               code=code)[0] == 0
    rc, out = command(run, other)
    assert rc == 1 and "doesn't name this command" in out
    assert command(run, 99999999999)[0] == 1
    assert entries(pool) == before


def test_without_a_setup_record_nothing_is_added(run, mailbox, cfg, pool):
    gid = request_grant(run, mailbox, details())
    saved = cfg.extra.pop("OAP_SETUP_RECORD_FILE")
    try:
        before = entries(pool)
        rc, out = command(run, gid)
        assert rc == 1 and "no setup record" in out
        assert entries(pool) == before
    finally:
        cfg.extra["OAP_SETUP_RECORD_FILE"] = saved


def test_entries_are_only_added_and_a_later_one_replaces_the_earlier(run, mailbox, pool, record):
    first = request_grant(run, mailbox, details(provider=LISTED + "/x"))
    assert command(run, first, provider=LISTED + "/x")[0] == 0
    newer = [{"value": "urn:example:mfa:totp", "meaning": "an authenticator app"}]
    second = request_grant(run, mailbox, details(provider=LISTED + "/x", values=newer, confirmation="letter 2"))
    rc, out = command(run, second, provider=LISTED + "/x", values=newer, confirmation="letter 2")
    assert rc == 0, out
    assert json.loads(out)["replaces_entry"] is not None
    with pool.tx(readonly=True) as tx:
        merged = SR.with_entries(tx, record)
    assert SR.listed_values(merged, LISTED + "/x") == ("urn:example:mfa:totp",)
    assert SR.listed_values(merged, LISTED) == (NIST_MFA,)        # the setup record's own list is unchanged
    import pg8000
    for sql in ("UPDATE oap.provider_mfa_entries SET confirmation = 'x'", "DELETE FROM oap.provider_mfa_entries",
                "TRUNCATE oap.provider_mfa_entries"):
        with pytest.raises(pg8000.exceptions.DatabaseError):
            with pool.tx() as tx:
                tx.run(sql)
    assert len(entries(pool)) >= 2


def test_it_works_with_read_only_on_and_changes_nothing_else(run, mailbox, pool, record):
    gid = request_grant(run, mailbox, details(provider="urn:example:ro-provider"))
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
        idps_before = tx.all("SELECT id, enabled, entityid FROM oap.idps ORDER BY id")
    try:
        rc, out = command(run, gid, provider="urn:example:ro-provider")
        assert rc == 0, out
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")
    with pool.tx(readonly=True) as tx:
        assert tx.all("SELECT id, enabled, entityid FROM oap.idps ORDER BY id") == idps_before    # turns on none


# ------------------------------------------------------------------- the provider entry, the lock and recovery
def _change(pool, idp_id, actor):
    with pool.tx() as tx:
        tx.run("UPDATE oap.idps SET name = name || '.', modified_at = now() WHERE id = :i", i=idp_id)
        audit.write(tx, actor, "config.update", target="idp.name", old="a", new="b", detail={"idp_id": idp_id})


def _grant_key(pool, cfg, world):
    """A key made under an access grant, as the recovery process makes one (R92 (5))."""
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        kid, _key = apikeys.create(tx, pepper, world.users["sys"], world.teams["C"], "grant key", can_write=True)
        gid = tx.val("INSERT INTO oap.access_grants (requested_by, requested_name, requested_via, reason, access, "
                     "starts_at, ends_at) VALUES ('alice@example.com', 'Alice', 'api', 'recovery', '{}', now(), "
                     "now() + interval '1 hour') RETURNING id")
        tx.run("UPDATE oap.access_grants SET api_key_id = :k WHERE id = :g", k=kid, g=gid)
    return kid


def test_a_provider_entry_last_changed_with_a_grant_s_key_is_refused(run, mailbox, pool, cfg, world):
    p = _idp(pool, "https://idp.recovered.invalid/metadata")
    kid = _grant_key(pool, cfg, world)
    _change(pool, p.id, audit.Actor(kind="apikey", user_id=world.users["sys"], api_key_id=kid))
    gid = request_grant(run, mailbox, details(provider=p.entityid))
    before = entries(pool)
    rc, out = command(run, gid, provider=p.entityid)
    assert rc == 1 and "grant's key" in out
    assert entries(pool) == before


def test_while_the_lock_is_on_the_grant_names_the_entry_and_a_signed_in_administrator_made_its_latest_change(
        run, mailbox, pool, cfg, world):
    from oap import writelock
    with pool.tx() as tx:       # the real lock, locked: no time is set, which is how a new installation starts
        tx.run("UPDATE oap.write_lock SET writes_until = NULL WHERE id = 1")
    assert writelock.is_locked(pool, cfg)
    try:
        _while_locked(run, mailbox, pool, world)
    finally:
        open_write_lock(cfg)
    assert not writelock.is_locked(pool, cfg)


def _while_locked(run, mailbox, pool, world):
    p = _idp(pool, "https://idp.locked.invalid/metadata")
    # no provider entry named in the grant
    gid = request_grant(run, mailbox, details(provider=p.entityid))
    rc, out = command(run, gid, provider=p.entityid)
    assert rc == 1 and "provider entry" in out
    # named, but its latest change was by the system (a metadata refresh), not a signed-in site administrator
    gid = request_grant(run, mailbox, details(provider=p.entityid, provider_entry=p.id))
    _change(pool, p.id, audit.Actor(kind="system"))
    assert command(run, gid, provider=p.entityid)[0] == 1
    # by a site administrator's own key, which is not a signed-in session
    _change(pool, p.id, audit.Actor(kind="apikey", user_id=world.users["sys"], api_key_id=1))
    assert command(run, gid, provider=p.entityid)[0] == 1
    # by a signed-in person who isn't a site administrator
    _change(pool, p.id, audit.Actor(kind="user", user_id=world.users["admin"]))
    assert command(run, gid, provider=p.entityid)[0] == 1
    # a grant naming another provider's entry
    other = request_grant(run, mailbox, details(provider=p.entityid, provider_entry=p.id + 100000))
    assert command(run, other, provider=p.entityid)[0] == 1
    # by a signed-in site administrator: it works
    _change(pool, p.id, audit.Actor(kind="user", user_id=world.users["sys"]))
    before = entries(pool)
    rc, out = command(run, gid, provider=p.entityid)
    assert rc == 0, out
    assert entries(pool)[-1]["provider_entry"] == p.id and len(entries(pool)) == len(before) + 1
    # a later change with nothing in the audit log (modified after the administrator's change) is refused again
    gid2 = request_grant(run, mailbox, details(provider=p.entityid, provider_entry=p.id))
    with pool.tx() as tx:
        tx.run("UPDATE oap.idps SET modified_at = clock_timestamp() + interval '1 second' WHERE id = :i", i=p.id)
    assert command(run, gid2, provider=p.entityid)[0] == 1


def test_the_r93_check_reads_the_checked_entries(pool, record):
    """R93 (3): turning on or changing a provider needs its values listed in the setup record OR a checked entry."""
    with pool.tx(readonly=True) as tx:
        merged = SR.with_entries(tx, record)
    assert SR.mfa_state(record, LATER) == "not_listed"
    assert SR.mfa_state(merged, LATER) == "listed"
    assert SR.with_entries(None, None) is None


def test_no_route_application_or_host_can_add_an_entry():
    """Only the command calls the module that adds an entry: no route module imports it."""
    root = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "oap")
    found = []
    for folder, _dirs, names in os.walk(root):
        for n in names:
            if n.endswith(".py"):
                text = open(os.path.join(folder, n), encoding="utf-8").read()
                if "provider_mfa_entries" in text and "INSERT" in text:
                    found.append(os.path.relpath(os.path.join(folder, n), root))
                if re.search(r"import provider_mfa|provider_mfa import", text) and \
                        n not in ("provider_mfa.py", "cli.py", "grants.py"):
                    found.append("imports: " + os.path.relpath(os.path.join(folder, n), root))
    assert found == [os.path.join("auth", "provider_mfa.py")], found
