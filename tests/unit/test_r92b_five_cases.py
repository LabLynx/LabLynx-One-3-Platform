# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R92 (4): each of the five lockout cases of the Administrator's Guide, walked on its own with made-up accounts, as the
guide's steps say: a grant asked for by a named requester, approved by a different named approver with a code that went to
their contact on file, a key made for the active administrator the grant names, used on the grant's routes only, the grant
ended, the key refused and its file deleted, and every step in the audit log under the grant. test_r92_procedure.py walks
the grant-and-key steps by themselves; each walk here also does what its case adds. Codes go to a stand-in, never to a mail
server. Touches no live system.

  (a) the identity provider is down or its settings are wrong: replace it   (b) the provider's identifier for an
  administrator changed: clear only that account's binding   (c) an administrator's address is wrong: correct it
  (d) the administrators left but one account is active: give a replacement the right, then remove the leavers' right
  (e) no active administrator: the platform prevents it; if it happens the procedure stops and promises nothing.
The write lock's own variants of (a) and (b) are tested with the lock (test_write_lock.py, test_r115_*)."""
import datetime as dt
import hashlib
import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import cli  # noqa: E402
from oap.auth import binding as B  # noqa: E402
from oap.auth.saml import Login  # noqa: E402
from test_access_grants import _approved_grant, _mint, mailbox, run  # noqa: E402,F401

CERT = "MIIBcertificateForR92CaseA=="        # base64 text standing in for a certificate's DER
OLD, NEW = "https://idp.old.example/r92", "https://idp.new.example/r92"
MFA = "http://schemas.example/mfa"
GUIDE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "docs", "admin-guide.md")


@pytest.fixture(scope="module", autouse=True)
def _setup_record_checked_elsewhere():
    from oap.people import handover
    mp = pytest.MonkeyPatch()
    mp.setattr(handover, "start_check", lambda cfg: None)
    yield
    mp.undo()


@pytest.fixture(scope="module")
def record(cfg, world, tmp_path_factory):
    """The setup record the cases run under: its requester, two approvers each with their own contact, and the new
    provider's multi-factor values already listed."""
    rec = {"installation": "r92-cases",
           "access": {"requesters": [{"name": "Alice Test", "email": "alice@example.com", "contact": "+1 555 0100"}],
                      "approvers": [{"name": "Bob Test", "email": "bob@example.com",
                                     "code_to": {"method": "mail", "address": "bob-codes@example.com"}},
                                    {"name": "Bea Test", "email": "bea@example.com",
                                     "code_to": {"method": "mail", "address": "bea-codes@example.com"}}]},
           "providers": [{"entityid": NEW, "mfa_values": [{"value": MFA, "meaning": "more than one factor"}],
                          "mfa_confirmation": "provider letter ref"}]}
    path = tmp_path_factory.mktemp("setup") / "setup-record.json"
    path.write_text(json.dumps(rec))
    cfg.extra["OAP_SETUP_RECORD_FILE"] = str(path)
    yield rec
    cfg.extra.pop("OAP_SETUP_RECORD_FILE", None)


def _fp(x):
    """The platform's one fingerprint form (work list D.4601): the SHA-256 of the certificate's DER."""
    import base64
    return hashlib.sha256(base64.b64decode("".join(x.split()))).hexdigest()


def _new_user(pool, email, admin=False, team=None):
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                     "VALUES (:e, 'Case', 'Person', true, :a) RETURNING id", e=email, a=admin)
        if team is not None:
            tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=team)
    return uid


def _routes(*pairs):
    return tuple(pairs)


def _begin(run, world, mailbox, tmp_path, routes):
    """Steps 2 and 3 of the guide: ask, approve with the code, make the key. Returns (grant, headers, key file, key)."""
    gid = _approved_grant(run, world, mailbox, routes)
    rc, out, kf = _mint(run, gid, tmp_path)
    assert rc == 0, out
    key = kf.read_text().strip()
    assert key not in out and oct(os.stat(kf).st_mode & 0o777) == "0o600"
    return gid, {"Authorization": key}, kf, key


def _end(run, client, world, pool, gid, headers, kf, key):
    """Steps 5 and 6, and the record: the grant ends, the key is refused, the file is deleted, every step is in the audit
    log under the grant, and no key text is."""
    assert run(["grant-end", "--grant", str(gid), "--operator", "Olive Operator"])[0] == 0
    assert client.get("/api/v2/users/%d" % world.users["alice"], headers=headers).status_code == 401
    os.remove(kf)
    assert not kf.exists()
    with pool.tx(readonly=True) as tx:
        cats = [r["category"] for r in tx.all("SELECT category FROM oap.audit_events WHERE new_value = :g AND category LIKE "
                                              "'access_grant.%' ORDER BY id", g=str(gid))]
        dump = json.dumps([dict(r) for r in tx.all("SELECT detail, old_value, new_value FROM oap.audit_events WHERE category "
                                                  "LIKE 'access_grant.%' OR category LIKE 'idp.%' OR category LIKE 'user.%'")],
                          default=str)
    for c in ("access_grant.request", "access_grant.code_sent", "access_grant.approve", "access_grant.key",
              "access_grant.use", "access_grant.end"):
        assert c in cats, (c, cats)
    assert key not in dump


def _guide(case):
    text = open(GUIDE, encoding="utf-8").read()
    i = text.index("**The cases.**")
    return re.sub(r"\s+", " ", text[i:text.index("## The installation write lock")].lower())


# ------------------------------------------------------------------------------------------ (a) the provider is down
def test_case_a_a_failed_provider_is_replaced_by_a_checked_one_named_for_first_sign_ins_then_the_old_one_is_turned_off(
        run, client, world, record, mailbox, tmp_path, pool):
    assert "replace a provider" in _guide("a") and "turn the old one off" in _guide("a")
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = ANY(:n)", n=sorted(B.NAMES))
        tx.run("DELETE FROM oap.user_identities")
        tx.run("DELETE FROM oap.idps")
        old = tx.val("INSERT INTO oap.idps (name, entityid, enabled, email_attr) VALUES ('Old, down', :e, true, 'mail') "
                     "RETURNING id", e=OLD)
        B.settle(tx, B.audit.Actor(kind="system"))
    gid, h, kf, key = _begin(run, world, mailbox, tmp_path, (("POST", "/api/v2/idps"), ("PATCH", "/api/v2/idps/{id}"),
                                                             ("GET", "/api/v2/idps/{id}"), ("GET", "/api/v2/users/{id}")))
    check = {"way": "fingerprint", "confirmed_by": "checker@example.com", "fingerprint": _fp(CERT),
             "confirmed_at": dt.datetime.now(dt.timezone.utc).isoformat()}
    body = {"name": "New provider", "entityid": NEW, "email_attr": "mail", "enabled": 1, "certs": [CERT],
            "endpoints": [{"location": "https://idp.example.invalid/sso", "binding": 0}]}
    # the new provider without the check in the same request is refused; with it, it is turned on
    assert client.post("/api/v2/idps", json=body, headers=h).status_code in (400, 403)
    r = client.post("/api/v2/idps", json=dict(body, check=check), headers=h)
    assert r.status_code == 201, r.text
    new = int(r.headers["location"].rsplit("/", 1)[1])
    assert client.patch("/api/v2/idps/%d" % new, json={"first_sign_in": 1}, headers=h).status_code == 200
    assert client.patch("/api/v2/idps/%d" % old, json={"enabled": 0}, headers=h).status_code == 200
    with pool.tx(readonly=True) as tx:
        assert [r["entityid"] for r in tx.all("SELECT entityid FROM oap.idps WHERE enabled")] == [NEW]
        assert B.first_provider(tx) == new
        assert tx.val("SELECT detail->>'confirmed_by' FROM oap.audit_events WHERE category = 'idp.check' "
                      "ORDER BY id DESC LIMIT 1") == "checker@example.com"
    assert client.get("/api/v2/users", headers=h).status_code == 403          # not one of the grant's routes
    _end(run, client, world, pool, gid, h, kf, key)


# ----------------------------------------------------------------------------- (b) the provider's identifier changed
def _login(idp, email, ident):
    return Login(idp_id=idp, entity_id="x", assertion_id="a", name_id=ident, name_id_format="t", session_index="s",
                 email=email, attributes={"uid": [ident]}, expires=dt.datetime.now(dt.timezone.utc), in_response_to=None)


def test_case_b_only_the_one_accounts_binding_is_cleared_and_binding_stays_on_for_everyone(run, world, record, pool,
                                                                                         capsys):
    low = _guide("b")
    assert "clear only that account's binding" in low and "don't turn binding off for everyone" in low
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = ANY(:n)", n=sorted(B.NAMES))
        tx.run("DELETE FROM oap.user_identities")
        tx.run("DELETE FROM oap.idps")
        idp = tx.val("INSERT INTO oap.idps (name, entityid, enabled, email_attr) VALUES ('Bound', :e, true, 'mail') RETURNING id",
                     e=NEW)
        B.set_attribute(tx, "uid", world.users["sys"])
    with pool.tx() as tx:                     # the identifiers are seen after the attribute was named, so they count
        tx.run("INSERT INTO oap.user_identities (user_id, idp_id, name_id, email_at_idp) VALUES (:u, :i, 'sys-1', 'sys@example.com'), "
               "(:a, :i, 'alice-1', 'alice@example.com'), (:b, :i, 'bob-1', 'bob@example.com')",
               u=world.users["sys"], a=world.users["alice"], b=world.users["bob"], i=idp)
        B._put(tx, B.ON, "1")
    with pool.tx() as tx:                     # the provider changed alice's identifier: she is refused
        with pytest.raises(B.Refused):
            B.admit(tx, _login(idp, "alice@example.com", "alice-2"))
    rc, out = run(["sign-in-binding", "clear", "--by", "sys@example.com", "--user", "alice@example.com"])
    assert rc == 0 and json.loads(out) == {"cleared": ["alice-1"]}
    with pool.tx(readonly=True) as tx:
        assert B.is_on(tx)                                              # binding is still on for everyone
        held = {r["name_id"] for r in tx.all("SELECT name_id FROM oap.user_identities")}
        cleared = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'auth.bind_cleared'")
    assert held == {"sys-1", "bob-1"} and cleared >= 1                   # only alice's was cleared, and it is audited
    with pool.tx() as tx:                     # she signs in with the new identifier and binds to it
        assert B.admit(tx, _login(idp, "alice@example.com", "alice-2")) == world.users["alice"]
        with pytest.raises(B.Refused):        # bob is still bound to his own
            B.admit(tx, _login(idp, "bob@example.com", "bob-2"))
    assert run(["sign-in-binding", "clear", "--by", "sys@example.com"])[0] == 1       # the account must be named


# ------------------------------------------------------------------------------------------------ (c) wrong address
def test_case_c_an_active_administrators_address_is_corrected_by_a_key_under_a_grant(run, client, world, record, mailbox,
                                                                                    tmp_path, pool):
    assert "correct it with a key under a grant that names that account" in _guide("c")
    typo = _new_user(pool, "carol.typo@example.com", admin=True, team=world.teams["A"])
    gid, h, kf, key = _begin(run, world, mailbox, tmp_path, (("PATCH", "/api/v2/users/{id}"), ("GET", "/api/v2/users/{id}")))
    assert client.get("/api/v2/users", headers=h).status_code == 403
    r = client.patch("/api/v2/users/%d" % typo, json={"email": "carol@example.com"}, headers=h)
    assert r.status_code == 200, r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT email FROM oap.users WHERE id = :u", u=typo) == "carol@example.com"
        assert tx.val("SELECT is_sysadmin FROM oap.users WHERE id = :u", u=typo) is True        # nothing else changed
    _end(run, client, world, pool, gid, h, kf, key)
    assert client.patch("/api/v2/users/%d" % typo, json={"email": "again@example.com"}, headers=h).status_code == 401


# --------------------------------------------------------------------------------- (d) the administrators have left
def test_case_d_a_replacement_is_given_the_right_signs_in_then_the_leavers_right_is_removed(run, client, world, record,
                                                                                           mailbox, tmp_path, pool):
    low = _guide("d")
    assert "give a replacement" in low and "remove the right from the people who left" in low
    leaver = _new_user(pool, "leaver@example.com", admin=True, team=world.teams["A"])
    replacement = _new_user(pool, "replacement@example.com", team=world.teams["A"])
    gid, h, kf, key = _begin(run, world, mailbox, tmp_path, (("PATCH", "/api/v2/users/{id}"), ("GET", "/api/v2/users/{id}")))
    assert client.patch("/api/v2/users/%d" % replacement, json={"is_sysadmin": 1}, headers=h).status_code == 200
    with pool.tx() as tx:                       # the replacement signs in
        idp = tx.val("SELECT id FROM oap.idps ORDER BY id LIMIT 1") or tx.val(
            "INSERT INTO oap.idps (name, entityid, enabled, email_attr) VALUES ('P', :e, true, 'mail') RETURNING id", e=NEW)
        tx.run("INSERT INTO oap.user_identities (user_id, idp_id, name_id, email_at_idp) VALUES (:u, :i, 'repl-1', "
               "'replacement@example.com')", u=replacement, i=idp)
    assert client.patch("/api/v2/users/%d" % leaver, json={"is_sysadmin": 0}, headers=h).status_code == 200
    with pool.tx(readonly=True) as tx:
        admins = {r["email"] for r in tx.all("SELECT email FROM oap.users WHERE is_sysadmin AND archived_at IS NULL "
                                             "AND deleted_at IS NULL")}
    assert "replacement@example.com" in admins and "leaver@example.com" not in admins and "sys@example.com" in admins
    _end(run, client, world, pool, gid, h, kf, key)


# ------------------------------------------------------------------------------ (e) no active site administrator
def test_case_e_the_platform_prevents_it_and_when_it_happens_the_procedure_stops_and_promises_nothing(run, client, world,
                                                                                                    record, mailbox,
                                                                                                    tmp_path, pool):
    low = _guide("e")
    assert "report it as a product fault" in low and "no tested way to fix this case" in low
    assert "doesn't promise a fix" in low and "no steps to change the database" in low
    from oap import start
    with pool.tx() as tx:                       # leave exactly one active administrator
        tx.run("UPDATE oap.users SET is_sysadmin = false WHERE is_sysadmin AND id <> :u", u=world.users["sys"])
        tx.run("UPDATE oap.users SET valid_until = NULL, archived_at = NULL, deleted_at = NULL, validated = true WHERE id = :u",
               u=world.users["sys"])
    sysid = world.users["sys"]
    for body in ({"is_sysadmin": 0}, {"validated": 0}, {"valid_until": "2999-01-01"}):
        r = client.patch("/api/v2/users/%d" % sysid, json=body, headers=world.h("sys"))
        assert r.status_code >= 400, (body, r.status_code)
    assert client.delete("/api/v2/users/%d" % sysid, headers=world.h("sys")).status_code >= 400
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT is_sysadmin AND validated AND valid_until IS NULL AND archived_at IS NULL AND deleted_at IS NULL "
                      "FROM oap.users WHERE id = :u", u=sysid) is True              # every refusal changed nothing
    start.administrator_check(pool)             # one is active: a start goes on
    gid = _approved_grant(run, world, mailbox)
    with pool.tx() as tx:                       # the product fault: nobody is active (made here only to walk the case)
        tx.run("UPDATE oap.users SET archived_at = now() WHERE id = :u", u=sysid)
    with pytest.raises(start.NoAdministrator) as ex:
        start.administrator_check(pool)
    assert "no active site administrator" in str(ex.value)
    rc, out, kf = _mint(run, gid, tmp_path)           # no key is made for an administrator who isn't active: no fix here
    assert rc == 1 and not kf.exists()
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET archived_at = NULL WHERE id = :u", u=sysid)
    start.administrator_check(pool)
