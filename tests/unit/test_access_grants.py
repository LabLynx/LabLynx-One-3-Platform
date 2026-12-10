# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Access grants (#103 R114, R92 (3), (5), R97 (2)): one record per grant, with who asked, who approved (never the same
person) and the proof, the reason, the exact access and an end time; the routes and commands of R114 (8); a key made
only under an approved grant in force, working only on its routes until its end; every use, refusal and end in the
audit log. Codes go to a stand-in, never to a mail server. Runs against this file's own scratch database; touches no
live system."""
import datetime as dt
import json
import os
import re
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap import cli  # noqa: E402
from oap.auth import apikeys, grants, sessions  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def _setup_record_checked_elsewhere():
    """This file tests another requirement with a short setup record; the record's completeness and the start-up
    refusal are tested in test_r93_handover.py (#103 R93 (2), (5))."""
    from oap.people import handover
    mp = pytest.MonkeyPatch()
    mp.setattr(handover, "start_check", lambda cfg: None)
    yield
    mp.undo()

UTC = dt.timezone.utc


@pytest.fixture(scope="module")
def record(cfg, world, tmp_path_factory):
    rec = {"installation": "grants-test",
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


@pytest.fixture
def mailbox(monkeypatch):
    sent = []

    def deliver(cfg, tx, method, address, subject, text):
        if address.startswith("fail"):
            raise OSError("the mail server could not be reached")
        sent.append({"method": method, "to": address, "text": text})
    monkeypatch.setattr(grants, "DELIVER", deliver)
    return sent


def _code(mailbox, to):
    return re.search(r"\b(\d{%d})\b" % grants.CODE_DIGITS, [m for m in mailbox if m["to"] == to][-1]["text"]).group(1)


def _session(client, pool, cfg, world, who, team):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users[who], world.teams[team])
    token = client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).json()["csrf_token"]
    return {"cookies": {sessions.COOKIE: cookie}, "headers": {"X-CSRF-Token": token, "Origin": "http://testserver"}}


def _post(client, s, path, body=None):
    return client.post(path, json=body, cookies=s["cookies"], headers=s["headers"])


def _ends(minutes=60):
    return (dt.datetime.now(UTC) + dt.timedelta(minutes=minutes)).isoformat()


def _access(world, routes=(("GET", "/api/v2/users/{id}"),)):
    return {"routes": [{"method": m, "path": p} for m, p in routes], "scope": {"site": True},
            "account": world.users["sys"]}


@pytest.fixture
def run(cfg, monkeypatch, capsys):
    """The oap command against this file's database; returns (exit code, what it printed)."""
    monkeypatch.setattr(cli, "_cfg", lambda args: cfg)

    def go(argv, code=None):
        monkeypatch.setattr(cli, "_read_code", lambda: code)
        rc = cli.main(argv)
        return rc, capsys.readouterr().out
    return go


def _cmd_request(run, world, routes=(("GET", "/api/v2/users/{id}"),), operator="Olive Operator", minutes=60):
    rc, out = run(["grant-request", "--requester", "alice@example.com", "--operator", operator,
                   "--identity-check", "called back on the number on file", "--reason", "no administrator can sign in",
                   "--access", json.dumps(_access(world, routes)), "--ends-at", _ends(minutes)])
    return rc, out


# ------------------------------------------------------------------------------------------------- the routes
def test_a_named_requester_asks_and_a_different_named_approver_approves(client, pool, cfg, world, record):
    alice = _session(client, pool, cfg, world, "alice", "A")
    r = _post(client, alice, "/api/v2/oap/access-grants", {"reason": "audit of team A", "access": {
        "routes": [{"method": "GET", "path": "/api/v2/users/{id}"}], "scope": {"team": world.teams["A"]}},
        "ends_at": _ends()})
    assert r.status_code == 201, r.text
    g = r.json()
    assert g["state"] == "requested" and g["requested_by"] == "alice@example.com" and g["approved_by"] is None
    # the requester can't approve their own request, even if they were named an approver too
    assert _post(client, alice, "/api/v2/oap/access-grants/%d/approval" % g["id"]).status_code == 403
    # someone not named as an approver can't approve
    admin = _session(client, pool, cfg, world, "admin", "A")
    assert _post(client, admin, "/api/v2/oap/access-grants/%d/approval" % g["id"]).status_code == 403
    bob = _session(client, pool, cfg, world, "bob", "A")
    a = _post(client, bob, "/api/v2/oap/access-grants/%d/approval" % g["id"])
    assert a.status_code == 200, a.text
    a = a.json()
    assert a["state"] == "in force" and a["approved_by"] == "bob@example.com"
    # the proof says only what is on record about the sign-in, never "multi-factor" (D.4714): this session was made
    # without a provider, so no class is on record
    assert a["approval"]["approver"] == "Bob Test" and a["approval"]["authn_class"] is None
    assert "not on record" in a["approval"]["how"] and "multi-factor" not in a["approval"]["how"]
    # once approved, it is not approved again
    assert _post(client, bob, "/api/v2/oap/access-grants/%d/approval" % g["id"]).status_code == 409


def test_the_grant_routes_work_on_a_read_only_installation_and_other_writes_do_not(client, pool, cfg, world, record):
    """#103 R44, R114 (8): with read_only on, a named requester asks, a named approver approves and a site administrator
    ends a grant, none of them write_exempt; every other write is still refused with R44's message."""
    with pool.tx() as tx:
        assert not tx.val("SELECT bool_or(write_exempt) FROM oap.users WHERE id = ANY(:u)",
                          u=[world.users[w] for w in ("alice", "bob", "sys")])
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        alice = _session(client, pool, cfg, world, "alice", "A")
        r = _post(client, alice, "/api/v2/oap/access-grants", {"reason": "read-only audit", "access": {
            "routes": [{"method": "GET", "path": "/api/v2/users/{id}"}], "scope": {"team": world.teams["A"]}},
            "ends_at": _ends()})
        assert r.status_code == 201, r.text
        gid = r.json()["id"]
        bob = _session(client, pool, cfg, world, "bob", "A")
        a = _post(client, bob, "/api/v2/oap/access-grants/%d/approval" % gid)
        assert a.status_code == 200 and a.json()["state"] == "in force", a.text
        e = client.post("/api/v2/oap/access-grants/%d/end" % gid, headers=world.h("sys"))
        assert e.status_code == 200 and e.json()["state"] == "ended", e.text
        refused = _post(client, alice, "/api/v2/todolist", {"content": "x"})
        assert refused.status_code == 403 and refused.json()["message"] == "This is a read-only preview of LabLynx.One 3.x."
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


def test_only_a_named_requester_in_their_own_session_can_ask(client, pool, cfg, world, record):
    body = {"reason": "x", "access": {"routes": [{"method": "GET", "path": "/api/v2/users/{id}"}],
                                      "scope": {"site": True}}, "ends_at": _ends()}
    bob = _session(client, pool, cfg, world, "bob", "A")
    assert _post(client, bob, "/api/v2/oap/access-grants", body).status_code == 403
    # a key, even the requester's own, is not a signed-in session
    assert client.post("/api/v2/oap/access-grants", json=body, headers=world.h("alice")).status_code == 403


def test_there_is_no_open_ended_grant_and_the_access_is_exact(client, pool, cfg, world, record):
    alice = _session(client, pool, cfg, world, "alice", "A")
    base = {"reason": "x", "access": {"routes": [{"method": "GET", "path": "/api/v2/users/{id}"}],
                                      "scope": {"site": True}}}
    assert _post(client, alice, "/api/v2/oap/access-grants", base).status_code == 400           # no end time
    past = dict(base, ends_at=(dt.datetime.now(UTC) - dt.timedelta(minutes=1)).isoformat())
    assert _post(client, alice, "/api/v2/oap/access-grants", past).status_code == 400
    naive = dict(base, ends_at="2099-01-01T00:00:00")
    assert _post(client, alice, "/api/v2/oap/access-grants", naive).status_code == 400
    unserved = dict(base, ends_at=_ends(), access={"routes": [{"method": "GET", "path": "/api/v2/nothing/here/{id}"}],
                                                   "scope": {"site": True}})
    assert _post(client, alice, "/api/v2/oap/access-grants", unserved).status_code == 400
    noscope = dict(base, ends_at=_ends(), access={"routes": [{"method": "GET", "path": "/api/v2/users/{id}"}]})
    assert _post(client, alice, "/api/v2/oap/access-grants", noscope).status_code == 400


def test_site_administrators_read_every_grant_and_others_cannot(client, pool, cfg, world, record):
    lst = client.get("/api/v2/oap/access-grants", headers=world.h("sys"))
    assert lst.status_code == 200 and len(lst.json()) >= 1
    one = client.get("/api/v2/oap/access-grants/%d" % lst.json()[0]["id"], headers=world.h("sys"))
    assert one.status_code == 200 and "uses" in one.json()
    for who in ("alice", "admin", "bob"):
        assert client.get("/api/v2/oap/access-grants", headers=world.h(who)).status_code == 403
    assert client.get("/api/v2/oap/access-grants/99999999999", headers=world.h("sys")).status_code == 404


def test_a_grant_without_a_setup_record_naming_the_people_is_refused(client, pool, cfg, world, record):
    saved = cfg.extra.pop("OAP_SETUP_RECORD_FILE")
    try:
        alice = _session(client, pool, cfg, world, "alice", "A")
        r = _post(client, alice, "/api/v2/oap/access-grants", {"reason": "x", "ends_at": _ends(), "access": {
            "routes": [{"method": "GET", "path": "/api/v2/users/{id}"}], "scope": {"site": True}}})
        assert r.status_code == 503
    finally:
        cfg.extra["OAP_SETUP_RECORD_FILE"] = saved
    with pytest.raises(Exception):
        grants.people({"access": {"requesters": [{"email": "a@x.org"}], "approvers": [
            {"email": "b@x.org", "code_to": {"method": "mail", "address": "same@x.org"}},
            {"email": "c@x.org", "code_to": {"method": "mail", "address": "same@x.org"}}]}})   # one way for two
    with pytest.raises(Exception):
        grants.people({"access": {"requesters": [{"email": "b@x.org"}], "approvers": [
            {"email": "b@x.org", "code_to": {"method": "mail", "address": "1@x.org"}},
            {"email": "c@x.org", "code_to": {"method": "mail", "address": "2@x.org"}}]}})     # both roles


# ----------------------------------------------------------------------------------------------- the commands
def test_in_a_lockout_the_command_sends_codes_to_the_contacts_on_file_and_never_shows_them(run, world, record,
                                                                                            mailbox):
    rc, out = _cmd_request(run, world)
    assert rc == 0, out
    res = json.loads(out)
    assert sorted(c["sent_to"] for c in res["codes"]) == ["bea-codes@example.com", "bob-codes@example.com"]
    assert all(c["delivered"] for c in res["codes"])
    for m in mailbox:
        code = re.search(r"\b(\d{8})\b", m["text"]).group(1)
        assert code not in out                                   # the operator never sees a code


def test_the_command_approval_needs_the_code_and_records_the_proof(run, world, record, mailbox, pool):
    rc, out = _cmd_request(run, world)
    gid = json.loads(out)["grant"]
    assert run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", "Olive Operator"],
               code="")[0] == 1                                                      # no code
    assert run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", "Olive Operator"],
               code="00000000")[0] == 1                                              # a wrong code
    bea_code = _code(mailbox, "bea-codes@example.com")
    assert run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", "Olive Operator"],
               code=bea_code)[0] == 1                                                # another approver's code
    bob_code = _code(mailbox, "bob-codes@example.com")
    # the operator can't approve as the approver
    assert run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", "Bob Test"],
               code=bob_code)[0] == 1
    rc, out = run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator",
                   "Olive Operator"], code=bob_code)
    assert rc == 0, out
    g = json.loads(out)
    p = g["approval"]
    assert g["state"] == "in force" and g["approved_by"] == "bob@example.com"
    assert p["approver"] == "Bob Test" and p["code_sent_to"] == "bob-codes@example.com" and p["matched"] is True
    assert p["operator"] == "Olive Operator" and p["code_sent_at"] <= p["code_came_back_at"]
    assert "not that the named approver entered it" in p["cannot_prove"]
    assert bob_code not in out
    # the code works once
    assert run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", "Olive Operator"],
               code=bob_code)[0] == 1
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'access_grant.approve' "
                      "AND new_value = :g", g=str(gid)) == 1


def test_a_code_is_for_one_grant_only_and_expires_after_24_hours(run, world, record, mailbox, pool):
    g1 = json.loads(_cmd_request(run, world)[1])["grant"]
    c1 = _code(mailbox, "bob-codes@example.com")
    g2 = json.loads(_cmd_request(run, world)[1])["grant"]
    assert run(["grant-approve", "--grant", str(g2), "--approver", "bob@example.com", "--operator", "O"],
               code=c1)[0] == 1
    with pool.tx() as tx:
        # sent 25 hours ago: it expired 24 hours after it was sent
        tx.run("UPDATE oap.access_grant_codes SET sent_at = sent_at - interval '25 hours', "
               "expires_at = sent_at - interval '1 hour' WHERE grant_id = :g", g=g1)
        assert tx.val("SELECT bool_and(expires_at < clock_timestamp()) FROM oap.access_grant_codes WHERE grant_id = :g",
                      g=g1)
    assert run(["grant-approve", "--grant", str(g1), "--approver", "bob@example.com", "--operator", "O"],
               code=c1)[0] == 1
    with pool.tx() as tx:
        assert tx.val("SELECT approved_at FROM oap.access_grants WHERE id = :g", g=g1) is None


def test_five_wrong_codes_end_a_code_and_a_resend_goes_only_to_the_contact_on_file(run, world, record, mailbox):
    gid = json.loads(_cmd_request(run, world)[1])["grant"]
    good = _code(mailbox, "bob-codes@example.com")
    for _ in range(grants.CODE_TRIES):
        assert run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", "O"],
                   code="12345678" if good != "12345678" else "87654321")[0] == 1
    assert run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", "O"],
               code=good)[0] == 1
    rc, out = run(["grant-resend", "--grant", str(gid), "--approver", "bob@example.com"])
    assert rc == 0 and json.loads(out)["codes"][0]["sent_to"] == "bob-codes@example.com"
    assert run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", "O"],
               code=_code(mailbox, "bob-codes@example.com"))[0] == 0


def test_a_failed_delivery_is_shown_and_recorded(run, world, record, mailbox, cfg, tmp_path, pool):
    rec = json.loads(open(cfg.extra["OAP_SETUP_RECORD_FILE"]).read())
    rec["access"]["approvers"][1]["code_to"]["address"] = "fail@example.com"
    p = tmp_path / "rec.json"
    p.write_text(json.dumps(rec))
    saved, cfg.extra["OAP_SETUP_RECORD_FILE"] = cfg.extra["OAP_SETUP_RECORD_FILE"], str(p)
    try:
        rc, out = _cmd_request(run, world)
    finally:
        cfg.extra["OAP_SETUP_RECORD_FILE"] = saved
    res = json.loads(out)
    failed = [c for c in res["codes"] if not c["delivered"]]
    assert rc == 0 and len(failed) == 1 and "could not be reached" in failed[0]["error"]
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'access_grant.code_sent' AND new_value = :g "
                      "AND detail->>'delivered' = 'false'", g=str(res["grant"])) == 1


def test_the_setup_test_code_reaches_the_approver_and_makes_no_grant(run, world, record, mailbox, pool):
    with pool.tx() as tx:
        before = tx.val("SELECT count(*) FROM oap.access_grants")
    rc, out = run(["grant-test-code", "--approver", "bea@example.com"])
    assert rc == 0 and json.loads(out)["delivered"]
    code = _code(mailbox, "bea-codes@example.com")
    assert code not in out
    rc, out = run(["grant-test-code", "--approver", "bea@example.com", "--enter"], code=code)
    assert rc == 0 and json.loads(out)["matched"] is True
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.access_grants") == before


# ------------------------------------------------------------------------------------------------------ the key
def _approved_grant(run, world, mailbox, routes=(("GET", "/api/v2/users/{id}"),), minutes=60):
    gid = json.loads(_cmd_request(run, world, routes, minutes=minutes)[1])["grant"]
    assert run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", "Olive Operator"],
               code=_code(mailbox, "bob-codes@example.com"))[0] == 0
    return gid


def _mint(run, gid, tmp_path, email="sys@example.com"):
    kf = tmp_path / ("key-%d" % gid)
    rc, out = run(["mint-key", "--grant", str(gid), "--expect-email", email, "--key-file", str(kf)])
    return rc, out, kf


def test_a_key_is_made_only_under_an_approved_grant_and_works_only_on_its_routes(run, world, record, mailbox, client,
                                                                                tmp_path, pool):
    gid = json.loads(_cmd_request(run, world)[1])["grant"]
    assert _mint(run, gid, tmp_path)[0] == 1                                          # not approved yet
    gid = _approved_grant(run, world, mailbox)
    assert _mint(run, gid, tmp_path, "alice@example.com")[0] == 1                    # not the account named
    rc, out, kf = _mint(run, gid, tmp_path)
    assert rc == 0, out
    assert oct(os.stat(kf).st_mode & 0o777) == "0o600"
    key = kf.read_text().strip()
    assert key not in out
    assert _mint(run, gid, tmp_path)[0] == 1                                          # one key per grant
    h = {"Authorization": key}
    assert client.get("/api/v2/users/%d" % world.users["alice"], headers=h).status_code == 200
    assert client.get("/api/v2/users", headers=h).status_code == 403                 # not one of its routes
    assert client.get("/api/v2/oap/access-grants", headers=h).status_code == 403
    with pool.tx() as tx:
        cats = [r["category"] for r in tx.all("SELECT category FROM oap.audit_events WHERE new_value = :g AND "
                                              "category IN ('access_grant.use', 'access_grant.refused') ORDER BY id",
                                              g=str(gid))]
        expires = tx.val("SELECT k.expires_at = g.ends_at FROM oap.api_keys k JOIN oap.access_grants g "
                         "ON g.api_key_id = k.id WHERE g.id = :g", g=gid)
    assert cats == ["access_grant.use", "access_grant.refused", "access_grant.refused"] and expires
    uses = client.get("/api/v2/oap/access-grants/%d" % gid, headers=world.h("sys")).json()["uses"]
    assert [u["status"] for u in uses] == ["used", "refused", "refused"]


def test_the_grant_ends_at_its_end_time_with_nothing_swept(run, world, record, mailbox, client, tmp_path, pool):
    gid = _approved_grant(run, world, mailbox, minutes=0.1)                    # ends six seconds after it is asked
    key = _mint(run, gid, tmp_path)[2].read_text().strip()
    h = {"Authorization": key}
    assert client.get("/api/v2/users/%d" % world.users["alice"], headers=h).status_code == 200
    with pool.tx() as tx:
        wait = tx.val("SELECT EXTRACT(EPOCH FROM ends_at - clock_timestamp()) FROM oap.access_grants WHERE id = :g", g=gid)
    time.sleep(max(float(wait), 0) + 0.2)                     # nothing is done to the grant or the key meanwhile
    assert client.get("/api/v2/users/%d" % world.users["alice"], headers=h).status_code == 401
    assert client.get("/api/v2/oap/access-grants/%d" % gid, headers=world.h("sys")).json()["state"] == "ended"
    with pool.tx() as tx:
        assert grants.record_ends(tx) >= 1
        assert tx.val("SELECT ended_by FROM oap.access_grants WHERE id = :g", g=gid) == "end time"
        assert tx.val("SELECT revoked_at IS NOT NULL FROM oap.api_keys k JOIN oap.access_grants g ON g.api_key_id = k.id "
                      "WHERE g.id = :g", g=gid)
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'access_grant.end' AND new_value = :g",
                      g=str(gid)) == 1


def test_ending_early_needs_no_approval_and_ends_the_key(run, world, record, mailbox, client, tmp_path, pool):
    gid = _approved_grant(run, world, mailbox)
    key = _mint(run, gid, tmp_path)[2].read_text().strip()
    h = {"Authorization": key}
    assert client.get("/api/v2/users/%d" % world.users["alice"], headers=h).status_code == 200
    assert client.post("/api/v2/oap/access-grants/%d/end" % gid, headers=world.h("alice")).status_code == 403
    r = client.post("/api/v2/oap/access-grants/%d/end" % gid, headers=world.h("sys"))
    assert r.status_code == 200 and r.json()["state"] == "ended" and r.json()["ended_by"] == "sys@example.com"
    assert client.get("/api/v2/users/%d" % world.users["alice"], headers=h).status_code == 401
    gid2 = _approved_grant(run, world, mailbox)
    key2 = _mint(run, gid2, tmp_path)[2].read_text().strip()
    rc, out = run(["grant-end", "--grant", str(gid2), "--operator", "Olive Operator"])
    assert rc == 0 and json.loads(out)["ended_by"] == "operator: Olive Operator"
    assert client.get("/api/v2/users/%d" % world.users["alice"], headers={"Authorization": key2}).status_code == 401


def test_grant_list_on_the_server_is_read_only_and_never_shows_a_key(run, world, record, mailbox, tmp_path):
    gid = _approved_grant(run, world, mailbox)
    key = _mint(run, gid, tmp_path)[2].read_text().strip()
    rc, out = run(["grant-list"])
    assert rc == 0 and key not in out and any(g["id"] == gid for g in json.loads(out))
    rc, out = run(["grant-list", "--grant", str(gid)])
    assert rc == 0 and key not in out and json.loads(out)["api_key_id"]


def test_a_grant_never_changes_what_it_asked_for_and_is_never_removed(run, world, record, mailbox, pool):
    gid = json.loads(_cmd_request(run, world)[1])["grant"]
    for sql in ("UPDATE oap.access_grants SET reason = 'other' WHERE id = :g",
                "UPDATE oap.access_grants SET ends_at = ends_at + interval '1 day' WHERE id = :g",
                "DELETE FROM oap.access_grants WHERE id = :g"):
        with pytest.raises(Exception):
            with pool.tx() as tx:
                tx.run(sql, g=gid)
    with pytest.raises(Exception):
        with pool.tx() as tx:     # the approver is never the requester, whatever writes the row
            tx.run("UPDATE oap.access_grants SET approved_by = 'alice@example.com', approval = '{}', "
                   "approved_at = now() WHERE id = :g", g=gid)


def test_every_read_under_a_grant_is_recorded_as_r107_says_and_names_the_grant(run, world, record, mailbox, client,
                                                                               tmp_path, pool):
    """#103 R114 (4), R97 (3): a grant never skips R107. The read's access entry names the person or key, the records it
    showed and the grant, beside the grant's own use row."""
    made = client.post("/api/v2/experiments", json={"title": "Read under a grant"}, headers=world.h("sys"))
    eid = int(made.headers["location"].rsplit("/", 1)[1])
    gid = _approved_grant(run, world, mailbox, routes=(("GET", "/api/v2/{kind}/{id}"),))
    rc, out, kf = _mint(run, gid, tmp_path)
    assert rc == 0, out
    with pool.tx() as tx:
        top = tx.val("SELECT max(id) FROM oap.audit_events")
    assert client.get("/api/v2/experiments/%d" % eid, headers={"Authorization": kf.read_text().strip()}).status_code == 200
    with pool.tx() as tx:
        rows = tx.all("SELECT category, api_key_id, record_id, detail FROM oap.audit_events WHERE id > :t ORDER BY id", t=top)
    assert [r["category"] for r in rows] == ["access_grant.use", "read.access"]
    entry = rows[1]
    assert entry["detail"]["grant"] == gid and entry["record_id"] == eid and entry["api_key_id"] is not None
    assert entry["detail"]["records"] == [[1, eid]] and entry["detail"]["access"] == "view"


# --------------------------------------------- R114 (8) (b): a way the customer names, other than the installation's mail
OTHER = {"requesters": [{"name": "Alice Test", "email": "alice@example.com", "contact": "+1 555 0100"}],
         "approvers": [{"name": "Bob Test", "email": "bob@example.com",
                        "code_to": {"method": "other", "via": "the customer's chat service", "address": "@bob"}},
                       {"name": "Bea Test", "email": "bea@example.com",
                        "code_to": {"method": "mail", "address": "bea-codes@example.com"}}]}


def test_another_way_of_receiving_a_code_must_be_named_and_has_its_own_contact():
    from oap import errors
    ok = {"access": OTHER}
    assert [a["code_to"]["method"] for a in grants.people(ok)[1]] == ["other", "mail"]
    bad = json.loads(json.dumps(ok))
    del bad["access"]["approvers"][0]["code_to"]["via"]
    with pytest.raises(errors.OAPError):
        grants.people(bad)                                    # "other" without saying what it is
    bad = json.loads(json.dumps(ok))
    bad["access"]["approvers"][0]["code_to"]["method"] = "carrier-pigeon"
    with pytest.raises(errors.OAPError):
        grants.people(bad)


def test_a_test_code_goes_by_the_other_way_and_the_record_of_it_names_the_way(cfg, pool, monkeypatch):
    sent = []
    monkeypatch.setattr(grants, "DELIVER", lambda cfg, tx, method, address, subject, text, via=None: sent.append(
        {"method": method, "to": address, "via": via, "text": text}))
    rec = {"access": OTHER}
    with pool.tx() as tx:
        res = grants.test_code(tx, cfg, rec, "bob@example.com")
    assert res["delivered"] and res["method"] == "other" and res["sent_to"] == "@bob"
    assert sent[0]["via"] == "the customer's chat service" and sent[0]["method"] == "other"
    code = re.search(r"\b(\d{%d})\b" % grants.CODE_DIGITS, sent[0]["text"]).group(1)
    assert code not in json.dumps(res)
    with pool.tx() as tx:
        out = grants.test_code(tx, cfg, rec, "bob@example.com", code=code)
        row = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'access_grant.code_test' "
                     "AND detail->>'approver' = 'bob@example.com' ORDER BY id DESC LIMIT 1")
    assert out["matched"] is True and row["detail"]["method"] == "other" and row["detail"]["sent_to"] == "@bob"


def test_the_real_other_way_runs_the_customers_program_with_the_code_only_on_its_input(cfg, tmp_path):
    log = tmp_path / "log"
    prog = tmp_path / "send.sh"
    prog.write_text('#!/bin/sh\necho "args:$1|$2" > %s\ncat >> %s\nenv >> %s\n' % (log, log, log))
    prog.chmod(0o755)
    cfg.extra["OAP_GRANT_CODE_SENDER"] = str(prog)
    try:
        grants._deliver_other(cfg, "@bob", "chat", "subject", "your code is 12345678")
        seen = log.read_text()
        assert "args:chat|@bob" in seen and "your code is 12345678" in seen
        assert seen.count("12345678") == 1                   # not in an argument or the environment
        prog.write_text("#!/bin/sh\nexit 3\n")
        with pytest.raises(RuntimeError, match="stopped with code 3"):
            grants._deliver_other(cfg, "@bob", "chat", "s", "t")
    finally:
        cfg.extra.pop("OAP_GRANT_CODE_SENDER", None)
    with pytest.raises(RuntimeError, match="no program is set up"):
        grants._deliver_other(cfg, "@bob", "chat", "s", "t")      # nothing set up: a failed delivery, shown and recorded
