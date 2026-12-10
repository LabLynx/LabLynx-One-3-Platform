# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The one approved route for a later sealed record (#103 R115 (3), A123 (p); #111 R67 (1) (c), A72), every part of its
tests that needs no test-sealed package or record of this release.

A later 3 stack record or LabLynx OAP release record is handed in by one site administrator and its exact fingerprint
approved by a different one, each in their own signed-in session; the Host checks its seal, approval and fingerprint and
reports. Proved here, with the site locked and unlocked and with read_only on and off: the whole path works; the same
person doing both acts, someone who isn't a site administrator, every kind of key (a person's own, a site-scope key, a
grant's key, the Host's), an application acting for a person, an application session and a job are each refused and
change nothing; a wrong fingerprint is refused; the route takes these two records only; no customer record and no
package's permissions change; each act is audited with the fingerprint, the approver and the result.

What needs a test-sealed record of this release is left to step (1) of #114 R52 (4), as the specification says: the
Host's check of a real seal, and one complete update from #111 A78's test-only earlier build with the handed-in record."""
import base64
import hashlib
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from conftest import open_write_lock  # noqa: E402
from oap import errors  # noqa: E402
from oap.auth.principal import Principal  # noqa: E402
from oap.packages import sealed_records as SRec  # noqa: E402
from test_write_lock import _as, _catalog, _grant_key, _lock_now, _session, _served  # noqa: E402

BASE = "/api/v2/oap/sealed-records"
READ_ONLY = "This is a read-only preview of LabLynx.One 3.x."
LOCKED = "This installation is locked against changes."


def _record(n, kind="stack"):
    body = {"kind": "lablynx-one-3-stack-record" if kind == "stack" else "lablynx-oap-release-record",
            "version": "1.0.%d" % n, "note": "a test's made-up record, not sealed"}
    data = json.dumps(body, indent=1, sort_keys=True).encode("utf-8") + b"\n"
    seal = json.dumps({"format": 2, "note": "a made-up seal; LabLynx OAP keeps it, the Host checks it (D.4151)"}).encode()
    return ({"kind": kind, "record": base64.b64encode(data).decode("ascii"), "seal": base64.b64encode(seal).decode("ascii")},
            hashlib.sha256(data).hexdigest())


@pytest.fixture(scope="module")
def sys2(pool, world):
    """A second site administrator."""
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                     "VALUES ('sys2@example.com', 'Sys2', 'Test', true, true) RETURNING id")
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, false)", u=uid,
               t=world.teams["C"])
    world.users["sys2"] = uid
    return uid


@pytest.fixture(scope="module")
def host(client, world):
    r = client.post("/api/v2/oap/host/keys", json={"name": "the sealed records' Host"}, headers=world.h("sys"))
    assert r.status_code == 201, r.text
    return {"Authorization": r.json()["key"]}


@pytest.fixture
def read_only(pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        yield
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


def _customer_state(pool):
    """Every customer record, every package's approval and every application's permissions, as one fingerprint."""
    with pool.tx(readonly=True) as tx:
        parts = [[r["t"] for r in tx.all("SELECT x::text AS t FROM oap.%s x ORDER BY 1" % t)]
                 for t in ("records", "packages", "package_approvals", "app_permissions", "wanted", "key_limits")]
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def _whole_path(client, pool, cfg, world, sys2, host, n, expect_message=None):
    """Hand in, approve and check one record; returns the record's id after checking every answer."""
    a = _session(client, pool, cfg, world, "sys", "C")
    b = _session(client, pool, cfg, world, "sys2", "C")
    body, fp = _record(n)
    r = _as(client, a, "POST", BASE, body)
    assert r.status_code == 201, r.text
    got = r.json()
    assert got["fingerprint"] == fp and got["state"] == "handed_in" and got["kind"] == "stack"
    rid = got["id"]
    # the same person can't approve it
    r = _as(client, a, "POST", "%s/%d/approval" % (BASE, rid), {"fingerprint": fp})
    assert r.status_code == 403, r.text
    # a fingerprint that isn't exactly the record's approves nothing
    r = _as(client, b, "POST", "%s/%d/approval" % (BASE, rid), {"fingerprint": fp[:-1] + ("0" if fp[-1] != "0" else "1")})
    assert r.status_code == 422, r.text
    r = _as(client, b, "POST", "%s/%d/approval" % (BASE, rid), {"fingerprint": fp.upper()})
    assert r.status_code == 422, r.text
    # the Host can't report on a record nobody approved
    r = client.post("%s/%d/check" % (BASE, rid), headers=host, json={"fingerprint": fp, "result": "checked"})
    assert r.status_code == 409, r.text
    r = _as(client, b, "POST", "%s/%d/approval" % (BASE, rid), {"fingerprint": fp})
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "approved" and r.json()["approved_by"] == sys2
    r = _as(client, b, "POST", "%s/%d/approval" % (BASE, rid), {"fingerprint": fp})
    assert r.status_code == 409, r.text
    # the Host reads the bytes it checks, then reports; another fingerprint changes nothing
    r = client.get(BASE, headers=host)
    assert r.status_code == 200, r.text
    mine = next(x for x in r.json() if x["id"] == rid)
    assert hashlib.sha256(base64.b64decode(mine["record"])).hexdigest() == fp
    r = client.post("%s/%d/check" % (BASE, rid), headers=host, json={"fingerprint": "0" * 64, "result": "checked"})
    assert r.status_code == 422, r.text
    r = client.post("%s/%d/check" % (BASE, rid), headers=host, json={"fingerprint": fp, "result": "checked"})
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "accepted"
    r = client.post("%s/%d/check" % (BASE, rid), headers=host, json={"fingerprint": fp, "result": "refused",
                                                                     "reason": "late"})
    assert r.status_code == 409, r.text
    return rid, fp


# ----------------------------------------------------------------------------------------------- the whole path
@pytest.mark.parametrize("lock", ["unlocked", "locked"])
def test_one_site_administrator_hands_in_a_different_one_approves_and_the_host_checks(client, pool, cfg, world, sys2,
                                                                                         host, lock):
    before = _customer_state(pool)
    if lock == "locked":
        _lock_now(client, cfg)
    try:
        rid, fp = _whole_path(client, pool, cfg, world, sys2, host, 1 if lock == "unlocked" else 2)
    finally:
        open_write_lock(cfg)
    assert _customer_state(pool) == before          # no customer record and no package's permissions changed
    with pool.tx(readonly=True) as tx:
        cats = [r["category"] for r in tx.all("SELECT category FROM oap.audit_events WHERE category LIKE 'sealed_record.%' "
                                              "AND detail->>'fingerprint' = :f ORDER BY id", f=fp)]
        approved = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'sealed_record.approved' "
                          "AND detail->>'fingerprint' = :f", f=fp)["detail"]
        accepted = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'sealed_record.accepted' "
                          "AND detail->>'fingerprint' = :f", f=fp)["detail"]
    assert cats == ["sealed_record.handed_in", "sealed_record.approved", "sealed_record.accepted"]
    approved = approved if isinstance(approved, dict) else json.loads(approved)
    accepted = accepted if isinstance(accepted, dict) else json.loads(accepted)
    assert approved["approved_by"] == sys2 and approved["handed_in_by"] == world.users["sys"]
    assert accepted["result"] == "checked" and accepted["approved_by"] == sys2 and accepted["kind"] == "stack"


@pytest.mark.parametrize("lock", ["unlocked", "locked"])
def test_with_read_only_on_the_route_works_as_r44_says(client, pool, cfg, world, sys2, host, read_only, lock):
    before = _customer_state(pool)
    if lock == "locked":
        _lock_now(client, cfg)
    try:
        # read_only still refuses an ordinary change, so the setting is really on
        s = _session(client, pool, cfg, world, "sys", "C")
        r = _as(client, s, "POST", "/api/v2/oap/files-check")
        assert r.status_code == 403 and r.json()["message"] in (READ_ONLY, LOCKED), r.text
        _whole_path(client, pool, cfg, world, sys2, host, 3 if lock == "unlocked" else 4)
    finally:
        open_write_lock(cfg)
    assert _customer_state(pool) == before


def test_the_host_reports_a_refused_record_with_its_reason(client, pool, cfg, world, sys2, host):
    a = _session(client, pool, cfg, world, "sys", "C")
    b = _session(client, pool, cfg, world, "sys2", "C")
    body, fp = _record(5, kind="oap")
    rid = _as(client, a, "POST", BASE, body).json()["id"]
    assert _as(client, b, "POST", "%s/%d/approval" % (BASE, rid), {"fingerprint": fp}).status_code == 200
    r = client.post("%s/%d/check" % (BASE, rid), headers=host, json={"fingerprint": fp, "result": "refused"})
    assert r.status_code == 400, r.text           # a refusal names its reason
    r = client.post("%s/%d/check" % (BASE, rid), headers=host, json={"fingerprint": fp, "result": "refused",
                                                                     "reason": "the seal doesn't verify"})
    assert r.status_code == 200 and r.json()["state"] == "refused", r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'sealed_record.refused' "
                      "AND detail->>'fingerprint' = :f AND detail->>'reason' = 'the seal doesn''t verify'", f=fp) == 1


# ----------------------------------------------------------------------------------------- who is refused
def _rows(pool):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.sealed_records"), \
            tx.val("SELECT count(*) FROM oap.sealed_records WHERE approved_by IS NOT NULL"), \
            tx.val("SELECT count(*) FROM oap.audit_events WHERE category LIKE 'sealed_record.%'")


@pytest.mark.parametrize("lock", ["unlocked", "locked"])
def test_no_key_no_host_and_no_one_but_a_site_administrator_in_their_own_session(client, pool, cfg, world, sys2, host,
                                                                                    lock):
    a = _session(client, pool, cfg, world, "sys", "C")
    body, fp = _record(10 if lock == "unlocked" else 11)
    rid = _as(client, a, "POST", BASE, body).json()["id"]
    grant = _grant_key(pool, cfg, world, (("POST", BASE), ("POST", BASE + "/{record_id}/approval")), [])
    others = {
        "the site administrator's own key": world.h("sys"),
        "a site-scope key": world.h("sys_site"),
        "a person's own key": world.h("alice"),
        "a team administrator's key": world.h("admin"),
        "the Host's key": host,
        "a grant's key whose grant lists the route": grant,
    }
    sessions = {"a member's session": _session(client, pool, cfg, world, "alice", "A"),
                "a team administrator's session": _session(client, pool, cfg, world, "admin", "A")}
    other_body, _ = _record(20 if lock == "unlocked" else 21)
    if lock == "locked":
        _lock_now(client, cfg)
    try:
        before = _rows(pool)
        for who, h in others.items():
            r = client.post(BASE, headers=h, json=other_body)
            assert r.status_code == 403, (who, r.status_code, r.text)
            r = client.post("%s/%d/approval" % (BASE, rid), headers=h, json={"fingerprint": fp})
            assert r.status_code == 403, (who, r.status_code, r.text)
        for who, s in sessions.items():
            r = _as(client, s, "POST", BASE, other_body)
            assert r.status_code == 403, (who, r.text)
            r = _as(client, s, "POST", "%s/%d/approval" % (BASE, rid), {"fingerprint": fp})
            assert r.status_code == 403, (who, r.text)
            r = _as(client, s, "POST", "%s/%d/check" % (BASE, rid), {"fingerprint": fp, "result": "checked"})
            assert r.status_code == 403, (who, r.text)
            assert client.get(BASE, cookies=s["cookies"], headers=s["headers"]).status_code == 403
        # a site administrator can't report the Host's check, and neither can any key but the Host's
        r = _as(client, a, "POST", "%s/%d/check" % (BASE, rid), {"fingerprint": fp, "result": "checked"})
        assert r.status_code == 403, r.text
        for who in ("sys", "sys_site", "alice"):
            r = client.post("%s/%d/check" % (BASE, rid), headers=world.h(who), json={"fingerprint": fp, "result": "checked"})
            assert r.status_code == 403, (who, r.text)
        assert _rows(pool)[:2] == before[:2]
    finally:
        open_write_lock(cfg)


def test_an_application_acting_its_session_and_a_job_are_refused_by_the_rule_itself():
    """The rule that decides both acts refuses every principal that isn't a site administrator's own session, whatever
    route it came by: an application's key acting for a site administrator, one in an application session, a job's reach,
    a unit's or the Host's key, a grant's key and a person's own key."""
    site = dict(user_id=1, team_id=1, is_sysadmin=True)
    SRec.signed_in_site_administrator(Principal(via="session", **site))           # the one that passes
    refused = [
        Principal(via="apikey", api_key_id=7, **site),
        Principal(via="session", acting=True, limit={"role": "app", "app": "x"}, **site),
        Principal(via="session", acting=True, app_session=3, limit={"role": "app", "app": "x"}, **site),
        Principal(via="apikey", job=True, limit={"role": "app", "app": "x"}, **site),
        Principal(via="apikey", limit={"role": "host"}, **site),
        Principal(via="apikey", grant={"id": 1, "routes": []}, api_key_id=8, **site),
        Principal(via="session", user_id=2, team_id=1, is_sysadmin=False),
    ]
    for p in refused:
        with pytest.raises(errors.OAPError) as ex:
            SRec.signed_in_site_administrator(p)
        assert ex.value.status == 403


# ------------------------------------------------------------------------------------------ these records only
def test_the_route_takes_only_these_two_records_and_nothing_else(client, pool, cfg, world):
    a = _session(client, pool, cfg, world, "sys", "C")
    body, _fp = _record(30)
    before = _rows(pool)
    seal = body["seal"]
    for bad in ({"kind": "package", "record": body["record"], "seal": seal},       # not one of the two records
                {"kind": "core", "record": body["record"], "seal": seal},
                {"kind": "stack", "record": body["record"], "seal": seal, "permissions": ["api:users.write"]},   # anything else: whole refused
                {"kind": "stack"},
                {"kind": "stack", "record": body["record"]},                       # no seal (D.4151)
                {"kind": "stack", "record": "not base64!", "seal": seal},
                {"kind": "stack", "record": base64.b64encode(b"PK\x03\x04 a package").decode(), "seal": seal},
                {"kind": "stack", "record": base64.b64encode(b"[1, 2]").decode(), "seal": seal},
                {"kind": "stack", "record": body["record"], "seal": base64.b64encode(b"[1, 2]").decode()},
                "stack"):
        r = _as(client, a, "POST", BASE, bad)
        assert r.status_code == 400, (bad, r.text)
    assert _rows(pool) == before
    assert _as(client, a, "POST", BASE, body).status_code == 201
    r = _as(client, a, "POST", BASE, body)
    assert r.status_code == 409, r.text                                              # the same record twice
    b = _session(client, pool, cfg, world, "sys", "C")
    r = _as(client, b, "POST", "%s/%d/approval" % (BASE, 999999), {"fingerprint": "0" * 64})
    assert r.status_code == 404, r.text


# ------------------------------------------------------------------------------------------------ the catalog
def test_the_routes_catalog_entries_are_there_marked_open_and_the_code_agrees(client):
    """R115 (3): before the first test-sealed copy the catalog has the route's entry (A123 (p), #111 A72)."""
    entries = {e["id"]: e for e in _catalog()}
    want = {"PKG-33": ("POST", BASE), "PKG-34": ("GET", BASE), "PKG-35": ("POST", BASE + "/{record_id}/approval"),
            "PKG-36": ("POST", BASE + "/{record_id}/check"), "PKG-37": ("PUT", BASE + "/checked-list")}
    served = _served(client)
    from oap.api import deps
    from oap.auth import grants
    for eid, (method, path) in want.items():
        e = entries[eid]
        assert (e["method"], e["path"]) == (method, path) and e["lock"] == "open"
        assert "R115 (3)" in e["notes"] and "R67 (1) (c)" in e["notes"]
        ep = served[(method, grants._shape(path))]
        if method != "GET":
            assert deps.route_lock(ep) == "open" and getattr(ep, "oap_lock_only", None) is None
            assert getattr(ep, "oap_read_only_open", False) is True
    # no other route carries the read_only mark (R44: the two sealed records' routes, the Host's checked list among them)
    marked = sorted(k for k, ep in served.items() if getattr(ep, "oap_read_only_open", False))
    assert marked == sorted((m, grants._shape(p)) for m, p in want.values() if m != "GET")
    # R44 also allows X-28, only to replace Core's or Entries' own key as R115 (3) says (D.4119), and the package routes
    # R115 (3) marks 'open', only for the listed sealed packages (D.4150), and the Host-report route for reports about them (D.4178): each carries the mark for one use, never the plain
    # one, and no other route does
    only = sorted(k for k, ep in served.items() if getattr(ep, "oap_read_only_only", None) is not None)
    x28 = ("POST", grants._shape("/api/v2/oap/application-keys"))
    pkgs = sorted(("POST", grants._shape(p)) for p in ("/api/v2/oap/packages", "/api/v2/oap/packages/{package_id}/approve"))
    pkgs += sorted(("PUT", grants._shape(p)) for p in ("/api/v2/oap/wanted/{app}", "/api/v2/oap/outside-addresses/{app}"))
    reports = ("POST", grants._shape("/api/v2/oap/reports"))     # the Host-report route, for listed packages only (D.4178)
    assert only == sorted([x28, reports] + pkgs)
    assert served[x28].oap_read_only_only == deps.KEY_REPLACEMENT_UNDER_READ_ONLY
    assert served[reports].oap_read_only_only == deps.REPORTS_UNDER_READ_ONLY
    for k in pkgs:
        assert served[k].oap_read_only_only == deps.PACKAGES_UNDER_READ_ONLY
