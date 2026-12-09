# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - the findings' tests make, share, link and book records through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names
"""The security code review of the 0.3.0 test copy (run 36039987, 2026-11-26): the Platform findings fixed for
Platform 0.3.x, one test (or a few) per finding, each failing on the test copy's code."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap import start  # noqa: E402
from oap.people import idp_refresh  # noqa: E402

CERT = "MIIBszCCAVmgAwIBAgIUSIGNINGCERTFORTESTSONLY" + "A" * 40
EVIL = "MIIBszCCAVmgAwIBAgIUATTACKERCERTIFICATE" + "B" * 40


def _entity(eid, cert, sso):
    return ("""<md:EntityDescriptor entityID="%s"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
  <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/>
 </md:IDPSSODescriptor></md:EntityDescriptor>""" % (eid, cert, sso))


def _doc(*entities):
    ns = 'xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"'
    if len(entities) == 1:
        return ('<?xml version="1.0"?>' + entities[0].replace("<md:EntityDescriptor ", "<md:EntityDescriptor %s " % ns, 1)).encode()
    return ('<?xml version="1.0"?><md:EntitiesDescriptor %s>%s</md:EntitiesDescriptor>' % (ns, "".join(entities))).encode()


# --- F-001: a metadata source never replaces a provider it does not own; first start enables one provider only --------

def _idp_state(tx, eid):
    r = tx.one("SELECT id, enabled, source_id FROM oap.idps WHERE entityid = :e", e=eid)
    certs = [x["x509"] for x in tx.all("SELECT x509 FROM oap.idp_certs WHERE idp_id = :i", i=r["id"])]
    eps = [x["location"] for x in tx.all("SELECT location FROM oap.idp_endpoints WHERE idp_id = :i", i=r["id"])]
    return r, certs, eps


def test_f001_a_refresh_leaves_a_hand_made_or_another_sources_provider_alone(pool, world):
    SYSTEM = start.SYSTEM
    eid_hand, eid_other, eid_own = ("https://hand.f001.test/idp", "https://other.f001.test/idp",
                                    "https://own.f001.test/idp")
    with pool.tx() as tx:
        s1 = tx.val("INSERT INTO oap.idp_sources (url, auto_refresh) VALUES ('https://one.f001.test/md', true) RETURNING id")
        s2 = tx.val("INSERT INTO oap.idp_sources (url, auto_refresh) VALUES ('https://two.f001.test/md', true) RETURNING id")
        hand = tx.val("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('Hand', :e, true) RETURNING id", e=eid_hand)
        tx.run("INSERT INTO oap.idp_certs (idp_id, purpose, x509, sha256) VALUES (:i, 0, :x, 'h')", i=hand, x=CERT)
        tx.run("INSERT INTO oap.idp_endpoints (idp_id, is_slo, binding, location) VALUES (:i, false, 1, 'https://hand.f001.test/sso')",
               i=hand)
        idp_refresh.apply(tx, SYSTEM, s2, idp_refresh.parse(_doc(_entity(eid_other, CERT, "https://other.f001.test/sso"))))
        idp_refresh.apply(tx, SYSTEM, s1, idp_refresh.parse(_doc(_entity(eid_own, CERT, "https://own.f001.test/sso"))))
    # source one now names all three, with an attacker's certificate and endpoint
    md = _doc(*[_entity(e, EVIL, "https://evil.f001.test/sso") for e in (eid_hand, eid_other, eid_own)])
    with pool.tx() as tx:
        counts = idp_refresh.apply(tx, SYSTEM, s1, idp_refresh.parse(md), verified=True)   # a verified document
        assert counts["kept_not_this_source"] == 2 and counts["updated"] == 1
        r, certs, eps = _idp_state(tx, eid_hand)
        assert r["source_id"] is None and r["enabled"] is True                      # not adopted
        assert certs == [CERT] and eps == ["https://hand.f001.test/sso"]           # nor replaced
        r, certs, eps = _idp_state(tx, eid_other)
        assert r["source_id"] == s2 and certs == [CERT] and eps == ["https://other.f001.test/sso"]
        r, certs, eps = _idp_state(tx, eid_own)                                     # its own provider does move on
        assert r["source_id"] == s1 and certs == [EVIL] and eps == ["https://evil.f001.test/sso"]
        tx.run("DELETE FROM oap.idps WHERE entityid LIKE '%.f001.test/idp'")
        tx.run("DELETE FROM oap.idp_sources WHERE id IN (:a, :b)", a=s1, b=s2)


@pytest.fixture
def first_start_pool(base_params):
    """A database of its own, with no provider yet: first start is what this test proves, so it never shares the module's
    database (where another test may already have made a provider) and never skips (security findings N-3, release
    row 6.1: a required test fails instead of skipping)."""
    from oap import db
    from oap.db import scratch
    with scratch.scratch(base_params, suffix="f001fs%d" % os.getpid()) as name:
        p = db.Pool(scratch.params_for(base_params, name), size=2)
        try:
            yield p
        finally:
            p.close()


def test_f001_first_start_enables_nothing_from_a_federation_aggregate(first_start_pool, logs):
    pool = first_start_pool
    with pool.tx(readonly=True) as tx:
        assert not tx.val("SELECT 1 FROM oap.idps"), "a new database has no identity provider"
    agg = _doc(_entity("https://a.agg.f001.test/idp", CERT, "https://a.agg.f001.test/sso"),
               _entity("https://b.agg.f001.test/idp", CERT, "https://b.agg.f001.test/sso"))
    url = "https://agg.f001.test/metadata.xml"
    assert start.sign_in_provider(pool, url, fetcher=lambda _u, allow_http=False: agg) == []
    with pool.tx() as tx:
        rows = tx.all("SELECT enabled FROM oap.idps WHERE entityid LIKE '%.agg.f001.test/idp'")
        assert len(rows) == 2 and not any(r["enabled"] for r in rows)
        assert "names 2 identity providers; none was enabled" in logs.text
        tx.run("DELETE FROM oap.idps WHERE entityid LIKE '%.agg.f001.test/idp'")
        tx.run("DELETE FROM oap.idp_sources WHERE url = :u", u=url)
    # one provider is still enabled at first start, as before
    one = _doc(_entity("https://single.f001.test/idp", CERT, "https://single.f001.test/sso"))
    ids = start.sign_in_provider(pool, "https://single.f001.test/md", fetcher=lambda _u, allow_http=False: one)
    assert len(ids) == 1
    with pool.tx() as tx:
        assert tx.val("SELECT enabled FROM oap.idps WHERE id = :i", i=ids[0]) is True
        tx.run("DELETE FROM oap.idps WHERE id = :i", i=ids[0])
        tx.run("DELETE FROM oap.idp_sources WHERE url = 'https://single.f001.test/md'")



# --- F-002: a team admin's batch action changes only the records the admin may write --------------------------------

def _new_id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def test_f002_a_batch_leaves_a_members_owner_only_record_unchanged(client, world):
    h, ha = world.h("alice"), world.h("admin")
    mine = _new_id(client.post("/api/v2/experiments", json={"title": "F-002 owner only"}, headers=h))
    open_ = _new_id(client.post("/api/v2/experiments", json={"title": "F-002 admins may write"}, headers=h))
    assert client.patch("/api/v2/experiments/%d" % mine, json={"canread": {"base": 10}, "canwrite": {"base": 10}},
                        headers=h).status_code == 200
    assert client.patch("/api/v2/experiments/%d" % open_, json={"canwrite": {"base": 20}}, headers=h).status_code == 200
    for i in (mine, open_):
        assert client.post("/api/v2/experiments/%d/tags" % i, json={"tag": "zz-f002"}, headers=h).status_code == 201
    tag = client.get("/api/v2/experiments/%d/tags" % open_, headers=h).json()[0]["tag_id"]
    for action, extra in (("forcelock", {}), ("archive", {}), ("addtag", {"target": "zz-f002-added"})):
        r = client.post("/api/v2/batch", json=dict({"action": action, "tags": [tag]}, **extra), headers=ha)
        assert r.status_code == 201 and r.headers["location"].endswith("/batch/1"), (action, r.text)
        if action == "forcelock":
            client.post("/api/v2/batch", json={"action": "forceunlock", "tags": [tag]}, headers=ha)
        if action == "archive":
            client.post("/api/v2/batch", json={"action": "unarchive", "tags": [tag]}, headers=ha)
    got = client.get("/api/v2/experiments/%d" % mine, headers=h).json()
    assert got["locked"] == 0 and got["state"] == 1
    assert [t["tag"] for t in client.get("/api/v2/experiments/%d/tags" % mine, headers=h).json()] == ["zz-f002"]



# --- F-003: an export's attachments are capped, and one person has at most three exports waiting ---------------------

def test_f003_a_zip_or_eln_export_over_the_size_limit_is_refused_before_it_is_built(cfg, world):
    import dataclasses
    from fastapi.testclient import TestClient
    from oap.main import create_app
    small = dataclasses.replace(cfg, export_max_mb=1)
    with TestClient(create_app(small)) as c:
        h = world.h("alice")
        eid = _new_id(c.post("/api/v2/experiments", json={"title": "F-003 big"}, headers=h))
        assert c.post("/api/v2/experiments/%d/uploads" % eid, files={"file": ("big.bin", b"x" * (1024 * 1024 + 10))},
                      headers=h).status_code == 201
        for fmt in ("zip", "eln"):
            r = c.get("/api/v2/experiments/%d" % eid, params={"format": fmt}, headers=h)
            assert r.status_code == 413 and "too large" in r.text, (fmt, r.status_code)
        assert c.get("/api/v2/experiments/%d" % eid, params={"format": "json"}, headers=h).status_code == 200
    assert cfg.export_max_mb == 1024                       # the default


def test_f003_one_person_may_have_three_exports_waiting(client, world, pool):
    h = world.h("bob")
    eid = _new_id(client.post("/api/v2/experiments", json={"title": "F-003 queue"}, headers=h))
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.exports WHERE requester_id = :u", u=world.users["bob"])
    for _ in range(3):
        assert client.post("/api/v2/exports", json={"format": "json", "experiments": [eid]}, headers=h).status_code == 201
    r = client.post("/api/v2/exports", json={"format": "json", "experiments": [eid]}, headers=h)
    assert r.status_code == 429, r.text
    with pool.tx() as tx:                                   # one finishes: another may be queued
        tx.run("UPDATE oap.exports SET state = 3 WHERE id = (SELECT min(id) FROM oap.exports WHERE requester_id = :u)",
               u=world.users["bob"])
    assert client.post("/api/v2/exports", json={"format": "json", "experiments": [eid]}, headers=h).status_code == 201
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.exports WHERE requester_id = :u", u=world.users["bob"])



# --- F-004: guessed credentials are throttled by address, however many different texts are tried --------------------

def test_f004_new_wrong_credentials_from_one_address_are_held_back_and_a_working_key_is_not(cfg, world):
    import dataclasses
    import secrets
    from fastapi.testclient import TestClient
    from oap import ratelimit
    from oap.main import create_app
    real = dataclasses.replace(cfg, rate_burst=60, rate_sustained=20)
    with TestClient(create_app(real)) as c:
        assert c.get("/api/v2/users/me", headers=world.h("alice")).status_code == 200     # alice's key has worked
        codes = [c.get("/api/v2/users/me", headers={"Authorization": "guess-" + secrets.token_hex(16)}).status_code
                 for _ in range(ratelimit.FAIL_LIMIT + 5)]
        assert codes[:ratelimit.FAIL_LIMIT] == [401] * ratelimit.FAIL_LIMIT
        assert set(codes[ratelimit.FAIL_LIMIT:]) == {429}, codes         # every new text past the limit: 429
        r = c.get("/api/v2/users/me", headers={"Authorization": "guess-" + secrets.token_hex(16)})
        assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
        assert c.get("/api/v2/users/me", headers=world.h("alice")).status_code == 200     # a working key still works


def test_f004_one_refused_credential_sent_again_and_again_counts_once():
    from oap import ratelimit
    lim = ratelimit.Limiter(60, 20, 200)
    for _ in range(ratelimit.FAIL_LIMIT * 2):
        lim.failed("192.0.2.1", "s:expired-cookie")
    assert lim.failing("s:new", "192.0.2.1") is None



# --- F-006: a team admin sees that an owner-only record changed, never what it says ----------------------------------

def test_f006_the_audit_log_shows_a_team_admin_no_contents_of_an_owner_only_record(client, world):
    h, ha = world.h("alice"), world.h("admin")
    private = "F006-PRIVATE-BODY"
    eid = _new_id(client.post("/api/v2/experiments", json={"title": "F-006 private"}, headers=h))
    assert client.patch("/api/v2/experiments/%d" % eid, json={"canread": {"base": 10}, "canwrite": {"base": 10}},
                        headers=h).status_code == 200
    assert client.patch("/api/v2/experiments/%d" % eid, json={"body": "<p>%s</p>" % private}, headers=h).status_code == 200
    assert client.get("/api/v2/experiments/%d" % eid, headers=ha).status_code == 403         # the admin may not read it
    q = {"kind": "experiments", "record_id": eid, "limit": 1000}
    seen = client.get("/api/v2/oap/audit", params=q, headers=ha).json()["events"]
    assert seen, "the admin still sees that the record changed"
    assert private not in repr(seen)
    assert all(e["old_value"] is None and e["new_value"] is None and e["detail"] is None for e in seen)
    own = client.get("/api/v2/oap/audit", params=q, headers=h).json()["events"]               # the owner sees it all
    assert private in repr(own)



# --- F-007: an SVG site asset carries no script, and is served under a sandbox --------------------------------------

_SVG7 = b'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10">%s</svg>'


@pytest.mark.parametrize("inner", [b"<script>alert(1)</script>", b'<x:script xmlns:x="http://www.w3.org/2000/svg">1</x:script>',
                                   b'<rect onload="alert(1)"/>', b"<foreignObject><p>x</p></foreignObject>",
                                   b'<a href="javascript:alert(1)"><rect/></a>'])
def test_f007_an_svg_site_asset_with_script_is_refused(client, world, inner):
    r = client.put("/api/v2/oap/site/assets/login_image", files={"file": ("a.svg", _SVG7 % inner, "image/svg+xml")},
                   headers=world.h("sys"))
    assert r.status_code == 400, r.text


def test_f007_a_plain_svg_asset_is_kept_and_served_under_a_sandbox(client, world):
    plain = _SVG7 % b'<rect width="10" height="10" style="fill:#c00"/>'
    r = client.put("/api/v2/oap/site/assets/login_image", files={"file": ("a.svg", plain, "image/svg+xml")},
                   headers=world.h("sys"))
    assert r.status_code == 200, r.text
    g = client.get("/api/v2/oap/site/assets/login_image")
    assert g.status_code == 200 and g.content == plain
    csp = g.headers.get("content-security-policy") or ""
    assert "sandbox" in csp and "default-src 'none'" in csp



# --- F-009: single logout acts only on the message that was signed, once, while it is fresh --------------------------

@pytest.fixture(scope="module")
def saml_app(cfg, world, pool, tmp_path_factory):
    import dataclasses
    from oap.auth.saml import CODE_REDIRECT
    from oap.main import create_app
    from saml_idp_local import LocalIdP, make_keypair, write_keypair
    from test_review_302_findings import BASE
    t = tmp_path_factory.mktemp("f009")
    key, cert = make_keypair("LabLynx OAP test service provider")
    kp, cp = write_keypair(t, key, cert)
    i = LocalIdP(entityid="https://idp-f009.test.invalid/saml2/idp/metadata.php")
    with pool.tx() as tx:
        i.install(tx, binding=CODE_REDIRECT, name="F-009 provider")
    return create_app(dataclasses.replace(cfg, base_url=BASE, saml_sp_key=kp, saml_sp_crt=cp)), i


def _f009_signed_in(app, idp, nid):
    from test_review_302_findings import browser, finish, start
    b = browser(app)
    req = start(b, idp=idp.id)
    r = finish(b, idp, req.get("ID"), email="alice@example.com", name_id=nid, session_index="_si-" + nid)
    assert r.status_code == 302, r.text
    return b


def test_f009_a_second_samlrequest_beside_the_signed_one_is_refused(saml_app):
    from test_review_302_findings import SLS, SP_ENTITY, browser
    app, idp = saml_app
    b = _f009_signed_in(app, idp, "_nid-f009-dup")
    harmless = idp.redirect_query("SAMLRequest", idp.logout_request(SP_ENTITY, SLS, "_nobody"))
    other = idp.redirect_query("SAMLRequest", idp.logout_request(SP_ENTITY, SLS, "_nid-f009-dup"), sign=False)
    r = browser(app).get("/auth/saml/sls?" + harmless + "&" + other.split("&")[0])
    assert r.status_code == 400, r.text
    assert b.get("/api/v2/oap/session").status_code == 200


def test_f009_a_signed_logout_request_is_honored_once_and_only_while_fresh(saml_app):
    from test_review_302_findings import SLS, SP_ENTITY, browser
    app, idp = saml_app
    nid = "_nid-f009-replay"
    b1 = _f009_signed_in(app, idp, nid)
    q = idp.redirect_query("SAMLRequest", idp.logout_request(SP_ENTITY, SLS, nid))
    assert browser(app).get("/auth/saml/sls?" + q).status_code == 302
    assert b1.get("/api/v2/oap/session").status_code == 401                      # the signed request ended it
    b2 = _f009_signed_in(app, idp, nid)                                           # signed in again
    assert browser(app).get("/auth/saml/sls?" + q).status_code == 403             # the same request, replayed
    assert b2.get("/api/v2/oap/session").status_code == 200
    import re
    old = re.sub(r'IssueInstant="[^"]+"', 'IssueInstant="2026-01-01T00:00:00Z"', idp.logout_request(SP_ENTITY, SLS, nid))
    assert browser(app).get("/auth/saml/sls?" + idp.redirect_query("SAMLRequest", old)).status_code == 403
    elsewhere = idp.logout_request(SP_ENTITY, "https://elsewhere.invalid/sls", nid)
    assert browser(app).get("/auth/saml/sls?" + idp.redirect_query("SAMLRequest", elsewhere)).status_code == 403
    assert b2.get("/api/v2/oap/session").status_code == 200



# --- F-010: the user list tells a member who their co-members are, not their accounts' history or other teams --------

def test_f010_a_member_reads_no_co_members_flags_logins_or_other_teams(client, world, pool):
    with pool.tx() as tx:                              # bob is also in team B, which alice is not
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, false) ON CONFLICT DO NOTHING",
               u=world.users["bob"], t=world.teams["B"])
        tx.run("UPDATE oap.users SET last_login_at = now() WHERE id = :u", u=world.users["bob"])
    try:
        got = {u["userid"]: u for u in client.get("/api/v2/users", headers=world.h("alice")).json()}
        bob = got[world.users["bob"]]
        assert bob["fullname"] and "email" not in bob                         # names only (decided 2026-11-26)
        for k in ("is_sysadmin", "last_login", "valid_until", "validated", "auth_service", "created_at"):
            assert k not in bob, k
        assert [t["id"] for t in bob["teams"]] == [world.teams["A"]]
        assert "last_login" in got[world.users["alice"]]                        # her own row is whole
        assert got[world.users["alice"]]["email"] == "alice@example.com"
        adm = {u["userid"]: u for u in client.get("/api/v2/users", headers=world.h("admin")).json()}
        assert "last_login" in adm[world.users["bob"]]                          # the team's admin still reads it all
        assert adm[world.users["bob"]]["email"] == "bob@example.com"
        sys_ = {u["userid"]: u for u in client.get("/api/v2/users", headers=world.h("sys")).json()}
        assert sys_[world.users["bob"]]["email"] == "bob@example.com"           # and the sysadmin
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=world.users["bob"],
                   t=world.teams["B"])



def test_f010_a_member_cannot_find_a_co_member_by_email_address(client, world):
    """Searching the address is reading it: a member's q matches a co-member's name, never their address."""
    def found(who, q):
        return {u["userid"] for u in client.get("/api/v2/users", params={"q": q}, headers=world.h(who)).json()}
    assert world.users["bob"] in found("alice", "Bob")
    assert world.users["bob"] not in found("alice", "bob@example")
    assert world.users["alice"] in found("alice", "alice@example")             # her own address still matches
    assert world.users["bob"] in found("admin", "bob@example")                 # the team's admin may search it


def test_f010_a_comment_names_its_author_address_only_to_who_may_read_it(client, world):
    xid = _new_id(client.post("/api/v2/experiments", json={"title": "F-010 comments"}, headers=world.h("bob")))
    assert client.patch("/api/v2/experiments/%d" % xid, json={"canread": {"base": 30}},
                        headers=world.h("bob")).status_code == 200
    assert client.post("/api/v2/experiments/%d/comments" % xid, json={"comment": "by bob"},
                       headers=world.h("bob")).status_code == 201

    def of(who):
        cs = client.get("/api/v2/experiments/%d/comments" % xid, headers=world.h(who)).json()
        one = client.get("/api/v2/experiments/%d/comments/%d" % (xid, cs[0]["id"]), headers=world.h(who)).json()
        rec = client.get("/api/v2/experiments/%d" % xid, headers=world.h(who)).json()["comments"]
        return cs[0]["email"], one["email"], rec[0]["email"], cs[0]["fullname"]
    assert of("alice") == (None, None, None, "Bob Test")
    assert of("bob")[:3] == ("bob@example.com",) * 3
    assert of("admin")[:3] == ("bob@example.com",) * 3


def test_f010_the_structured_query_gives_a_member_no_co_member_address(client, world):
    def rows(who, body):
        r = client.post("/api/v2/oap/query", json=body, headers=world.h(who))
        assert r.status_code == 200, r.text
        return r.json()["rows"]
    body = {"from": "memberships", "select": ["user", "user.email", "user.last_login", "user.is_sysadmin"],
            "team": world.teams["A"]}
    got = {r[0]: r[1:] for r in rows("alice", body)}
    assert got[world.users["bob"]] == [None, None, None]
    assert got[world.users["alice"]][0] == "alice@example.com"
    assert {r[0]: r[1] for r in rows("admin", body)}[world.users["bob"]] == "bob@example.com"
    by_addr = dict(body, where=[{"field": "user.email", "op": "=", "value": "bob@example.com"}])
    assert rows("alice", by_addr) == []                                          # nor can she filter on it
    xid = _new_id(client.post("/api/v2/experiments", json={"title": "F-010 owner"}, headers=world.h("bob")))
    assert client.patch("/api/v2/experiments/%d" % xid, json={"canread": {"base": 30}},
                        headers=world.h("bob")).status_code == 200
    q = {"from": "entries", "select": ["id", "owner.fullname", "owner.email"],
         "where": [{"field": "id", "op": "=", "value": xid}]}
    assert rows("alice", q) == [[xid, "Bob Test", None]]
    assert rows("admin", q) == [[xid, "Bob Test", "bob@example.com"]]


# --- F-011: a booking names its linked entry only to someone who may read that entry ---------------------------------

def test_f011_a_booking_hides_a_linked_entry_the_reader_may_not_read(client, world):
    import datetime as dt
    when = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=9)).replace(hour=10, minute=0, second=0, microsecond=0)
    iid = _new_id(client.post("/api/v2/items", json={"title": "F-011 bookable"}, headers=world.h("admin")))
    assert client.patch("/api/v2/items/%d" % iid, json={"is_bookable": 1}, headers=world.h("admin")).status_code == 200
    eid = _new_id(client.post("/api/v2/events/%d" % iid, json={"start": when.isoformat(),
                                                               "end": (when + dt.timedelta(hours=1)).isoformat()},
                              headers=world.h("alice")))
    xid = _new_id(client.post("/api/v2/experiments", json={"title": "F-011 SECRET TITLE"}, headers=world.h("alice")))
    assert client.patch("/api/v2/experiments/%d" % xid, json={"canread": {"base": 10}, "canwrite": {"base": 10}},
                        headers=world.h("alice")).status_code == 200
    assert client.patch("/api/v2/event/%d" % eid, json={"target": "experiment", "id": xid},
                        headers=world.h("alice")).json()["experiment_title"] == "F-011 SECRET TITLE"
    bob = client.get("/api/v2/event/%d" % eid, headers=world.h("bob")).json()
    assert bob["experiment"] is None and bob["experiment_title"] is None
    q = {"start": (when - dt.timedelta(days=1)).isoformat(), "end": (when + dt.timedelta(days=1)).isoformat()}
    listed = [e for e in client.get("/api/v2/events", params=q, headers=world.h("bob")).json() if e["id"] == eid]
    assert listed and "SECRET" not in repr(listed)
    assert client.get("/api/v2/event/%d" % eid, headers=world.h("alice")).json()["experiment"] == xid



# --- F-015: a new session's first idle period is the site's idle limit -----------------------------------------------

def test_f015_a_new_session_ends_after_the_sites_idle_minutes_not_twelve_hours(cfg, pool, world):
    import datetime as dt
    from oap.auth import apikeys, sessions
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('autologout_time', '5') "
               "ON CONFLICT (name) DO UPDATE SET value = '5'")
    sessions._LIMITS["v"] = None
    try:
        with pool.tx() as tx:
            cookie = sessions.create(tx, pepper, world.users["alice"], world.teams["A"])
            exp = sessions.row(tx, cookie)["expires_at"]
        left = exp - dt.datetime.now(dt.timezone.utc)
        assert dt.timedelta(minutes=4) < left <= dt.timedelta(minutes=5, seconds=5), left
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = 'autologout_time'")
        sessions._LIMITS["v"] = None



# --- F-016: a history note says it is a note, whatever target it names ----------------------------------------------

def test_f016_a_note_naming_a_field_is_marked_as_a_note_in_the_changelog(client, world):
    h = world.h("alice")
    eid = _new_id(client.post("/api/v2/experiments", json={"title": "F-016"}, headers=h))
    assert client.patch("/api/v2/experiments/%d" % eid, json={"title": "F-016 renamed"}, headers=h).status_code == 200
    r = client.post("/api/v2/oap/entries/%d/notes" % eid, json={"target": "status", "text": "5"}, headers=h)
    assert r.status_code == 201
    log = client.get("/api/v2/oap/entries/%d/changelog" % eid, headers=h).json()["entries"]
    notes = [e for e in log if e["target"] == "status" and e["content"] == "5"]
    assert notes and all(e.get("note") == 1 for e in notes)
    assert all("note" not in e for e in log if e["target"] == "title")              # a real change is not a note
