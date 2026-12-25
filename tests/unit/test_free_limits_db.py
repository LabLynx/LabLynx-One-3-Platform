# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Guard rails on Free sign-up teams (#152 R7, R8, R9, R18; plan line T6) against the real scratch database, end to end:
people sign in through HTTP and the local test identity provider (tests/saml_idp_local.py), each browser from its own
network address; files go through the upload API with the team owner's own key. Nothing here reaches a live site.

  * R7: sign-ups past the per-address limit (per hour, and per day) are refused with the plain message and create
    nothing; another address still signs up; the per-domain limit ships off (T6b, John 2026-12-23 3:36 PM CST: an
    address signs up once, so it caps itself) and, when a site administrator sets it above 0, works the same way; with
    the shipped settings 150 people at one email domain, each from their own address, all sign up; each refusal is a
    signup.refused audit row naming the address, the domain and the limit; the fixed-team sign-up is not limited;
  * R18: a new Free team starts with 1 GB and AI off (its own settings, its session answer, its audit row); changing the
    site settings changes only the next new team; a site administrator changes one team by its own setting;
  * R8: a team filled to its 1 GB has the next upload and replacement refused with the plain message, stores nothing,
    and still opens every record and file; real bytes count (a team set to 1 MB is refused on the upload that would
    pass it); an Enterprise team (no limit) takes an upload past 1 GB;
  * R9: the Platform answers each Free team's AI as off (GET /api/v2/oap/team-apps), and only Free teams; free_ai accepts
    only off until the daily cap is built.
"""
import itertools
import os
import random
import sys
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

from oap.auth import apikeys, signup  # noqa: E402
from oap.people import config  # noqa: E402
from oap.people import freelimits as FL  # noqa: E402
from test_signup import account, open_site, put  # noqa: E402,F401
from test_signup_team_db import NOTHING, rows_for  # noqa: E402
from test_sso import ACS, BASE, SP_ENTITY, app, cfg, idp, start  # noqa: E402,F401

FREE_APP = "lab-app"       # an app id the tests' site offers free


@pytest.fixture(autouse=True)
def _free_apps_named(pool):
    """The site names the app a new Free team may use (free_signup_apps): the Platform names no product of its own."""
    put(pool, "free_signup_apps", FREE_APP)
    yield
    put(pool, "free_signup_apps", None)

_n = itertools.count(1)
RUN = uuid.uuid4().hex[:8]          # this run's own domains and addresses, so an earlier run's sign-ups never count
GB = 1024 * 1024 * 1024


def new_address():
    return "10.%d.%d.%d" % (random.randint(0, 255), random.randint(0, 255), random.randint(1, 254))


def new_domain(tag):
    return "%s-%s-%d.test" % (tag, RUN, next(_n))


def email_at(domain, tag="p"):
    return "%s%d@%s" % (tag, next(_n), domain)


def sign_in_from(app, idp, email, address):
    b = TestClient(app, base_url=BASE, follow_redirects=False, client=(address, 50000))
    _r, _loc, _q, req = start(b)
    r = b.post("/auth/saml/acs", data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS,
                                                                   in_response_to=req.get("ID"), email=email),
                                       "RelayState": req.get("ID")})
    return b, r


@pytest.fixture
def free_on(pool, open_site):
    """Free sign-up on, every sign-up limit off; each test sets the limits it proves."""
    put(pool, "free_signup", "on")
    for name in (FL.FREE_STORAGE, FL.FREE_AI):
        put(pool, name, None)
    yield open_site
    put(pool, "free_signup", None)
    for name in (FL.FREE_STORAGE, FL.FREE_AI):
        put(pool, name, None)


def refusals(pool, **detail):
    cond = " AND ".join("detail->>'%s' = :%s" % (k, k) for k in detail)
    with pool.tx(readonly=True) as tx:
        return [dict(r) for r in tx.all("SELECT actor_kind, target, new_value, detail FROM oap.audit_events WHERE "
                                        "category = 'signup.refused' AND " + cond + " ORDER BY id", **detail)]


def assert_limited(r):
    assert r.status_code == 403, (r.status_code, r.text)
    assert FL.LIMITED in r.text, r.text


def team_of(pool, email):
    acct = account(pool, email)
    assert acct is not None and len(acct["teams"]) == 1, acct
    return acct["id"], acct["teams"][0]["team_id"]


# ------------------------------------------------------------------------------------------ R7: rate limit
def test_past_the_address_limit_is_refused_creates_nothing_and_is_audited(app, idp, pool, free_on):
    put(pool, FL.ADDRESS_HOUR, "3")
    busy, other, domain = new_address(), new_address(), new_domain("addr")
    for _ in range(3):
        e = email_at(domain)
        _b, r = sign_in_from(app, idp, e, busy)
        assert r.status_code == 302, r.text
    refused = [email_at(domain, "late"), email_at(domain, "late")]
    for e in refused:
        _b, r = sign_in_from(app, idp, e, busy)
        assert_limited(r)
        assert rows_for(pool, e) == NOTHING
    e = email_at(domain, "elsewhere")
    _b, r = sign_in_from(app, idp, e, other)                  # another address still signs up
    assert r.status_code == 302, r.text
    team_of(pool, e)
    rows = refusals(pool, source=busy)
    assert [x["new_value"] for x in rows] == refused
    for x in rows:
        assert x["actor_kind"] == "system" and x["detail"]["limit"] == FL.ADDRESS_HOUR
        assert x["detail"]["allowed"] == 3 and x["detail"]["made"] == 3 and x["detail"]["domain"] == domain


def test_the_per_day_address_limit_is_its_own_setting(app, idp, pool, free_on):
    put(pool, FL.ADDRESS_DAY, "2")
    busy, domain = new_address(), new_domain("day")
    for _ in range(2):
        _b, r = sign_in_from(app, idp, email_at(domain), busy)
        assert r.status_code == 302, r.text
    e = email_at(domain)
    _b, r = sign_in_from(app, idp, e, busy)
    assert_limited(r)
    assert rows_for(pool, e) == NOTHING
    assert [x["detail"]["limit"] for x in refusals(pool, source=busy)] == [FL.ADDRESS_DAY]


def test_with_shipped_settings_150_people_at_one_domain_all_sign_up(app, idp, pool, free_on):
    for name in FL.NAMES:                       # every limit at its shipped value (free_on turned them all off)
        put(pool, name, None)
    with pool.tx(readonly=True) as tx:
        assert FL._whole(tx, FL.DOMAIN_HOUR) == 0 and FL._whole(tx, FL.DOMAIN_DAY) == 0
        assert FL._whole(tx, FL.ADDRESS_HOUR) == 5 and FL._whole(tx, FL.ADDRESS_DAY) == 20
    shared = new_domain("gmail-like")
    made, addresses = [], set()
    while len(addresses) < 150:
        addresses.add(new_address())            # 150 different network addresses, new each run
    for i, address in enumerate(sorted(addresses)):
        e = email_at(shared, "person")
        _b, r = sign_in_from(app, idp, e, address)
        assert r.status_code == 302, (i, r.status_code, r.text)
        made.append(e)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(DISTINCT m.team_id) FROM oap.users u JOIN oap.memberships m ON m.user_id = u.id "
                      "AND m.is_owner WHERE u.email = ANY(:e)", e=made) == 150
    assert refusals(pool, domain=shared) == []


def test_past_the_domain_limit_is_refused_from_any_address(app, idp, pool, free_on):
    put(pool, FL.DOMAIN_HOUR, "2")              # off as shipped (T6b); a site administrator may still set it
    crowded, quiet = new_domain("crowd"), new_domain("quiet")
    for _ in range(2):
        _b, r = sign_in_from(app, idp, email_at(crowded), new_address())
        assert r.status_code == 302, r.text
    e = email_at(crowded)
    _b, r = sign_in_from(app, idp, e, new_address())          # a fresh address does not get round the domain limit
    assert_limited(r)
    assert rows_for(pool, e) == NOTHING
    e2 = email_at(quiet)
    _b, r = sign_in_from(app, idp, e2, new_address())         # another domain still signs up
    assert r.status_code == 302, r.text
    rows = refusals(pool, domain=crowded)
    assert len(rows) == 1 and rows[0]["detail"]["limit"] == FL.DOMAIN_HOUR and rows[0]["new_value"] == e


def test_the_fixed_team_sign_up_is_not_limited(app, idp, pool, open_site):
    put(pool, FL.ADDRESS_HOUR, "1")                            # free_signup off: the old fixed-team sign-up
    busy, domain = new_address(), new_domain("fixed")
    for _ in range(3):
        e = email_at(domain)
        _b, r = sign_in_from(app, idp, e, busy)
        assert r.status_code == 302, r.text
    assert refusals(pool, source=busy) == []


def test_the_limit_settings_ship_with_stated_numbers_and_are_validated(client, world, pool, free_on):
    for name in FL.NAMES:
        put(pool, name, None)
    c = client.get("/api/v2/config", headers=world.h("sys")).json()
    assert {n: c[n] for n in FL.NAMES} == {FL.ADDRESS_HOUR: "5", FL.ADDRESS_DAY: "20", FL.DOMAIN_HOUR: "0",
                                           FL.DOMAIN_DAY: "0", FL.FREE_STORAGE: "1024", FL.FREE_AI: "off",
                                           FL.FREE_OWNER_STORAGE: "10240"}
    for body, words in (({FL.ADDRESS_HOUR: "lots"}, "whole number of sign-ups"),
                        ({FL.FREE_STORAGE: "0"}, "1 or more"),
                        ({FL.FREE_OWNER_STORAGE: "0"}, "1 or more"),
                        ({FL.FREE_OWNER_STORAGE: "ten"}, "whole number of megabytes"),
                        ({FL.FREE_AI: "2.00"}, "daily dollar cap"),
                        ({"team_storage_mb_999999999": "5"}, "names no team")):
        r = client.patch("/api/v2/config", json=body, headers=world.h("sys"))
        assert r.status_code == 400 and words in r.json()["message"], r.text
    assert client.patch("/api/v2/config", json={FL.ADDRESS_HOUR: "9"}, headers=world.h("admin")).status_code == 403
    r = client.patch("/api/v2/config", json={FL.ADDRESS_HOUR: "9"}, headers=world.h("sys"))
    assert r.status_code == 200 and r.json()[FL.ADDRESS_HOUR] == "9"
    put(pool, FL.ADDRESS_HOUR, "0")
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                            "admin", "js", "providers.js"), encoding="utf-8").read()
    for name in FL.NAMES:                                  # the admin screen's New people page offers each one
        assert "name: '%s'" % name in src, name


# ------------------------------------------------------------------------------------------ R18: starting limits
def test_a_new_free_team_draws_on_its_owners_10_gb_and_ai_off(app, idp, client, world, pool, free_on):
    """John 2026-12-25 9:00 AM CST: 10 GB per team owner, shared by every team they own (free_owner_storage_mb)."""
    domain = new_domain("start")
    first = email_at(domain)
    b, r = sign_in_from(app, idp, first, new_address())
    assert r.status_code == 302, r.text
    _uid, t1 = team_of(pool, first)
    with pool.tx(readonly=True) as tx:
        assert FL.storage_limit(tx, t1) == 10 * GB and FL.team_ai(tx, t1) == "off"
        made = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'team.create' AND team_id = :t", t=t1)
    assert made["detail"]["ai"] == "off"
    s = b.get("/api/v2/oap/session").json()                  # what the person is shown
    assert s["limits"] == {"storage_limit_bytes": 10 * GB, "storage_limit": "10 GB", "storage_used_bytes": 0,
                           "storage_scope": "owner", "ai": "off"}
    # the pool is one site setting: changing it changes every owner at once
    try:
        assert client.patch("/api/v2/config", json={FL.FREE_OWNER_STORAGE: "20480"},
                            headers=world.h("sys")).status_code == 200
        with pool.tx(readonly=True) as tx:
            assert FL.storage_limit(tx, t1) == 20 * GB
            assert FL.storage_limit(tx, world.teams["A"]) is None    # an Enterprise team has none
    finally:
        put(pool, FL.FREE_OWNER_STORAGE, None)
    # a Free team with no owner keeps its own per-team setting
    with pool.tx() as tx:
        tx.run("UPDATE oap.memberships SET is_owner = false WHERE team_id = :t", t=t1)
    try:
        r = client.patch("/api/v2/config", json={"team_storage_mb_%d" % t1: "5120"}, headers=world.h("sys"))
        assert r.status_code == 200, r.text
        with pool.tx(readonly=True) as tx:
            assert FL.storage(tx, t1)[0] == 5 * GB and FL.storage(tx, t1)[2] == "team"
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.memberships SET is_owner = true WHERE team_id = :t AND is_admin", t=t1)


def _second_owned_team(pool, uid, name):
    """A second Free team owned by the same person (made the way sign-up makes one: a team, an owner membership and
    the team's storage setting)."""
    with pool.tx() as tx:
        t = tx.val("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n=name)
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, true, true)",
               u=uid, t=t)
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, '1024')", n="team_storage_mb_%d" % t)
    return t


# ------------------------------------------------------------------------------------------ R8: storage
def _owner_key(cfg, pool, uid, team):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        _kid, key = apikeys.create(tx, pepper, uid, team, "t6", can_write=True)
    return {"Authorization": key}


def _record(client, h, title):
    r = client.post("/api/v2/experiments", json={"title": title}, headers=h)
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _upload(client, h, eid, data, name="f.txt"):
    return client.post("/api/v2/experiments/%d/uploads" % eid, files={"file": (name, data, "text/plain")}, headers=h)


def _plant(pool, upload_id, size):
    """An attachment row on the same record claiming `size` bytes (the store keeps the small real file it names), so
    a team is filled to its limit without writing a gigabyte to the scratch disk."""
    with pool.tx() as tx:
        return tx.val("INSERT INTO oap.uploads (rid, real_name, storage_name, user_id, mime, size, sha256, state, "
                      "immutable, version) SELECT rid, 'filler.bin', :sn, user_id, mime, :n, sha256, 1, false, 1 "
                      "FROM oap.uploads WHERE id = :id RETURNING id", sn="t6/" + uuid.uuid4().hex, n=size,
                      id=upload_id)


def _counts(pool, team):
    with pool.tx(readonly=True) as tx:
        return (tx.val("SELECT count(*) FROM oap.uploads u JOIN oap.records r ON r.rid = u.rid WHERE r.team_id = :t",
                       t=team),
                tx.val("SELECT count(*) FROM oap.audit_events WHERE category IN ('upload.add', 'upload.replace') "
                       "AND team_id = :t", t=team))


def test_an_owner_filled_to_10_gb_refuses_the_next_upload_and_still_opens_everything(app, idp, client, cfg, pool,
                                                                                     free_on):
    e = email_at(new_domain("full"))
    _b, r = sign_in_from(app, idp, e, new_address())
    assert r.status_code == 302, r.text
    uid, team = team_of(pool, e)
    h = _owner_key(cfg, pool, uid, team)
    one, two = _record(client, h, "First"), _record(client, h, "Second")
    data = b"real file bytes\n" * 64
    r = _upload(client, h, one, data, "real.txt")
    assert r.status_code == 201, r.text
    real = int(r.headers["location"].rsplit("/", 1)[-1])
    _plant(pool, real, 10 * GB - len(data) - 10)              # 10 bytes left of the owner's 10 GB
    assert _upload(client, h, two, b"0123456789", "fits.txt").status_code == 201       # exactly to the limit
    with pool.tx(readonly=True) as tx:
        assert FL.storage_used(tx, team) == 10 * GB == FL.storage_limit(tx, team)
    before = _counts(pool, team)
    for target, payload, path in ((two, b"x", None), (one, data, None),
                                  (one, b"new version", "/api/v2/experiments/%d/uploads/%d" % (one, real))):
        if path:
            r = client.post(path, files={"file": ("real.txt", payload, "text/plain")}, data={"action": "replace"},
                            headers=h)
        else:
            r = _upload(client, h, target, payload)
        assert r.status_code == 413, (r.status_code, r.text)
        assert r.json()["message"] == FL.FULL_POOL % "10 GB", r.text
    assert _counts(pool, team) == before                     # nothing was added
    # every record and file still opens
    listed = client.get("/api/v2/experiments", headers=h).json()
    assert sorted(x["id"] for x in listed) == sorted([one, two])
    for eid in (one, two):
        rec = client.get("/api/v2/experiments/%d" % eid, headers=h)
        assert rec.status_code == 200 and rec.json()["uploads"], rec.text
    got = client.get("/api/v2/experiments/%d/uploads/%d" % (one, real), params={"format": "binary"}, headers=h)
    assert got.status_code == 200 and got.content == data
    # the team can still write a record's text; only files are limited
    assert client.patch("/api/v2/experiments/%d" % one, json={"body": "still writable"}, headers=h).status_code == 200


def test_real_bytes_count_against_a_smaller_owner_pool(app, idp, client, cfg, world, pool, free_on):
    e = email_at(new_domain("small"))
    _b, r = sign_in_from(app, idp, e, new_address())
    uid, team = team_of(pool, e)
    assert client.patch("/api/v2/config", json={FL.FREE_OWNER_STORAGE: "1"}, headers=world.h("sys")).status_code == 200
    try:
        h = _owner_key(cfg, pool, uid, team)
        eid = _record(client, h, "Small")
        assert _upload(client, h, eid, os.urandom(600 * 1024), "a.bin").status_code == 201
        r = _upload(client, h, eid, os.urandom(600 * 1024), "b.bin")
        assert r.status_code == 413 and r.json()["message"] == FL.FULL_POOL % "1 MB", r.text
        assert _upload(client, h, eid, os.urandom(300 * 1024), "c.bin").status_code == 201   # what fits still goes in
    finally:
        put(pool, FL.FREE_OWNER_STORAGE, None)


def test_one_pool_across_an_owners_teams_and_members_spend_the_owners(app, idp, client, cfg, world, pool, free_on):
    """John 2026-12-25 9:00 AM CST: the owner's space covers every team they own and only those; a member's files in
    the owner's team count against the owner, never against the member's own pool."""
    owner_email, member_email = email_at(new_domain("pool-o")), email_at(new_domain("pool-m"))
    sign_in_from(app, idp, owner_email, new_address())
    sign_in_from(app, idp, member_email, new_address())
    oid, t1 = team_of(pool, owner_email)
    mid, mteam = team_of(pool, member_email)                 # the member's own Free team
    t2 = _second_owned_team(pool, oid, "Pool second team %s" % uuid.uuid4().hex[:8])
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, false, false)",
               u=mid, t=t1)
    assert client.patch("/api/v2/config", json={FL.FREE_OWNER_STORAGE: "1"}, headers=world.h("sys")).status_code == 200
    try:
        ho1, ho2 = _owner_key(cfg, pool, oid, t1), _owner_key(cfg, pool, oid, t2)
        hm1, hmown = _owner_key(cfg, pool, mid, t1), _owner_key(cfg, pool, mid, mteam)
        e1, e2 = _record(client, ho1, "Owner team one"), _record(client, ho2, "Owner team two")
        assert _upload(client, ho1, e1, os.urandom(400 * 1024), "o1.bin").status_code == 201
        em1 = _record(client, hm1, "Member's record in the owner's team")
        assert _upload(client, hm1, em1, os.urandom(400 * 1024), "m1.bin").status_code == 201  # the member, in t1
        with pool.tx(readonly=True) as tx:
            assert FL.storage_used(tx, t1) == FL.storage_used(tx, t2) == 800 * 1024      # one pool, both teams
            assert FL.storage_used(tx, mteam) == 0                                       # not the member's
        r = _upload(client, ho2, e2, os.urandom(400 * 1024), "o2.bin")                   # t2 shares t1's pool
        assert r.status_code == 413 and r.json()["message"] == FL.FULL_POOL % "1 MB", r.text
        r = _upload(client, hm1, em1, os.urandom(400 * 1024), "m2.bin")                  # the member is held too
        assert r.status_code == 413, r.text
        em = _record(client, hmown, "Member's own")                                      # the member's own pool
        assert _upload(client, hmown, em, os.urandom(400 * 1024), "mine.bin").status_code == 201
        plans = client.get("/api/v2/oap/team-apps", headers=world.h("sys_site")).json()["plans"]
        assert plans[str(t1)]["storage_used_bytes"] == plans[str(t2)]["storage_used_bytes"] == 800 * 1024
        assert plans[str(mteam)]["storage_used_bytes"] == 400 * 1024
    finally:
        put(pool, FL.FREE_OWNER_STORAGE, None)


def test_an_enterprise_team_is_not_limited(client, world, pool, free_on):
    h = world.h("alice")                                      # team A: no storage setting
    eid = _record(client, h, "Enterprise")
    r = _upload(client, h, eid, b"enterprise bytes\n", "e.txt")
    assert r.status_code == 201, r.text
    _plant(pool, int(r.headers["location"].rsplit("/", 1)[-1]), 2 * GB)
    with pool.tx(readonly=True) as tx:
        assert FL.storage_limit(tx, world.teams["A"]) is None and FL.storage_used(tx, world.teams["A"]) > 2 * GB
    assert _upload(client, h, eid, b"and more\n", "more.txt").status_code == 201


# ------------------------------------------------------------------------------------------ R9: AI
def test_the_platform_answers_ai_off_for_free_teams_only(app, idp, client, world, pool, free_on):
    e = email_at(new_domain("ai"))
    b, r = sign_in_from(app, idp, e, new_address())
    _uid, team = team_of(pool, e)
    site = client.get("/api/v2/oap/team-apps", headers=world.h("sys_site")).json()
    assert site["ai"][str(team)] == "off" and site["teams"][str(team)] == [FREE_APP]
    assert str(world.teams["A"]) not in site["ai"]
    mine = b.get("/api/v2/oap/team-apps").json()             # a member reads only their own team's
    assert mine["ai"] == {str(team): "off"}
    assert client.get("/api/v2/oap/team-apps", headers=world.h("alice")).json()["ai"] == {}
    # free_ai accepts only off for now, so no Free team can ever be given AI without a cap
    r = client.patch("/api/v2/config", json={"team_ai_%d" % team: "on"}, headers=world.h("sys"))
    assert r.status_code == 400 and "daily dollar cap" in r.json()["message"]
    with pool.tx(readonly=True) as tx:
        assert FL.team_ai(tx, team) == "off"
    assert config.DEFAULTS["free_signup_apps"] == ""       # as shipped the site names the app it offers free
