# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""C59, #103 R36, step 5.12: the isolation test. A person in team A reaches nothing of team B's records by any route of the
endpoint catalog, except through a share made to them by name. Every catalog route that reads is called as that person with a
record of team B named, and the record's text must not come back from any of them; every route that changes is tried and the
record must stay as it was. The catalog is read from docs/design/endpoints.json, so a route added later is covered without
this file being edited. Allowed by C59, and tested as allowed: a site administrator's own key and a site-scope key."""
import json
import os
import re

import pytest

CATALOG = os.path.join(os.path.dirname(__file__), "..", "..", "docs", "design", "endpoints.json")
MARK = "ZQ-isolation-marker-5-12"


def _entries():
    with open(CATALOG, encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="module")
def secret(client, world):
    """A record of team B, readable by team B only, whose title, body and a comment carry the marker."""
    h = world.h("bea")
    r = client.post("/api/v2/experiments", json={"title": MARK + " title", "body": "<p>%s body</p>" % MARK}, headers=h)
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    r = client.patch("/api/v2/experiments/%d" % eid, json={"canread": {"base": 30}, "canwrite": {"base": 20}}, headers=h)
    assert r.status_code == 200, r.text
    client.post("/api/v2/experiments/%d/comments" % eid, json={"comment": MARK + " comment"}, headers=h)
    client.post("/api/v2/experiments/%d/steps" % eid, json={"body": MARK + " step"}, headers=h)
    return eid


def _url(path, eid):
    subs = {"kind": "experiments", "id": str(eid), "item_id": str(eid), "rec_id": str(eid)}
    return re.sub(r"\{(\w+)(?::\w+)?\}", lambda m: subs.get(m.group(1), "1"), path)


def _reading(entries):
    out = []
    for e in entries:
        if e["method"] != "GET" or e["path"].endswith("/logout") or "{token}" in e["path"]:
            continue
        out.append(e)
    return out


def _by_alice(client, world, secret, who="alice", params=None):
    """The routes that answered 200 with the marker in them: a leak."""
    leaks, called = [], 0
    for e in _reading(_entries()):
        url = _url(e["path"], secret)
        for q in ({}, {"q": MARK, "scope": "3", "limit": "200", "full": "1"}):
            r = client.get(url, params=dict(q, **(params or {})), headers=world.h(who))
            called += 1
            if r.status_code < 500 and MARK in r.text:
                leaks.append((e["id"], e["path"], r.status_code))
    return leaks, called


def test_the_catalog_is_read_and_covers_the_record_routes():
    ids = {e["id"] for e in _reading(_entries())}
    assert {"REC-01", "REC-03", "CMT-01", "STP-01", "REV-01", "X-11", "TAG-01"} <= ids
    assert len(ids) >= 100


def test_a_member_of_team_a_reads_nothing_of_team_b_by_any_reading_route(client, world, secret):
    leaks, called = _by_alice(client, world, secret)
    assert called >= 200
    assert leaks == [], leaks


def test_a_site_administrators_own_key_has_no_implicit_record_access_and_reads_contents_only_in_the_audit_log(client, world,
                                                                                                         secret):
    """C59: a site administrator reaching every team is valid. The platform gives the administrator's own key no implicit
    access to records: no record route answers. What an administrator does read across teams is the audit log, whose entries
    hold old and new field values (H-03); that one route is named here so it can't widen unseen."""
    leaks, _ = _by_alice(client, world, secret, who="sys")
    assert {route for route, _p, _s in leaks} <= {"X-02"}, leaks
def test_no_changing_route_lets_team_a_change_team_bs_record(client, world, secret):
    before = client.get("/api/v2/experiments/%d" % secret, headers=world.h("bea")).json()
    tried = 0
    for e in _entries():
        if e["method"] not in ("POST", "PATCH", "PUT", "DELETE") or "{id}" not in e["path"] or "{kind" not in e["path"]:
            continue
        r = client.request(e["method"], _url(e["path"], secret), json={"title": "taken", "comment": "x", "body": "x"},
                           headers=world.h("alice"))
        tried += 1
        assert r.status_code in (400, 401, 403, 404, 405, 409, 415, 422), (e["id"], r.status_code, r.text[:200])
    assert tried >= 8
    after = client.get("/api/v2/experiments/%d" % secret, headers=world.h("bea")).json()
    for k in ("title", "body", "canread_base", "canwrite_base", "locked", "state"):
        assert after[k] == before[k], k


def test_a_queued_export_of_team_bs_record_is_refused_to_team_a(client, world, secret):
    r = client.post("/api/v2/exports", json={"format": "csv", "ids": {"experiments": [secret]}}, headers=world.h("alice"))
    assert r.status_code in (400, 403, 404), r.text
    r = client.get("/api/v2/experiments/%d" % secret, params={"format": "pdf"}, headers=world.h("alice"))
    assert r.status_code in (403, 404) and MARK not in r.text


def test_a_named_share_is_the_only_way_in_and_it_reaches_the_record_alone(client, world, secret):
    r = client.patch("/api/v2/experiments/%d" % secret, json={"canread": {"base": 30, "users": [world.users["alice"]]}},
                     headers=world.h("bea"))
    assert r.status_code == 200, r.text
    try:
        got = client.get("/api/v2/experiments/%d" % secret, headers=world.h("alice"))
        assert got.status_code == 200 and MARK in got.text                       # the share works
        assert client.patch("/api/v2/experiments/%d" % secret, json={"title": "no"},
                            headers=world.h("alice")).status_code in (403, 404)  # reading only: nothing more was shared
        other = client.post("/api/v2/experiments", json={"title": "bea two"}, headers=world.h("bea"))
        two = int(other.headers["location"].rsplit("/", 1)[-1])
        assert client.get("/api/v2/experiments/%d" % two, headers=world.h("alice")).status_code in (403, 404)
    finally:
        client.patch("/api/v2/experiments/%d" % secret, json={"canread": {"base": 30, "users": []}}, headers=world.h("bea"))
    assert client.get("/api/v2/experiments/%d" % secret, headers=world.h("alice")).status_code in (403, 404)


def test_a_site_wide_key_reaches_every_team_as_c59_allows(client, world, secret):
    r = client.get("/api/v2/experiments/%d" % secret, headers=world.h("sys_site"))
    assert r.status_code == 200 and MARK in r.text


def test_the_two_cross_team_levels_open_the_record_only_while_they_are_on_and_are_off_in_this_test(client, world, secret):
    """The deliberate difference: with the base set to 40 team A reads team B's record, so the tests above prove the
    base, not luck. Off again, it is closed."""
    r = client.patch("/api/v2/experiments/%d" % secret, json={"canread": {"base": 40}}, headers=world.h("bea"))
    assert r.status_code == 200, r.text
    try:
        assert MARK in client.get("/api/v2/experiments/%d" % secret, headers=world.h("alice")).text
    finally:
        client.patch("/api/v2/experiments/%d" % secret, json={"canread": {"base": 30}}, headers=world.h("bea"))
    assert client.get("/api/v2/experiments/%d" % secret, headers=world.h("alice")).status_code in (403, 404)
