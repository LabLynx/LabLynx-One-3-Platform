# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""A record the caller may not see answers 403, as 2.x does; a record that does not exist answers 404.

Decided 2026-11-10: match 2.x, 'forbidden' (403). Read on 2.x the same day: an
existing record of another team answers {"code":403,"message":"Sorry, you are not allowed to perform that action.",
"description":""} on the record and every read under it, and on a booking; an id that does not exist answers
{"code":404,"message":"Nothing to show with this id","description":""}. The proof run found the platform answering
404 for 24 records that exist. A request confined to one team (a team-scope acting key, a job) still answers another
team's record as one that does not exist: the permission rules say so, and this ruling does not change them.
"""
import datetime as dt

import pytest

FORBIDDEN = {"code": 403, "message": "Sorry, you are not allowed to perform that action.", "description": ""}
NOT_FOUND = {"code": 404, "message": "Nothing to show with this id", "description": ""}
KINDS = ("experiments", "items", "experiments_templates", "items_types")


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _when(days, hour):
    d = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).replace(hour=hour, minute=0, second=0,
                                                                             microsecond=0)
    return d.isoformat()


@pytest.fixture(scope="module")
def team_a(client, world):
    """One record of each kind in team A, readable by its members (base 30), with a comment, a step, an attachment,
    a revision, a tag and a link on the experiment; a booking on a bookable resource; a compound."""
    h = world.h("alice")
    out = {}
    for kind in KINDS:
        owner = world.h("admin") if kind == "items_types" else h      # a team admin makes a resource template
        rid = _id(client.post("/api/v2/%s" % kind, json={"title": "refusal %s" % kind}, headers=owner))
        r = client.patch("/api/v2/%s/%d" % (kind, rid), json={"canread": {"base": 30}, "canwrite": {"base": 10}},
                         headers=owner)
        assert r.status_code == 200, r.text
        out[kind] = rid
    eid = out["experiments"]
    out["comment"] = _id(client.post("/api/v2/experiments/%d/comments" % eid, json={"comment": "c"}, headers=h))
    out["step"] = _id(client.post("/api/v2/experiments/%d/steps" % eid, json={"body": "s"}, headers=h))
    out["upload"] = _id(client.post("/api/v2/experiments/%d/uploads" % eid,
                                    files={"file": ("a.txt", b"refusal bytes\n", "text/plain")}, headers=h))
    for body in ("first body long enough to keep", "second body, long enough to make a revision"):
        assert client.patch("/api/v2/experiments/%d" % eid, json={"body": body}, headers=h).status_code == 200
    revs = client.get("/api/v2/experiments/%d/revisions" % eid, headers=h).json()
    assert revs, "the fixture needs a revision"
    out["revision"] = revs[0]["id"]
    assert client.post("/api/v2/experiments/%d/tags" % eid, json={"tag": "refusal"}, headers=h).status_code == 201
    assert client.post("/api/v2/experiments/%d/items_links/%d" % (eid, out["items"]), headers=h).status_code == 201
    ha = world.h("admin")
    iid = _id(client.post("/api/v2/items", json={"title": "Bookable refusal"}, headers=ha))
    assert client.patch("/api/v2/items/%d" % iid, json={"is_bookable": 1}, headers=ha).status_code == 200
    out["event"] = _id(client.post("/api/v2/events/%d" % iid, json={"start": _when(2, 10), "end": _when(2, 11),
                                                                     "title": "Run"}, headers=h))
    out["compound"] = _id(client.post("/api/v2/compounds", json={"name": "Refusal ethanol"}, headers=h))
    return out


def _reads(t):
    eid = t["experiments"]
    paths = []
    for kind in KINDS:
        rid = t[kind]
        paths += ["/api/v2/%s/%d" % (kind, rid), "/api/v2/%s/%d/tags" % (kind, rid),
                  "/api/v2/%s/%d/steps" % (kind, rid), "/api/v2/%s/%d/comments" % (kind, rid),
                  "/api/v2/%s/%d/revisions" % (kind, rid), "/api/v2/%s/%d/uploads" % (kind, rid),
                  "/api/v2/%s/%d/experiments_links" % (kind, rid), "/api/v2/%s/%d/items_links" % (kind, rid),
                  "/api/v2/%s/%d/request_actions" % (kind, rid)]
    paths += ["/api/v2/experiments/%d/comments/%d" % (eid, t["comment"]),
              "/api/v2/experiments/%d/revisions/%d" % (eid, t["revision"]),
              "/api/v2/experiments/%d/uploads/%d" % (eid, t["upload"]),
              "/api/v2/experiments/%d/uploads/%d?format=binary" % (eid, t["upload"]),
              "/api/v2/experiments/%d?format=csv" % eid,
              "/api/v2/event/%d" % t["event"],
              "/api/v2/compounds/%d" % t["compound"]]
    return paths


def test_another_teams_record_answers_403_with_2x_body(client, world, team_a):
    """bea (team B) reads team A's records: every read answers 2.x's 403, byte for byte."""
    wrong = []
    for path in _reads(team_a):
        r = client.get(path, headers=world.h("bea"))
        if r.status_code != 403 or r.json() != FORBIDDEN:
            wrong.append((path, r.status_code, r.text[:120]))
    assert not wrong, wrong


def test_a_person_in_no_team_and_a_sysadmin_without_access_get_403(client, world, team_a):
    for who in ("out", "sys"):
        r = client.get("/api/v2/experiments/%d" % team_a["experiments"], headers=world.h(who))
        assert (r.status_code, r.json()) == (403, FORBIDDEN), (who, r.text)


def test_the_platforms_own_changelog_answers_403_too(client, world, team_a):
    entry = team_a["experiments"]
    r = client.get("/api/v2/oap/entries/%d/changelog" % entry, headers=world.h("bea"))
    assert (r.status_code, r.json()) == (403, FORBIDDEN), r.text


def test_a_member_who_may_not_read_gets_the_same_403(client, world):
    """Inside the team the answer was already 403; it now carries 2.x's words as well."""
    h = world.h("alice")
    rid = _id(client.post("/api/v2/experiments", json={"title": "owner only"}, headers=h))
    assert client.patch("/api/v2/experiments/%d" % rid, json={"canread": {"base": 10}}, headers=h).status_code == 200
    r = client.get("/api/v2/experiments/%d" % rid, headers=world.h("bob"))
    assert (r.status_code, r.json()) == (403, FORBIDDEN), r.text


def test_a_record_that_does_not_exist_answers_404_with_2x_body(client, world):
    for path in ("/api/v2/experiments/999999999", "/api/v2/items/999999999", "/api/v2/experiments_templates/999999999",
                 "/api/v2/items_types/999999999", "/api/v2/experiments/999999999/comments",
                 "/api/v2/experiments/999999999/uploads", "/api/v2/experiments/999999999/steps",
                 "/api/v2/experiments/999999999/revisions", "/api/v2/experiments/999999999/experiments_links",
                 "/api/v2/items/999999999/tags", "/api/v2/event/999999999", "/api/v2/compounds/999999999"):
        r = client.get(path, headers=world.h("bea"))
        assert (r.status_code, r.json()) == (404, NOT_FOUND), (path, r.text)


def test_writes_on_another_teams_record_answer_403(client, world, team_a):
    eid = team_a["experiments"]
    h = world.h("bea")
    for method, path, body in (("PATCH", "/api/v2/experiments/%d" % eid, {"title": "x"}),
                               ("POST", "/api/v2/experiments/%d/comments" % eid, {"comment": "x"}),
                               ("POST", "/api/v2/experiments/%d/tags" % eid, {"tag": "x"}),
                               ("DELETE", "/api/v2/experiments/%d" % eid, None),
                               ("PATCH", "/api/v2/event/%d" % team_a["event"], {"target": "title", "title": "x"}),
                               ("PATCH", "/api/v2/compounds/%d" % team_a["compound"], {"name": "x"})):
        r = client.request(method, path, json=body, headers=h)
        assert r.status_code == 403, (method, path, r.text)
    assert client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice")).json()["title"] == "refusal experiments"


def test_a_member_still_reads_every_route(client, world, team_a):
    bad = [(p, r.status_code) for p in _reads(team_a) for r in [client.get(p, headers=world.h("bob"))]
           if r.status_code != 200]
    assert not bad, bad
