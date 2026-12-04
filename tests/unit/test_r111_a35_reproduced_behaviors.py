# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server (no network, no other product)
# oap-vocabulary: compatibility-api - drives the Compatibility API's records, tags, comments, groups and team paths
"""A35 for 3 alone (#103 R111, R41, R11, R13): the endpoint catalog is the platform's routes, and each reproduced behavior
of the published API (Appendix C, Q01 to Q16, docs/design/divergences.json) answers as its sentence says.

* The endpoint catalog lists every route the running platform serves and nothing it does not (the promise list's own
  check, tools/oap_promise_list.py, which reads the catalog and the running route table).
* One probe for each of Q01 to Q16 runs on a scratch platform and asserts what the catalog's sentence says; a sentence
  with no probe here fails the file.
* Purchase requests (PRC-01 listing, PRC-02 change, PRC-03 cancel) are proved by test_plan1_rulings.py and
  test_review_r2_records.py where they stand.
The divergences D01 to D33 and S01 to S02 are listed in the same record; each is proved by the test named for it in the
map's note, and the ones with no test of their own yet are listed there as still owed. Nothing is read from, or compared
with, any other system.
"""
import copy
import importlib.util
import json
import os
import re

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
_spec = importlib.util.spec_from_file_location("oap_promise_list", os.path.join(REPO, "tools", "oap_promise_list.py"))
P = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P)


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rstrip("/").rsplit("/", 1)[-1])


def _reproduced():
    with open(os.path.join(REPO, "docs", "design", "divergences.json"), encoding="utf-8") as fh:
        return dict((q[0], q[1]) for q in json.load(fh)["reproduced"])


# ------------------------------------------------------------------------------------------------ the route table
def test_the_catalog_lists_every_route_the_platform_serves_and_nothing_it_does_not():
    _doc, problems = P.build()
    assert problems == []


def test_planted_a_catalog_missing_a_served_route_or_listing_an_unserved_one_is_found(tmp_path, monkeypatch):
    with open(P.CATALOG, encoding="utf-8") as fh:
        catalog = json.load(fh)
    short = tmp_path / "short.json"
    short.write_text(json.dumps([e for e in catalog if e["id"] != "TAG-01"]))
    monkeypatch.setattr(P, "CATALOG", str(short))
    assert any("is served and not in the catalog" in p for p in P.build()[1])
    extra = tmp_path / "extra.json"
    extra.write_text(json.dumps(catalog + [dict(catalog[0], id="ZZ-99", method="GET", path="/api/v2/no-such-route-here")]))
    monkeypatch.setattr(P, "CATALOG", str(extra))
    assert any("ZZ-99" in p and "not served" in p for p in P.build()[1])


# ------------------------------------------------------------------------------------------------------ Q01 to Q16
@pytest.fixture(scope="module")
def rec(client, world):
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "Q probe", "body": "<p>body</p>"}, headers=h))
    return eid


def test_q01_the_permission_fields_and_metadata_are_json_text(client, world, rec):
    h = world.h("alice")
    assert client.patch("/api/v2/experiments/%d" % rec, json={"metadata": {"extra_fields": {
        "Lot": {"type": "text", "value": "L-1"}}}}, headers=h).status_code == 200
    row = client.get("/api/v2/experiments/%d" % rec, headers=h).json()
    for f in ("canread", "canwrite", "metadata"):
        assert isinstance(row[f], str) and isinstance(json.loads(row[f]), (dict, list)), f
    item = _id(client.post("/api/v2/items", json={"title": "Q01 item"}, headers=world.h("alice")))
    assert isinstance(client.get("/api/v2/items/%d" % item, headers=world.h("alice")).json()["canbook"], str)


def test_q02_creation_answers_201_with_a_location_and_an_empty_body(client, world):
    r = client.post("/api/v2/experiments", json={"title": "Q02"}, headers=world.h("alice"))
    assert r.status_code == 201 and r.text == "" and re.search(r"/experiments/\d+$", r.headers["location"])
    r = client.post("/api/v2/teams/current/experiments_status", json={"name": "Q02 status", "color": "29AEB9"},
                    headers=world.h("admin"))
    assert r.status_code == 201 and r.text == "" and r.headers["location"]
    ids = [_id(client.post("/api/v2/experiments", json={"title": "Q02 batch %d" % i}, headers=world.h("alice"))) for i in range(2)]
    for i in ids:
        assert client.post("/api/v2/experiments/%d/tags" % i, json={"tag": "q02-batch-tag"}, headers=world.h("alice")).status_code == 201
    tag_id = client.get("/api/v2/experiments/%d/tags" % ids[0], headers=world.h("admin")).json()[0]["tag_id"]
    r = client.post("/api/v2/batch", json={"action": "archive", "tags": [tag_id]}, headers=world.h("admin"))
    assert r.status_code == 201 and r.text == "" and r.headers["location"].endswith("/batch/2")    # a count in the id position


def test_q03_delete_is_soft_and_a_deleted_record_accepts_only_restore(client, world):
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "Q03 soft delete word-q03"}, headers=h))
    assert client.delete("/api/v2/experiments/%d" % eid, headers=h).status_code == 204
    read = client.get("/api/v2/experiments/%d" % eid, headers=h)
    assert read.status_code == 200 and read.json()["state"] == 3
    assert eid not in {x["id"] for x in client.get("/api/v2/experiments", params={"limit": 100}, headers=h).json()}
    assert eid not in {x["id"] for x in client.get("/api/v2/experiments", params={"q": "word-q03"}, headers=h).json()}
    assert client.patch("/api/v2/experiments/%d" % eid, json={"title": "no"}, headers=h).status_code >= 400
    assert client.patch("/api/v2/experiments/%d" % eid, json={"action": "restore"}, headers=h).status_code == 200
    assert client.get("/api/v2/experiments/%d" % eid, headers=h).json()["state"] == 1


def test_q04_lock_toggles_and_a_locked_record_refuses_edits(client, world):
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "Q04"}, headers=h))
    url = "/api/v2/experiments/%d" % eid
    assert client.patch(url, json={"action": "lock"}, headers=h).status_code == 200
    assert client.get(url, headers=h).json()["locked"] == 1
    assert client.patch(url, json={"title": "changed"}, headers=h).status_code == 423
    assert client.patch(url, json={"action": "lock"}, headers=h).status_code == 200
    assert client.get(url, headers=h).json()["locked"] == 0


def test_q05_extended_is_the_search_parameter_and_1_searches_for_1(client, world, rec):
    got = {x["id"] for x in client.get("/api/v2/experiments", params={"extended": "1", "limit": 100},
                                        headers=world.h("alice")).json()}
    with_one = {x["id"] for x in client.get("/api/v2/experiments", params={"q": "1", "limit": 100},
                                             headers=world.h("alice")).json()}
    assert got == with_one


def test_q06_empty_title_rating_and_custom_id(client, world):
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "Q06"}, headers=h))
    url = "/api/v2/experiments/%d" % eid
    assert client.patch(url, json={"rating": 3, "custom_id": 55}, headers=h).status_code == 200
    assert client.patch(url, json={"title": "", "rating": "", "custom_id": ""}, headers=h).status_code == 200
    row = client.get(url, headers=h).json()
    assert row["title"] == "Untitled" and row["rating"] == 0 and row["custom_id"] is None


def test_q07_duplicate_copies_and_dates_the_copy_today(client, world):
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "Q07 source", "body": "<p>kept</p>"}, headers=h))
    url = "/api/v2/experiments/%d" % eid
    assert client.patch(url, json={"date": "2020-01-02"}, headers=h).status_code == 200
    _id(client.post(url + "/tags", json={"tag": "q07-tag"}, headers=h))
    _id(client.post(url + "/steps", json={"body": "step one"}, headers=h))
    _id(client.post(url + "/uploads", files={"file": ("q07.txt", b"data", "text/plain")}, headers=h))
    plain = _id(client.post(url, json={"action": "duplicate"}, headers=h))
    with_files = _id(client.post(url, json={"action": "duplicate", "copyFiles": True}, headers=h))
    a = client.get("/api/v2/experiments/%d" % plain, headers=h).json()
    assert a["title"] == "Q07 source I" and "kept" in a["body"] and a["date"] != "2020-01-02"
    assert "q07-tag" in (a["tags"] or "")
    assert [s["body"] for s in client.get("/api/v2/experiments/%d/steps" % plain, headers=h).json()] == ["step one"]
    assert client.get("/api/v2/experiments/%d/uploads" % plain, headers=h).json() == []
    assert len(client.get("/api/v2/experiments/%d/uploads" % with_files, headers=h).json()) == 1


def test_q08_group_membership_is_userid_and_how_and_an_action_is_ignored(client, world):
    A = world.teams["A"]
    gid = _id(client.post("/api/v2/teams/%d/teamgroups" % A, json={"name": "Q08 group"}, headers=world.h("admin")))
    r = client.patch("/api/v2/teams/%d/teamgroups/%d" % (A, gid),
                     json={"userid": world.users["alice"], "how": "add", "action": "ignored"}, headers=world.h("admin"))
    assert r.status_code == 200
    groups = client.get("/api/v2/teams/%d/teamgroups" % A, headers=world.h("admin")).json()
    assert world.users["alice"] in [u["userid"] if isinstance(u, dict) else u for u in groups[str(gid)]["users"]]


def test_q09_a_tag_belongs_to_a_team_and_an_unknown_one_is_made_in_the_records_team(client, world, pool):
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "Q09"}, headers=h))
    assert client.post("/api/v2/experiments/%d/tags" % eid, json={"tag": "q09-brand-new"}, headers=h).status_code == 201
    with pool.tx(readonly=True) as tx:
        row = tx.one("SELECT team_id FROM oap.tags WHERE tag = 'q09-brand-new'")
    assert row["team_id"] == world.teams["A"]
    other = _id(client.post("/api/v2/experiments", json={"title": "Q09 b"}, headers=world.h("bea")))
    assert client.post("/api/v2/experiments/%d/tags" % other, json={"tag": "q09-brand-new"},
                       headers=world.h("bea")).status_code == 201
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(DISTINCT team_id) FROM oap.tags WHERE tag = 'q09-brand-new'") == 2


def test_q10_comments_are_edited_and_deleted_by_their_author_unless_immutable(client, world):
    h, other = world.h("alice"), world.h("bob")
    eid = _id(client.post("/api/v2/experiments", json={"title": "Q10"}, headers=h))
    url = "/api/v2/experiments/%d/comments" % eid
    cid = _id(client.post(url, json={"comment": "first"}, headers=h))
    assert client.patch("%s/%d" % (url, cid), json={"comment": "edited"}, headers=h).status_code == 200
    assert client.patch("%s/%d" % (url, cid), json={"comment": "theirs"}, headers=other).status_code in (403, 404)
    assert client.delete("%s/%d" % (url, cid), headers=h).status_code == 204
    assert cid not in [c["id"] for c in client.get(url, headers=h).json()]
    imm = _id(client.post(url, json={"comment": "fixed", "immutable": True}, headers=h))
    assert client.patch("%s/%d" % (url, imm), json={"comment": "x"}, headers=h).status_code == 403
    assert client.delete("%s/%d" % (url, imm), headers=h).status_code == 403


def test_q11_a_team_with_members_or_records_is_not_deleted(client, world):
    tid = _id(client.post("/api/v2/teams", json={"name": "Q11 team"}, headers=world.h("sys")))
    _id(client.post("/api/v2/users", json={"email": "q11@example.com", "firstname": "Q", "lastname": "Eleven", "team": tid},
                    headers=world.h("sys")))
    r = client.delete("/api/v2/teams/%d" % tid, headers=world.h("sys"))
    assert r.status_code == 400 and r.json()["message"] == "The team is not empty! Aborting deletion!"


def test_q12_the_mail_test_answers_400_when_no_mail_server_is_set(client, world):
    r = client.post("/api/v2/instance", json={"action": "test", "email": "q12@example.com"}, headers=world.h("sys"))
    assert r.status_code == 400 and r.json()["message"].startswith("Could not send email!")


def test_q13_times_are_written_in_the_sites_time_zone_as_year_month_day_hour_minute_second(client, world, rec):
    row = client.get("/api/v2/experiments/%d" % rec, headers=world.h("alice")).json()
    for f in ("created_at", "modified_at"):
        assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", row[f]), f
    import datetime as dt
    from zoneinfo import ZoneInfo
    now = dt.datetime.now(ZoneInfo("America/Chicago"))
    made = dt.datetime.strptime(row["created_at"], "%Y-%m-%d %H:%M:%S")
    assert abs((now.replace(tzinfo=None) - made).total_seconds()) < 3600       # the site's zone, not UTC


def test_q14_errors_use_the_envelope_and_an_unknown_endpoint_lists_the_endpoints(client, world):
    r = client.get("/api/v2/experiments/999999999", headers=world.h("alice"))
    assert r.status_code == 404 and set(r.json()) >= {"code", "message", "description"} and r.json()["code"] == 404
    r = client.get("/api/v2/no-such-endpoint", headers=world.h("alice"))
    assert r.status_code == 400 and set(r.json()) >= {"code", "message", "description"}
    assert "experiments" in json.dumps(r.json())


def test_q15_info_reports_the_mirrored_revision_and_the_platforms_own_version(client, world):
    r = client.get("/api/v2/info", headers=world.h("alice"))
    assert r.status_code == 200
    assert r.json()["compatibility_api_version"] == "5.6.12" and r.json()["oap_version"]


def test_q16_a_record_read_carries_its_changelog_and_rows_sharing_a_second_keep_arrival_order(client, world):
    h = world.h("alice")
    eid = _id(client.post("/api/v2/experiments", json={"title": "Q16"}, headers=h))
    url = "/api/v2/experiments/%d" % eid
    for t in ("Q16 one", "Q16 two", "Q16 three"):
        assert client.patch(url, json={"title": t}, headers=h).status_code == 200
    log = client.get(url, headers=h).json()["changelog"]
    assert len(log) >= 4 and all("id" in e for e in log)
    stamps = [e.get("created_at") for e in log]
    same = [e for e in log if e.get("created_at") == stamps[0]]
    ids = [e["id"] for e in same]
    assert ids == sorted(ids) or ids == sorted(ids, reverse=True)       # one stated order inside a second, by the explicit id


def test_every_reproduced_behavior_has_a_probe_here():
    probes = {n for n in globals() if re.match(r"test_q\d\d_", n)}
    named = {re.match(r"test_(q\d\d)_", n).group(1).upper() for n in probes}
    assert named == set(_reproduced()), named ^ set(_reproduced())
