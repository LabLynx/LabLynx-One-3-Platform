# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""The published API behaves as the catalog and its list of reproduced behaviors say, judged on the Platform alone (#103 R41,
replacing the comparison with another product's answers; John Jones, Home task 1222, question 573).

One probe for each behavior docs/design/divergences.json records as reproduced (Q01 to Q16), written from the sentence
the catalog gives, plus the catalog's error envelope, creation answer, field names and the team-group list's form
(GRP-01). Each probe runs on a scratch Platform and says what it expects from the sentence; no answer of any other product
is read, stored or compared. The divergences' own tests are the files named in the map beside this one."""
import json
import re
import time

import pytest

from oap.api import deps  # noqa: F401  (the app's own modules load first)

REC = "/api/v2/experiments"


def _new(client, world, who="alice", **body):
    r = client.post(REC, json=body or {"title": "t"}, headers=world.h(who))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1]), r


def _get(client, world, eid, who="alice"):
    r = client.get("%s/%d" % (REC, eid), headers=world.h(who))
    assert r.status_code == 200, r.text
    return r.json()


def _catalog_questions():
    with open(__file__.replace("tests/unit/test_r111_r41_published_api.py", "docs/design/divergences.json"),
              encoding="utf-8") as fh:
        return dict(json.load(fh)["reproduced"])


def test_every_reproduced_behavior_has_a_probe_here():
    ids = set(_catalog_questions())
    mine = {m.group(1).upper() for m in (re.match(r"test_(q\d\d)_", n) for n in globals()) if m}
    assert ids == mine, (sorted(ids - mine), sorted(mine - ids))


def test_q01_canread_canwrite_canbook_and_metadata_are_json_text(client, world):
    eid, _ = _new(client, world, title="q01")
    d = _get(client, world, eid)
    for f in ("canread", "canwrite"):
        assert isinstance(d[f], str) and set(json.loads(d[f])) == {"base", "teams", "users", "teamgroups"}
    assert isinstance(d["metadata"], str) or d["metadata"] is None
    r = client.patch("%s/%d" % (REC, eid), json={"metadata": json.dumps({"extra_fields": {}})}, headers=world.h("alice"))
    assert r.status_code == 200 and isinstance(r.json()["metadata"], str)


def test_q02_creation_is_201_with_a_location_and_an_empty_body(client, world):
    eid, r = _new(client, world, title="q02")
    assert r.status_code == 201 and r.content == b""
    assert r.headers["location"].endswith("%s/%d" % (REC, eid))


def test_q03_delete_is_soft_and_a_deleted_record_accepts_only_restore(client, world):
    eid, _ = _new(client, world, title="q03")
    assert client.delete("%s/%d" % (REC, eid), headers=world.h("alice")).status_code == 204
    assert _get(client, world, eid)["state"] == 3
    rows = client.get(REC, params={"limit": 200, "state": "1,2,3"}, headers=world.h("alice")).json()
    assert eid not in [x["id"] for x in client.get(REC, params={"limit": 200}, headers=world.h("alice")).json()]
    assert eid in [x["id"] for x in rows]
    r = client.patch("%s/%d" % (REC, eid), json={"title": "changed"}, headers=world.h("alice"))
    assert r.status_code >= 400 and _get(client, world, eid)["title"] == "q03"
    r = client.patch("%s/%d" % (REC, eid), json={"action": "restore"}, headers=world.h("alice"))
    assert r.status_code == 200 and _get(client, world, eid)["state"] == 1


def test_q04_lock_toggles_signing_does_not_lock_and_a_locked_record_can_still_be_signed(client, world):
    eid, _ = _new(client, world, title="q04")
    for want in (1, 0, 1):
        assert client.patch("%s/%d" % (REC, eid), json={"action": "lock"}, headers=world.h("alice")).status_code == 200
        assert _get(client, world, eid)["locked"] == want
    # a locked record is still signed: the sign action is not refused for being locked
    r = client.patch("%s/%d" % (REC, eid), json={"action": "sign", "passphrase": "x" * 20, "meaning": "m"},
                     headers=world.h("alice"))
    assert r.status_code != 423
    eid2, _ = _new(client, world, title="q04b")
    client.patch("%s/%d" % (REC, eid2), json={"action": "sign", "passphrase": "x" * 20, "meaning": "m"},
                 headers=world.h("alice"))
    assert _get(client, world, eid2)["locked"] == 0


def test_q05_extended_is_the_search_parameter_and_one_means_contains_one(client, world):
    a, _ = _new(client, world, title="q05 has x1y inside")
    b, _ = _new(client, world, title="q05 has xzy inside")
    got = [x["id"] for x in client.get(REC, params={"extended": "x1y", "limit": 500}, headers=world.h("alice")).json()]
    assert got == [a]                                                # a bare token is a substring, not a number
    one = [x["id"] for x in client.get(REC, params={"extended": "1", "limit": 500}, headers=world.h("alice")).json()]
    assert a in one                                                  # extended=1 means 'contains 1'


def test_q06_empty_title_is_untitled_empty_rating_is_zero_empty_custom_id_clears(client, world):
    eid, _ = _new(client, world, title="q06")
    client.patch("%s/%d" % (REC, eid), json={"rating": 3, "custom_id": 7001}, headers=world.h("alice"))
    r = client.patch("%s/%d" % (REC, eid), json={"title": "", "rating": "", "custom_id": ""}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    d = _get(client, world, eid)
    assert d["title"] == "Untitled" and d["rating"] == 0 and d["custom_id"] in (None, "")


def test_q07_duplicate_appends_i_copies_tags_body_dates_today_and_files_only_on_request(client, world):
    eid, _ = _new(client, world, title="q07", body="the body")
    client.post("%s/%d/tags" % (REC, eid), json={"tag": "q07tag"}, headers=world.h("alice"))
    r = client.post("%s/%d" % (REC, eid), json={"action": "duplicate", "copyFiles": False}, headers=world.h("alice"))
    assert r.status_code == 201
    d = _get(client, world, int(r.headers["location"].rsplit("/", 1)[-1]))
    assert d["title"] == "q07 I" and d["body"] == "the body"
    assert [t["tag"] for t in d["tags_decoded"]] == ["q07tag"]
    import datetime as dt
    import zoneinfo
    assert str(d["date"]).replace("-", "")[:8] == dt.datetime.now(zoneinfo.ZoneInfo("America/Chicago")).strftime("%Y%m%d")
    assert d["uploads"] == []


def test_q08_group_membership_is_userid_and_how_and_an_action_field_is_ignored(client, world):
    team = world.teams["A"]
    r = client.post("/api/v2/teams/%d/teamgroups" % team, json={"name": "q08"}, headers=world.h("admin"))
    assert r.status_code == 201
    gid = int(r.headers["location"].rsplit("/", 1)[-1])
    uid = world.users["alice"]
    url = "/api/v2/teams/%d/teamgroups/%d" % (team, gid)
    r = client.patch(url, json={"userid": uid, "how": "add", "action": "rm"}, headers=world.h("admin"))
    assert r.status_code == 200, r.text
    got = client.get("/api/v2/teams/%d/teamgroups" % team, headers=world.h("admin")).json()
    assert uid in [int(u["userid"]) for u in got[str(gid)]["users"]]
    r = client.patch(url, json={"userid": uid, "how": "rm"}, headers=world.h("admin"))
    assert r.status_code == 200
    got = client.get("/api/v2/teams/%d/teamgroups" % team, headers=world.h("admin")).json()
    assert str(uid) not in json.dumps(got[str(gid)]["users"])


def test_q09_tags_belong_to_a_team_and_an_unknown_tag_is_made_in_the_records_team(client, world, pool):
    eid, _ = _new(client, world, title="q09")
    r = client.post("%s/%d/tags" % (REC, eid), json={"tag": "q09-new-tag"}, headers=world.h("alice"))
    assert r.status_code == 201
    with pool.tx() as tx:
        teams = tx.all("SELECT team_id FROM oap.tags WHERE tag = 'q09-new-tag'")
    assert [t["team_id"] for t in teams] == [world.teams["A"]]


def test_q10_comments_are_edited_and_deleted_by_their_author_unless_immutable(client, world):
    eid, _ = _new(client, world, title="q10")
    base = "%s/%d/comments" % (REC, eid)
    r = client.post(base, json={"comment": "first"}, headers=world.h("alice"))
    assert r.status_code == 201
    cid = int(r.headers["location"].rsplit("/", 1)[-1])
    assert client.patch("%s/%d" % (base, cid), json={"comment": "edited"}, headers=world.h("alice")).status_code == 200
    assert client.get("%s/%d" % (base, cid), headers=world.h("alice")).json()["comment"] == "edited"
    assert client.delete("%s/%d" % (base, cid), headers=world.h("alice")).status_code == 204
    assert cid not in [c["id"] for c in client.get(base, headers=world.h("alice")).json()]
    r = client.post(base, json={"comment": "fixed", "immutable": 1}, headers=world.h("alice"))
    cid = int(r.headers["location"].rsplit("/", 1)[-1])
    assert client.patch("%s/%d" % (base, cid), json={"comment": "x"}, headers=world.h("alice")).status_code >= 400
    assert client.delete("%s/%d" % (base, cid), headers=world.h("alice")).status_code >= 400


def test_q11_a_team_with_members_or_records_cannot_be_deleted(client, world):
    r = client.delete("/api/v2/teams/%d" % world.teams["A"], headers=world.h("sys"))
    assert r.status_code == 400 and r.json()["message"] == "The team is not empty! Aborting deletion!"


def test_q12_the_instance_mail_test_answers_400_when_no_mail_server_is_set(client, world):
    r = client.post("/api/v2/instance", json={"action": "test", "email": "x@example.com"}, headers=world.h("sys"))
    assert r.status_code == 400 and r.json()["message"].startswith("Could not send email!")


def test_q13_times_are_written_in_the_sites_time_zone(client, world):
    eid, _ = _new(client, world, title="q13")
    d = _get(client, world, eid)
    for v in (d["created_at"], d["modified_at"]):
        assert re.match(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$", v), v
    import datetime as dt
    import zoneinfo
    now = dt.datetime.now(zoneinfo.ZoneInfo("America/Chicago")).replace(tzinfo=None)
    made = dt.datetime.strptime(d["created_at"], "%Y-%m-%d %H:%M:%S")
    assert abs((now - made).total_seconds()) < 300


def test_q14_errors_use_the_envelope_and_an_unknown_endpoint_lists_the_endpoints(client, world):
    r = client.get("%s/999999" % REC, headers=world.h("alice"))
    assert r.status_code == 404 and set(r.json()) == {"code", "message", "description"}
    r = client.get("/api/v2/no-such-endpoint", headers=world.h("alice"))
    assert r.status_code == 400 and set(r.json()) == {"code", "message", "description"}
    assert "experiments" in json.dumps(r.json())


def test_q15_info_reports_the_api_revision_and_the_platform_version(client, world):
    from oap import __version__
    d = client.get("/api/v2/info", headers=world.h("alice")).json()
    assert d["compatibility_api_version"] == "5.6.12" and d["oap_version"] == __version__


def test_q16_a_record_read_carries_its_whole_changelog_in_arrival_order(client, world):
    eid, _ = _new(client, world, title="q16")
    for i in range(3):
        client.patch("%s/%d" % (REC, eid), json={"title": "q16 v%d" % i}, headers=world.h("alice"))
    log = _get(client, world, eid)["changelog"]
    assert [x["content"] for x in log if x["target"] == "title"] == ["q16 v2", "q16 v1", "q16 v0"]
    assert log[-1]["target"] == "created"                 # the whole history, from the record's making
    ids = [x["id"] for x in log]                          # each row carries the id that makes the order explicit
    assert ids == sorted(ids, reverse=True) and len(set(ids)) == len(ids)


def test_the_team_group_list_is_an_object_keyed_by_group_id_and_an_empty_list_when_none(client, world):
    team = world.teams["B"]
    assert client.get("/api/v2/teams/%d/teamgroups" % team, headers=world.h("bea")).json() == []
    got = client.get("/api/v2/teams/%d/teamgroups" % world.teams["A"], headers=world.h("alice")).json()
    assert isinstance(got, dict) and str(world.group) in got
    assert {"id", "name", "users", "team"} <= set(got[str(world.group)])


def test_a_response_may_add_fields_but_never_drops_a_catalogs_field(client, world):
    eid, _ = _new(client, world, title="fields")
    d = _get(client, world, eid)
    row = client.get(REC, params={"limit": 5}, headers=world.h("alice")).json()[0]
    for f in ("id", "title", "custom_id", "date", "category", "status", "team", "rating", "userid", "locked", "state",
              "canread", "canwrite", "tags", "fullname", "team_name"):
        assert f in row, f
    for f in ("body", "metadata", "changelog", "comments", "steps", "uploads", "elabid", "sharelink"):
        assert f in d, f
