# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server (no network, no other product)
# oap-vocabulary: compatibility-api - drives the Compatibility API's records, lookups, links, events, keys and people paths
"""A35 for 3 alone (#103 R111, R41): for each divergence of docs/design/divergences.json a probe shows the platform doing
what was asked. Only the platform's own answers are asserted, the ones the record's own "what the platform does" column
states; nothing is read from, or compared with, any other system.

Each probe is named for its divergence. A divergence the file has no probe for is named in OWED_ELSEWHERE with the test that
proves it, and a divergence in neither place fails the file, so none is left out silently."""
import json
import os
import re

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

# divergence: the test, elsewhere in this repository, that proves what the platform does
ELSEWHERE = {
    "D16": "tests/unit/test_r111_a35_reproduced_behaviors.py::test_q10_comments_are_edited_and_deleted_by_their_author_unless_immutable",
    "D24": "tests/unit/test_lookup_order.py::test_the_four_lists_come_back_in_the_teams_own_order",
    "D26": "tests/unit/test_charter_v11_gaps.py::test_a61_a_batch_over_a_locked_record_answers_423_and_changes_nothing",
    "D31": "tests/unit/test_r111_a84_list_parameters.py::test_a_mistyped_list_answers_400_and_changes_nothing",
    "D32": "tests/unit/test_measured_answers.py::test_a_list_with_nothing_stored_comes_back_by_last_change",
    "D14": "tests/unit/test_signing.py::test_signing_stores_a_verifiable_archive_and_an_immutable_comment",
    "D21": "tests/unit/test_history.py::test_extrafield_update_adds_missing_field_d21",
    "D22": "tests/unit/test_storage_idp.py::test_refresh_through_the_api_and_the_job",
    "D23": "tests/unit/test_site_admin.py::test_batch_is_atomic_audited_and_admin_only",
    "D25": "tests/unit/test_signing.py::test_signing_stores_a_verifiable_archive_and_an_immutable_comment",
    "S01": "tests/unit/test_admin_api_gaps.py::test_every_secret_can_be_set_and_no_get_route_answers_it",
    "S02": "tests/unit/test_admin_api_gaps.py::test_the_list_never_carries_a_key_or_its_hash",
}


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rstrip("/").rsplit("/", 1)[-1])


def _new(client, world, title="D probe", who="alice", kind="experiments"):
    return "/api/v2/%s/%d" % (kind, _id(client.post("/api/v2/%s" % kind, json={"title": title}, headers=world.h(who))))


def test_d01_a_date_is_cleared_by_an_empty_value_or_null(client, world):
    h, url = world.h("alice"), _new(client, world)
    for clear in ("", None):
        assert client.patch(url, json={"date": "2026-04-01"}, headers=h).status_code == 200
        assert client.patch(url, json={"date": clear}, headers=h).status_code == 200
        assert client.get(url, headers=h).json()["date"] in (None, "")


def test_d02_an_item_availability_is_written(client, world):
    h, url = world.h("alice"), _new(client, world, kind="items")
    for v in (0, 1):
        assert client.patch(url, json={"available": v}, headers=h).status_code == 200
        assert client.get(url, headers=h).json()["available"] == v


def test_d03_d04_ordering_title_and_color_of_a_status_are_written(client, world):
    h = world.h("admin")
    sid = _id(client.post("/api/v2/teams/current/experiments_status", json={"name": "D03 s", "color": "29AEB9"}, headers=h))
    url = "/api/v2/teams/current/experiments_status/%d" % sid
    assert client.patch(url, json={"ordering": 7}, headers=h).status_code == 200
    assert client.patch(url, json={"title": "D04 renamed", "color": "FF0000"}, headers=h).status_code == 200
    row = next(x for x in client.get("/api/v2/teams/current/experiments_status", headers=h).json() if x["id"] == sid)
    assert (row["ordering"], row["title"], row["color"].upper()) == (7, "D04 renamed", "FF0000")


def test_d05_a_lookup_is_created_with_name_or_with_title(client, world):
    h = world.h("admin")
    for key in ("name", "title"):
        sid = _id(client.post("/api/v2/teams/current/experiments_categories", json={key: "D05 by " + key, "color": "29AEB9"},
                              headers=h))
        rows = client.get("/api/v2/teams/current/experiments_categories", headers=h).json()
        assert next(x for x in rows if x["id"] == sid)["title"] == "D05 by " + key


def test_d06_a_template_takes_the_team_when_the_caller_administers_it_and_is_refused_otherwise(client, world):
    A = world.teams["A"]
    r = client.post("/api/v2/experiments_templates", json={"title": "D06 t", "team": A}, headers=world.h("admin"))
    assert r.status_code == 201
    assert client.post("/api/v2/experiments_templates", json={"title": "D06 t2", "team": world.teams["B"]},
                       headers=world.h("alice")).status_code == 403
    assert client.post("/api/v2/experiments_templates", json={"title": "D06 t3", "team": world.teams["B"]},
                       headers=world.h("admin")).status_code == 403


def test_d07_reads_follow_the_permission_engine_not_the_keys_team(client, world):
    url = _new(client, world, "D07 readable")
    assert client.get(url, headers=world.h("bea")).status_code in (403, 404)               # team B's key, a team A record
    assert client.patch(url, json={"canread": json.dumps({"base": 50, "teams": [], "users": [], "teamgroups": []})},
                        headers=world.h("alice")).status_code == 200
    assert client.get(url, headers=world.h("bea")).status_code == 200


def test_d08_d09_metadata_is_cleared_by_null_and_accepted_as_an_object_or_as_text(client, world):
    h, url = world.h("alice"), _new(client, world)
    meta = {"extra_fields": {"Lot": {"type": "text", "value": "L-9"}}}
    assert client.patch(url, json={"metadata": meta}, headers=h).status_code == 200
    assert client.patch(url, json={"metadata": json.dumps(meta)}, headers=h).status_code == 200
    assert json.loads(client.get(url, headers=h).json()["metadata"])["extra_fields"]["Lot"]["value"] == "L-9"
    assert client.patch(url, json={"metadata": None}, headers=h).status_code == 200
    assert client.get(url, headers=h).json()["metadata"] in (None, "")
    before = len(client.get(url, headers=h).json()["changelog"])
    assert client.patch(url, json={"metadata": "{not json"}, headers=h).status_code == 400
    assert len(client.get(url, headers=h).json()["changelog"]) == before                   # no history row on failure


def test_d10_a_patch_of_several_fields_applies_all_or_none_and_names_the_bad_field(client, world):
    h, url = world.h("alice"), _new(client, world, "D10 before")
    r = client.patch(url, json={"title": "D10 after", "rating": 9}, headers=h)
    assert r.status_code == 400 and "rating" in r.text
    assert client.get(url, headers=h).json()["title"] == "D10 before"
    assert client.patch(url, json={"title": "D10 after", "rating": 4}, headers=h).status_code == 200
    row = client.get(url, headers=h).json()
    assert (row["title"], row["rating"]) == ("D10 after", 4)


@pytest.mark.parametrize("body", ({"date": "0000-00-00"}, {"date": "not-a-date"}, {"rating": 9}, {"rating": "9"},
                                  {"rating": "abc"}, {"custom_id": "abc"}), ids=lambda b: "%s=%s" % next(iter(b.items())))
def test_d11_d12_d13_a_value_that_cannot_be_kept_answers_400_and_changes_nothing(client, world, body):
    h, url = world.h("alice"), _new(client, world)
    assert client.patch(url, json={"rating": 2, "custom_id": 7}, headers=h).status_code == 200
    before = client.get(url, headers=h).json()
    r = client.patch(url, json=body, headers=h)
    assert r.status_code == 400 and r.json()["message"], r.text
    after = client.get(url, headers=h).json()
    assert (after["rating"], after["custom_id"], after["date"]) == (before["rating"], before["custom_id"], before["date"])


def test_d15_a_link_is_made_by_the_path_form_and_by_each_body_form(client, world):
    h = world.h("alice")
    src = _new(client, world, "D15 source")
    a, b, c = (_new(client, world, "D15 t%d" % i) for i in range(3))
    tid = lambda u: int(u.rsplit("/", 1)[-1])
    assert client.post(src + "/experiments_links/%d" % tid(a), json={}, headers=h).status_code == 201
    assert client.post(src + "/experiments_links", json={"id": tid(b)}, headers=h).status_code == 201
    assert client.post(src + "/experiments_links", json={"target": tid(c)}, headers=h).status_code == 201
    got = {x["entityid"] if "entityid" in x else x["id"] for x in client.get(src + "/experiments_links", headers=h).json()}
    assert {tid(a), tid(b), tid(c)} <= got


def test_d18_deleting_an_already_deleted_record_answers_204(client, world):
    h, url = world.h("alice"), _new(client, world)
    assert client.delete(url, headers=h).status_code == 204
    assert client.delete(url, headers=h).status_code == 204


def test_d19_limit_and_offset_are_honored_on_users_and_all_users_come_back_without_them(client, world):
    h = world.h("sys")
    every = client.get("/api/v2/users", headers=h).json()
    assert len(every) >= 6
    assert len(client.get("/api/v2/users", params={"limit": 2}, headers=h).json()) == 2
    assert [u["userid"] for u in client.get("/api/v2/users", params={"limit": 2, "offset": 2}, headers=h).json()] == \
        [u["userid"] for u in every[2:4]]


def test_d28_limit_nb_takes_1_to_255_and_only_the_person_changes_their_own(client, world):
    me = "/api/v2/users/%d" % world.users["alice"]
    for ok in (1, 255):
        assert client.patch(me, json={"limit_nb": ok}, headers=world.h("alice")).status_code == 200
    for bad in (0, 256, -1, "abc"):
        assert client.patch(me, json={"limit_nb": bad}, headers=world.h("alice")).status_code == 400, bad
    assert client.patch(me, json={"limit_nb": 20}, headers=world.h("sys")).status_code in (400, 403)
    assert client.patch(me, json={"limit_nb": 15}, headers=world.h("alice")).status_code == 200


def test_d30_a_new_key_is_answered_in_the_body_under_no_store_and_never_in_an_address(client, world):
    r = client.post("/api/v2/apikeys", json={"name": "D30 key", "canwrite": 0}, headers=world.h("alice"))
    assert r.status_code == 201
    assert "no-store" in r.headers.get("cache-control", "")
    key = r.json()["key"] if "key" in r.json() else r.text.strip()
    assert key and key not in r.headers.get("location", "")


def _two_team_user(client, world, email):
    uid = _id(client.post("/api/v2/users", json={"email": email, "firstname": "D", "lastname": "Probe",
                                                 "team": world.teams["A"]}, headers=world.h("sys")))
    assert client.patch("/api/v2/users/%d" % uid, json={"action": "add", "team": world.teams["C"]},
                        headers=world.h("sys")).status_code == 200
    return uid


def _teams(client, world, uid):
    return {t["id"]: t for t in client.get("/api/v2/users/%d" % uid, headers=world.h("sys")).json()["teams"]}


def test_d17_a_key_may_be_made_for_a_team_the_caller_belongs_to_and_for_no_other(client, world, pool):
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t) ON CONFLICT DO NOTHING",
               u=world.users["bea"], t=world.teams["C"])
    h = world.h("bea")
    assert client.post("/api/v2/apikeys", json={"name": "D17 mine", "canwrite": 0, "team": world.teams["A"]}, headers=h
                       ).status_code in (400, 403)
    r = client.post("/api/v2/apikeys", json={"name": "D17 member", "canwrite": 0, "team": world.teams["C"]}, headers=h)
    assert r.status_code == 201, r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT team_id FROM oap.api_keys WHERE name = 'D17 member'") == world.teams["C"]


@pytest.mark.parametrize("start,end", (("2030-01-01T00:00:00", "2030-01-02T00:00:00"),
                                       ("2030-01-01 00:00:00", "2030-01-02 00:00:00")), ids=("iso", "plain"))
def test_d20_event_times_are_accepted_as_iso_8601_and_as_year_month_day_hour_minute_second(client, world, start, end):
    r = client.get("/api/v2/events", params={"start": start, "end": end}, headers=world.h("alice"))
    assert r.status_code == 200, r.text


def test_d27_an_archive_acts_on_the_team_named_and_unarchive_works(client, world):
    uid = _two_team_user(client, world, "d27@example.com")
    A, C = world.teams["A"], world.teams["C"]
    h = world.h("sys")
    assert client.patch("/api/v2/users/%d" % uid, json={"action": "archive", "team": A}, headers=h).status_code == 200
    assert (_teams(client, world, uid)[A]["is_archived"], _teams(client, world, uid)[C]["is_archived"]) == (1, 0)
    assert client.patch("/api/v2/users/%d" % uid, json={"action": "unarchive", "team": A}, headers=h).status_code == 200
    assert _teams(client, world, uid)[A]["is_archived"] == 0


def test_d29_a_bad_target_or_content_is_400_is_owner_0_clears_it_and_a_removed_person_leaves_the_groups(client, world):
    uid = _two_team_user(client, world, "d29@example.com")
    A, h = world.teams["A"], world.h("sys")
    url = "/api/v2/users/%d" % uid
    for body in ({"target": "nonsense", "content": 1}, {"target": "is_owner", "content": "abc"}):
        assert client.patch(url, json=dict(body, action="patchuser2team", team=A), headers=h).status_code == 400
    assert client.patch(url, json={"action": "patchuser2team", "team": A, "target": "is_owner", "content": 1},
                        headers=h).status_code == 200
    assert _teams(client, world, uid)[A]["is_owner"] == 1
    assert client.patch(url, json={"action": "patchuser2team", "team": A, "target": "is_owner", "content": 0},
                        headers=h).status_code == 200
    assert _teams(client, world, uid)[A]["is_owner"] == 0
    gid = _id(client.post("/api/v2/teams/%d/teamgroups" % A, json={"name": "D29 group"}, headers=world.h("admin")))
    assert client.patch("/api/v2/teams/%d/teamgroups/%d" % (A, gid), json={"userid": uid, "how": "add"},
                        headers=world.h("admin")).status_code == 200
    assert client.patch(url, json={"action": "unreference", "team": A}, headers=h).status_code == 200
    group = client.get("/api/v2/teams/%d/teamgroups" % A, headers=world.h("admin")).json()[str(gid)]
    assert uid not in [u["userid"] if isinstance(u, dict) else u for u in group["users"]]


def test_d33_the_compound_list_holds_only_the_compounds_of_the_persons_own_teams(client, world):
    mine = _id(client.post("/api/v2/compounds", json={"name": "D33 mine", "cas_number": "64-17-5"}, headers=world.h("alice")))
    theirs = _id(client.post("/api/v2/compounds", json={"name": "D33 theirs", "cas_number": "67-56-1"}, headers=world.h("bea")))
    ids = {c["id"] for c in client.get("/api/v2/compounds", params={"limit": 500}, headers=world.h("alice")).json()}
    assert mine in ids and theirs not in ids


def test_every_divergence_has_a_probe_here_or_a_test_named_for_it():
    with open(os.path.join(REPO, "docs", "design", "divergences.json"), encoding="utf-8") as fh:
        ids = [row[0] for row in json.load(fh)["divergences"]]
    here = set()
    for name, obj in list(globals().items()):
        m = re.match(r"test_((?:d\d\d_)+)", name)
        if m:
            here |= {x.upper() for x in re.findall(r"d\d\d", m.group(1))}
    missing = [i for i in ids if i not in here and i not in ELSEWHERE]
    assert missing == [], missing
    for node in ELSEWHERE.values():
        path, _s, fn = node.partition("::")
        with open(os.path.join(REPO, path), encoding="utf-8") as fh:
            assert "def %s(" % fn in fh.read(), node

