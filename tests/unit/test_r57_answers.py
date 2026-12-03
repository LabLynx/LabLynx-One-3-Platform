# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives record lists and reads through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's
"""What a list row and a record carry where the catalog is silent."""
import pytest


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["Location"].rstrip("/").rsplit("/", 1)[1])


@pytest.fixture(scope="module")
def tagged(client, world):
    h = world.h("bob")
    rid = _id(client.post("/api/v2/experiments", json={"title": "tags run in text order"}, headers=h))
    for tag in ("rsp-zebra", "rsp-apple", "rsp-mango"):
        assert client.post("/api/v2/experiments/%d/tags" % rid, json={"tag": tag}, headers=h).status_code < 300
    return rid


def _row(client, world, rid):
    rows = client.get("/api/v2/experiments", params={"limit": 100}, headers=world.h("bob")).json()
    return next(r for r in rows if r["id"] == rid)


def test_rsp1_a_row_joins_its_tags_in_text_order(client, world, tagged):
    row = _row(client, world, tagged)
    assert row["tags"] == "rsp-apple|rsp-mango|rsp-zebra"
    assert [t["tag"] for t in row["tags_decoded"]] == ["rsp-apple", "rsp-mango", "rsp-zebra"]
    by_text = {t["tag"]: t["id"] for t in client.get("/api/v2/teams/%d/tags" % world.teams["A"], headers=world.h("bob")).json()}
    assert row["tags_id"] == ",".join(str(by_text[t["tag"]]) for t in row["tags_decoded"])


def test_rsp2_sharelink_points_at_the_api(client, world, tagged):
    link = client.get("/api/v2/experiments/%d" % tagged, headers=world.h("bob")).json()["sharelink"]
    assert link.endswith("/api/v2/experiments/%d" % tagged) and "://" in link


@pytest.mark.parametrize("code, page", [("experiments", "experiments"), ("items", "database"), ("experiments_templates", "templates"),
                                        ("items_types", "resources-templates")])
def test_rsp3_page_goes_by_kind(client, world, code, page):
    h = world.h("admin")
    rid = _id(client.post("/api/v2/%s" % code, json={"title": "page of %s" % code}, headers=h))
    assert client.get("/api/v2/%s/%d" % (code, rid), headers=h).json()["page"] == page


def test_rsp4_a_list_stops_at_the_persons_stored_limit(client, world):
    """The order, and what a list with nothing stored does, are in test_measured_answers.py."""
    h = world.h("alice")
    for n in range(20):
        _id(client.post("/api/v2/experiments", json={"title": "listed %d" % n}, headers=h))
    assert client.patch("/api/v2/users/me", json={"limit_nb": 7}, headers=h).status_code == 200
    try:
        assert len(client.get("/api/v2/experiments", headers=h).json()) == 7
    finally:
        client.patch("/api/v2/users/me", json={"limit_nb": 15}, headers=h)


def test_rsp4_scope_3_unless_the_persons_preference_says_otherwise(client, world):
    theirs = _id(client.post("/api/v2/experiments", json={"title": "another person's, readable by the team"}, headers=world.h("bob")))
    h = world.h("alice")

    def listed():
        return [r["id"] for r in client.get("/api/v2/experiments", params={"limit": 1000}, headers=h).json()]
    assert theirs in listed()                                    # scope 3: everything readable
    assert client.patch("/api/v2/users/me", json={"scope_experiments": 1}, headers=h).status_code == 200
    try:
        assert theirs not in listed()                            # scope 1: the person's own
    finally:
        client.patch("/api/v2/users/me", json={"scope_experiments": 3}, headers=h)
