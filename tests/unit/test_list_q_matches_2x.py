# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""The list search `q` matches what the earlier product's matches. Proved on 2.x in team 111 on 2026-11-09, by
records whose title and body held no such word: a word held only by a tag finds nothing, a word held only by an
extra-field value finds nothing, the custom id is found, the elabid is found (whole or its start), and a date is
found as text ("2019-03"). Title and body are found."""
import json


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _found(client, h, word):
    r = client.get("/api/v2/experiments", params={"q": word, "limit": 50}, headers=h)
    assert r.status_code == 200, r.text
    return {x["id"] for x in r.json()}


def test_q_matches_title_body_date_custom_id_elabid_but_not_tags_or_extra_fields(client, world):
    h = world.h("alice")
    by_tag = _id(client.post("/api/v2/experiments", json={"title": "probe one", "body": "nothing"}, headers=h))
    client.post("/api/v2/experiments/%d/tags" % by_tag, json={"tag": "zqtagwordx"}, headers=h)
    by_extra = _id(client.post("/api/v2/experiments", json={"title": "probe two", "body": "nothing"}, headers=h))
    assert client.patch("/api/v2/experiments/%d" % by_extra, headers=h, json={"metadata": json.dumps(
        {"extra_fields": {"f": {"type": "text", "value": "zqextrawordx"}}})}).status_code == 200
    by_custom = _id(client.post("/api/v2/experiments", json={"title": "probe three", "body": "nothing"}, headers=h))
    assert client.patch("/api/v2/experiments/%d" % by_custom, json={"custom_id": 42424242}, headers=h).status_code == 200
    by_title = _id(client.post("/api/v2/experiments", json={"title": "zqtitlewordx", "body": "nothing"}, headers=h))
    by_body = _id(client.post("/api/v2/experiments", json={"title": "probe four", "body": "zqbodywordx"}, headers=h))
    by_date = _id(client.post("/api/v2/experiments", json={"title": "probe five", "body": "nothing"}, headers=h))
    assert client.patch("/api/v2/experiments/%d" % by_date, json={"date": "2019-03-17"}, headers=h).status_code == 200

    assert _found(client, h, "zqtagwordx") == set()                 # 2.x: a tag is not searched by q
    assert _found(client, h, "zqextrawordx") == set()               # 2.x: an extra-field value is not searched by q
    assert by_custom in _found(client, h, "42424242")
    elabid = client.get("/api/v2/experiments/%d" % by_tag, headers=h).json()["elabid"]
    assert by_tag in _found(client, h, elabid) and by_tag in _found(client, h, elabid[:12])
    assert by_title in _found(client, h, "zqtitlewordx")
    assert by_body in _found(client, h, "zqbodywordx")
    assert by_date in _found(client, h, "2019-03")
