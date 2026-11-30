# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""A record created without a template takes the person's default editor, as 2.x does.

With use_markdown 1 a new experiment is content type 2 (Markdown); with 0 it is 1 (HTML). A record created from a
template takes the template's content type, and a content_type in the request still wins."""


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _ct(client, h, kind, rid):
    return client.get("/api/v2/%s/%d" % (kind, rid), headers=h).json()["content_type"]


def test_a_new_record_takes_the_persons_default_editor(client, world):
    h = world.h("admin")
    try:
        assert client.patch("/api/v2/users/me", json={"use_markdown": 1}, headers=h).status_code == 200
        for kind in ("experiments", "items", "experiments_templates"):
            rid = _id(client.post("/api/v2/%s" % kind, json={"title": "editor md %s" % kind}, headers=h))
            assert _ct(client, h, kind, rid) == 2, kind
        rid = _id(client.post("/api/v2/experiments", json={"title": "editor asked", "content_type": 1}, headers=h))
        assert _ct(client, h, "experiments", rid) == 1
        assert client.patch("/api/v2/users/me", json={"use_markdown": 0}, headers=h).status_code == 200
        rid = _id(client.post("/api/v2/experiments", json={"title": "editor html"}, headers=h))
        assert _ct(client, h, "experiments", rid) == 1
    finally:
        client.patch("/api/v2/users/me", json={"use_markdown": 0}, headers=h)


def test_a_record_from_a_template_takes_the_templates_content_type(client, world):
    h = world.h("admin")
    tpl = _id(client.post("/api/v2/experiments_templates", json={"title": "editor tpl", "content_type": 2}, headers=h))
    assert _ct(client, h, "experiments_templates", tpl) == 2
    rid = _id(client.post("/api/v2/experiments", json={"title": "editor from tpl", "template": tpl}, headers=h))
    assert _ct(client, h, "experiments", rid) == 2
