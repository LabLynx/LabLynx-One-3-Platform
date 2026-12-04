# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths keep the earlier product's names
"""ASVS V3.4.4 (security findings, SE13): every answer the platform sends carries X-Content-Type-Options: nosniff.

Before this, only file downloads and a few routes set it, so a browser could guess a type for any other answer. Now
the one place every answer passes through sets it: a JSON answer, a refusal (401, 403, 404), a validation error (422),
an unknown address, a page and a download all carry it, and a route's own value is never doubled.
"""


def _answers(client, world, eid):
    yield "json list", client.get("/api/v2/experiments", headers=world.h("alice"))
    yield "json record", client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice"))
    yield "csv export", client.get("/api/v2/experiments", params={"format": "csv"}, headers=world.h("alice"))
    yield "not signed in", client.get("/api/v2/experiments")
    yield "another team's record", client.get("/api/v2/experiments/%d" % eid, headers=world.h("bea"))
    yield "no such record", client.get("/api/v2/experiments/999999999", headers=world.h("alice"))
    yield "unknown address", client.get("/no/such/address")
    yield "bad body", client.post("/api/v2/experiments", content=b"{not json", headers=dict(
        world.h("alice"), **{"Content-Type": "application/json"}))
    yield "health", client.get("/oap/health")


def test_every_kind_of_answer_carries_nosniff(client, world):
    r = client.post("/api/v2/experiments", json={"title": "nosniff"}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    missing = []
    for what, r in _answers(client, world, eid):
        values = r.headers.get_list("x-content-type-options")
        if values != ["nosniff"]:
            missing.append((what, r.status_code, values))
    assert not missing, missing
