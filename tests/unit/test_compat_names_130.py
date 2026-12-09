# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths and status codes keep their shape; this file proves the renamed fields
"""#130 R2: the Compatibility API is LabLynx's own. GET /info answers compatibility_api_version and
compatibility_api_version_int, the same values as before (5.6.12 and 50612), and the two fields under the other
product's name are not in the answer; the unknown procurement state is refused as "Invalid value for the procurement
state.", with the same status code. The other product's name is built from bytes here, so this file holds none of it."""
from oap.records import kinds as K

OLD = bytes.fromhex("656c6162667477").decode() + "_version"
PR = "/api/v2/teams/%s/procurement_requests/%s"


def test_info_answers_lablynx_field_names_with_the_same_values(client, world):
    r = client.get("/api/v2/info", headers=world.h("alice"))
    assert r.status_code == 200
    j = r.json()
    assert j["compatibility_api_version"] == "5.6.12" and j["compatibility_api_version_int"] == 50612
    assert OLD not in j and OLD + "_int" not in j, sorted(j)
    assert not [k for k in j if bytes.fromhex("656c6162").decode() in k.lower()], sorted(j)


def test_an_unknown_procurement_state_is_refused_in_lablynx_words(client, world, pool):
    r = client.post("/api/v2/items", json={"title": "procured thing"}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    item = int(r.headers["location"].rsplit("/", 1)[-1])
    with pool.tx() as tx:
        rid = tx.val("SELECT rid FROM oap.records WHERE id = :i AND kind_id = :k", i=item, k=K.KINDS["items"].id)
        pid = tx.val("INSERT INTO oap.procurement_requests (team_id, requester_id, rid, qty_ordered) "
                     "VALUES (:t, :u, :r, 3) RETURNING id", t=world.teams["A"], u=world.users["alice"], r=rid)
    r = client.patch(PR % (world.teams["A"], pid), json={"state": 25}, headers=world.h("admin"))
    assert r.status_code == 400
    assert "Invalid value for the procurement state." in r.text
