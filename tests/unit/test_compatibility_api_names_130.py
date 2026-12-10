# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""[#130 R2] The Compatibility API is LabLynx's own: GET /info answers compatibility_api_version and
compatibility_api_version_int (5.6.12 and 50612), and an unknown procurement state is refused as "Invalid value for the
procurement state." Its routes and status codes are unchanged (work list D.4436). The text check of every view and file
(#130 A2, check_oap_vocabulary.py --strict) is the workspace's; this file proves the API's own answers."""
from oap.records import kinds as K

PR = "/api/v2/teams/%s/procurement_requests/%s"


def test_info_answers_the_compatibility_api_version_in_both_forms(client, world):
    r = client.get("/api/v2/info", headers=world.h("alice"))
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["compatibility_api_version"] == "5.6.12"
    assert d["compatibility_api_version_int"] == 50612
    # every key that names a version is LabLynx's: the Compatibility API's, LabLynx OAP's own, or LabLynx OAP's former
    # occ_ name, answered beside it until settings.OLD_NAMES_UNTIL (api/old_names.py)
    versions = {k for k in d if k.endswith("_version") or k.endswith("_version_int")}
    assert all(k.startswith(("compatibility_api_", "oap_", "occ_")) for k in versions), sorted(versions)


def test_an_unknown_procurement_state_is_refused_in_lablynx_words(client, world, pool):
    r = client.post("/api/v2/items", json={"title": "procured thing"}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    item = int(r.headers["location"].rsplit("/", 1)[-1])
    with pool.tx() as tx:
        rid = tx.val("SELECT rid FROM oap.records WHERE id = :i AND kind_id = :k", i=item, k=K.KINDS["items"].id)
        pid = tx.val("INSERT INTO oap.procurement_requests (team_id, requester_id, rid, qty_ordered) "
                     "VALUES (:t, :u, :r, 3) RETURNING id", t=world.teams["A"], u=world.users["alice"], r=rid)
    r = client.patch(PR % (world.teams["A"], pid), json={"state": 999}, headers=world.h("admin"))
    assert r.status_code == 400, r.text
    assert r.json()["message"] == "Invalid value for the procurement state.", r.text
