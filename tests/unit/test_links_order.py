# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""(The fix is commit 4dc334591.) A record's linked records, and the records that link to
it, come in 2.x's order: by category title, a record with no category first, then by date,
then by title. Until that fix the Platform listed them by title alone, which reads in another order here."""


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _world(client, h):
    """Two resource categories and five resources whose order by title differs from 2.x's order."""
    zeta = _id(client.post("/api/v2/teams/current/items_categories", json={"name": "D1797 Zeta", "color": "29AEB9"}, headers=h))
    alpha = _id(client.post("/api/v2/teams/current/items_categories", json={"name": "D1797 Alpha", "color": "29AEB9"}, headers=h))
    made = {}
    for key, title, cat, date in (("none", "D1797 B", None, "2026-05-01"), ("alpha_late_z", "D1797 Z", alpha, "2026-03-01"),
                                  ("alpha_late_a", "D1797 A", alpha, "2026-03-01"), ("alpha_early", "D1797 M", alpha, "2026-01-01"),
                                  ("zeta", "D1797 Aa", zeta, "2025-01-01")):
        rid = _id(client.post("/api/v2/items", json={"title": title}, headers=h))
        body = {"date": date}
        if cat is not None:
            body["category"] = cat
        assert client.patch("/api/v2/items/%d" % rid, json=body, headers=h).status_code == 200
        made[key] = rid
    # 2.x's order: no category first, then category title (Alpha before Zeta), then date, then title
    want = [made[k] for k in ("none", "alpha_early", "alpha_late_a", "alpha_late_z", "zeta")]
    by_title = [made[k] for k in ("alpha_late_a", "zeta", "none", "alpha_early", "alpha_late_z")]
    assert want != by_title
    return made, want


def test_a_records_links_come_in_2x_order(client, world):
    h = world.h("admin")
    made, want = _world(client, h)
    eid = _id(client.post("/api/v2/experiments", json={"title": "D1797 links"}, headers=h))
    for rid in reversed(list(made.values())):          # linked in another order than the one read back
        assert client.post("/api/v2/experiments/%d/items_links/%d" % (eid, rid), headers=h).status_code < 300
    got = [x["entityid"] for x in client.get("/api/v2/experiments/%d/items_links" % eid, headers=h).json()]
    assert got == want, got
    rec = client.get("/api/v2/experiments/%d" % eid, headers=h).json()
    assert [x["entityid"] for x in rec["items_links"]] == want


def test_the_records_that_link_to_one_come_in_2x_order(client, world):
    h = world.h("admin")
    made, want = _world(client, h)
    target = _id(client.post("/api/v2/items", json={"title": "D1797 target"}, headers=h))
    for rid in made.values():
        assert client.post("/api/v2/items/%d/items_links/%d" % (rid, target), headers=h).status_code < 300
    rec = client.get("/api/v2/items/%d" % target, headers=h).json()
    got = [x["entityid"] for x in rec["related_items_links"]]
    assert got == want, got
