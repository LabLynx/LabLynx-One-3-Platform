# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""A proof run found fields 2.x gives on one record that the Platform left out.

Read live from demo 2.x on 2026-11-10, GET only: experiments/6647, items/2520,
experiments_templates/113, items_types/27 and experiments/17381.

* metadata_decoded: the metadata as a JSON object, on a record whose metadata is set; absent when it is not.
* booking_hourly_rate_notax and _tax as text with two decimals ("0.00"), booking_hourly_rate_currency a
  number, on a resource; not on a resource template.
* canbook_base_human beside canbook_base (resources and resource templates).
* canread_target_base and canwrite_target_base (numbers) and their _human words, on both kinds of template.
None of them is on a list row, as in 2.x."""
import json


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


META = {"lablynx": {"extra_fields_groups": [{"id": 4, "name": "Machine"}]},
        "extra_fields": {"Line": {"type": "text", "value": "Line 3", "group_id": 4, "position": 5, "description": ""}}}


def test_metadata_decoded_on_a_record_with_metadata_only(client, world):
    h = world.h("admin")
    for kind in ("experiments", "items", "experiments_templates", "items_types"):
        rid = _id(client.post("/api/v2/%s" % kind, json={"title": "F2 %s" % kind}, headers=h))
        bare = client.get("/api/v2/%s/%d" % (kind, rid), headers=h).json()
        assert bare["metadata"] is None and "metadata_decoded" not in bare, kind
        r = client.patch("/api/v2/%s/%d" % (kind, rid), json={"metadata": json.dumps(META)}, headers=h)
        assert r.status_code == 200, (kind, r.text)
        got = client.get("/api/v2/%s/%d" % (kind, rid), headers=h).json()
        assert got["metadata_decoded"] == META, kind
        assert json.loads(got["metadata"]) == got["metadata_decoded"], kind
        rows = client.get("/api/v2/%s" % kind, headers=h).json()
        assert all("metadata_decoded" not in x for x in rows), kind


def test_booking_hourly_rate_on_a_resource(client, world, pool):
    h = world.h("admin")
    plain = _id(client.post("/api/v2/items", json={"title": "F3 plain"}, headers=h))
    got = client.get("/api/v2/items/%d" % plain, headers=h).json()
    assert got["booking_hourly_rate_notax"] == "0.00" and got["booking_hourly_rate_tax"] == "0.00"
    assert got["booking_hourly_rate_currency"] == 0
    rated = _id(client.post("/api/v2/items", json={"title": "F3 rated"}, headers=h))
    with pool.tx() as tx:
        rid = tx.val("SELECT rid FROM oap.records WHERE kind_id = 2 AND id = :i", i=rated)
        # resource_booking is a view over app storage since 0050 (D.5805): replace the row, as ON CONFLICT did
        tx.run("DELETE FROM oap.resource_booking WHERE rid = :r", r=rid)
        tx.run("INSERT INTO oap.resource_booking (rid, booking_hourly_rate_notax, booking_hourly_rate_tax, "
               "booking_hourly_rate_currency) VALUES (:r, 12.5, 15, 2)", r=rid)
    got = client.get("/api/v2/items/%d" % rated, headers=h).json()
    assert (got["booking_hourly_rate_notax"], got["booking_hourly_rate_tax"], got["booking_hourly_rate_currency"]) \
        == ("12.50", "15.00", 2)
    tpl = _id(client.post("/api/v2/items_types", json={"title": "F3 template"}, headers=h))
    assert "booking_hourly_rate_notax" not in client.get("/api/v2/items_types/%d" % tpl, headers=h).json()
    rows = client.get("/api/v2/items", headers=h).json()
    assert all("booking_hourly_rate_notax" not in x for x in rows)


def test_permission_words_and_target_bases(client, world, pool):
    h = world.h("admin")
    item = _id(client.post("/api/v2/items", json={"title": "F4 resource"}, headers=h))
    got = client.get("/api/v2/items/%d" % item, headers=h).json()
    assert got["canbook_base_human"] == {10: "Only the owner", 20: "Only owner and admins",
                                         30: "Only members of the team", 40: "Every connected user",
                                         50: "Anyone with the link"}[got["canbook_base"]]
    exp = _id(client.post("/api/v2/experiments", json={"title": "F4 experiment"}, headers=h))
    got = client.get("/api/v2/experiments/%d" % exp, headers=h).json()
    assert "canbook_base_human" not in got and "canread_target_base" not in got
    for kind, kind_id in (("experiments_templates", 3), ("items_types", 4)):
        tid = _id(client.post("/api/v2/%s" % kind, json={"title": "F4 %s" % kind}, headers=h))
        with pool.tx() as tx:             # as the migration carries 2.x's columns: base 30 to read, 20 to write
            tx.run("UPDATE oap.records SET canread_target = CAST(:r AS jsonb), canwrite_target = CAST(:w AS jsonb) "
                   "WHERE kind_id = :k AND id = :i", k=kind_id, i=tid,
                   r=json.dumps({"base": 30, "teams": [], "users": [], "teamgroups": []}),
                   w=json.dumps({"base": 20, "teams": [], "users": [], "teamgroups": []}))
        got = client.get("/api/v2/%s/%d" % (kind, tid), headers=h).json()
        assert (got["canread_target_base"], got["canread_target_base_human"]) == (30, "Only members of the team"), kind
        assert (got["canwrite_target_base"], got["canwrite_target_base_human"]) == (20, "Only owner and admins"), kind
        r = client.patch("/api/v2/%s/%d" % (kind, tid), json={"canread_target": json.dumps(
            {"base": 10, "teams": [], "users": [], "teamgroups": []})}, headers=h)
        assert r.status_code == 200, r.text
        got = client.get("/api/v2/%s/%d" % (kind, tid), headers=h).json()
        assert (got["canread_target_base"], got["canread_target_base_human"]) == (10, "Only the owner"), kind
    tpl = _id(client.post("/api/v2/items_types", json={"title": "F4 bookable template"}, headers=h))
    got = client.get("/api/v2/items_types/%d" % tpl, headers=h).json()
    if got.get("canbook_base") is not None:
        assert got["canbook_base_human"]


def test_booking_hourly_rate_is_written_by_a_patch_as_2x_documents(client, world, pool):
    """2.x's published API document (apidoc/v2/openapi.yaml, PatchItem = entity_editable + item_editable)
    lists booking_hourly_rate_notax and _tax (numbers, minimum 0) and booking_hourly_rate_currency (0 to 9) as fields
    a PATCH /items/{id} changes; 2.x stores the prices as decimal(10,2) unsigned. The resource template's PATCH does
    not list them. Each change is one audit row, like every other field."""
    h = world.h("admin")
    rid = _id(client.post("/api/v2/items", json={"title": "hourly rate"}, headers=h))
    r = client.patch("/api/v2/items/%d" % rid, json={"booking_hourly_rate_notax": 12.5, "booking_hourly_rate_tax": "15",
                                                      "booking_hourly_rate_currency": 7}, headers=h)
    assert r.status_code == 200, r.text
    assert (r.json()["booking_hourly_rate_notax"], r.json()["booking_hourly_rate_tax"],
            r.json()["booking_hourly_rate_currency"]) == ("12.50", "15.00", 7)
    got = client.get("/api/v2/items/%d" % rid, headers=h).json()
    assert (got["booking_hourly_rate_notax"], got["booking_hourly_rate_tax"], got["booking_hourly_rate_currency"]) \
        == ("12.50", "15.00", 7)
    with pool.tx() as tx:
        targets = [x["target"] for x in tx.all(
            "SELECT target FROM oap.audit_events WHERE category = 'record.update' AND kind_id = 2 AND record_id = :i",
            i=rid)]
    assert sorted(t for t in targets if t.startswith("booking_hourly")) == [
        "booking_hourly_rate_currency", "booking_hourly_rate_notax", "booking_hourly_rate_tax"]
    for bad in ({"booking_hourly_rate_notax": -1}, {"booking_hourly_rate_tax": "abc"},
                {"booking_hourly_rate_notax": 100000000}, {"booking_hourly_rate_currency": 10},
                {"booking_hourly_rate_currency": -1}, {"booking_hourly_rate_currency": "x"}):
        r = client.patch("/api/v2/items/%d" % rid, json=bad, headers=h)
        assert r.status_code == 400, (bad, r.status_code, r.text)
    got = client.get("/api/v2/items/%d" % rid, headers=h).json()
    assert (got["booking_hourly_rate_notax"], got["booking_hourly_rate_currency"]) == ("12.50", 7)
    tpl = _id(client.post("/api/v2/items_types", json={"title": "hourly template"}, headers=h))
    r = client.patch("/api/v2/items_types/%d" % tpl, json={"booking_hourly_rate_notax": 1}, headers=h)
    assert r.status_code == 400, r.text
    exp = _id(client.post("/api/v2/experiments", json={"title": "hourly experiment"}, headers=h))
    assert client.patch("/api/v2/experiments/%d" % exp, json={"booking_hourly_rate_tax": 1}, headers=h).status_code == 400


def test_a_procurement_price_is_a_price_2x_can_hold(client, world):
    """2.x holds proc_price_notax and _tax as decimal(10,2) unsigned: a negative, endless or too-large price is refused,
    and a price is kept to the cent."""
    h = world.h("admin")
    rid = _id(client.post("/api/v2/items", json={"title": "procurement price"}, headers=h))
    for bad in (-1, "-0.5", "nan", "inf", 1e9):
        r = client.patch("/api/v2/items/%d" % rid, json={"proc_price_notax": bad}, headers=h)
        assert r.status_code == 400, (bad, r.status_code, r.text)
    r = client.patch("/api/v2/items/%d" % rid, json={"proc_price_tax": "12.345"}, headers=h)
    assert r.status_code == 200, r.text
    assert float(client.get("/api/v2/items/%d" % rid, headers=h).json()["proc_price_tax"]) == 12.35
