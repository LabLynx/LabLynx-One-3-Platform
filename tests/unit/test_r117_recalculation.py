# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R117 (#9 R2, R25, R40, R81): when a reader who can't open a linked record changes an input, LabLynx OAP works
out every affected result from the record's frozen copies in the same save, and the reader still sees only
'unavailable'; with no frozen copy, or with Calculated Fields off for the team, nothing is worked out. A field with no
number is answered with value null and its state, never a number beside a state."""
import json

import pytest


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[1])


USED = "[fx-used: Material > Minimum tensile strength = 250 MPa on 2026-08-25]"


def _meta(link_id, frozen=True):
    return {"extra_fields": {
        "Material": {"type": "items", "value": str(link_id)},
        "Force": {"type": "number", "value": "100"},
        "Strength": {"type": "number", "value": "250",
                     "description": "[fx: Material > Minimum tensile strength * 1 -> MPa, 0 dp]" +
                                    (" " + USED if frozen else "")},
        "Ratio": {"type": "number", "value": "2.5",
                  "description": "[fx: Material > Minimum tensile strength / Force -> 1 dp]"},
        "Twice": {"type": "number", "value": "5.0", "description": "[fx: Ratio * 2 -> 1 dp]"},
        "Plain": {"type": "number", "value": "200", "description": "[fx: Force * 2 -> N, 0 dp]"}}}


@pytest.fixture
def setup(client, world, pool):
    """An experiment in team A that alice may write, linked to a material only bea (team B) can open."""
    def make(frozen=True):
        secret = _id(client.post("/api/v2/items", json={"title": "R117 recalc material",
                                                        "canread": json.dumps({"base": 10})}, headers=world.h("bea")))
        rid = _id(client.post("/api/v2/experiments", json={"title": "R117 recalc"}, headers=world.h("sys")))
        with pool.tx() as tx:
            # The record is moved into team A by hand, so its owner (the system administrator) must belong to team A: an owner
            # who is not a member of the record's team has no access to it (#103 R36, step 5.12, H-06).
            tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t) ON CONFLICT DO NOTHING",
                   u=world.users["sys"], t=world.teams["A"])
            tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb), team_id = :t, canread_base = 30, "
                   "canwrite_base = 30 WHERE kind_id = 1 AND id = :i",
                   m=json.dumps(_meta(secret, frozen)), t=world.teams["A"], i=rid)
        make.item = secret
        return rid
    return make


def _as_one_who_can_open(pool, item, fn):
    """Read as someone who can open the linked material (opened to every signed-in person meanwhile)."""
    with pool.tx() as tx:
        before = tx.val("SELECT canread_base FROM oap.records WHERE kind_id = 2 AND id = :i", i=item)
        tx.run("UPDATE oap.records SET canread_base = 40 WHERE kind_id = 2 AND id = :i", i=item)
    try:
        return fn()
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.records SET canread_base = :b WHERE kind_id = 2 AND id = :i", b=before, i=item)


def _sys_meta(client, world, pool, setup, rid):
    return _as_one_who_can_open(pool, setup.item, lambda: json.loads(
        client.get("/api/v2/experiments/%d" % rid, headers=world.h("sys")).json()["metadata"]))


def _saved(pool, rid):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT metadata FROM oap.records WHERE kind_id = 1 AND id = :i", i=rid)


def _alice_sends(client, world, rid, change):
    seen = json.loads(client.get("/api/v2/experiments/%d" % rid, headers=world.h("alice")).json()["metadata"])
    for name, value in change.items():
        seen["extra_fields"][name]["value"] = value
    r = client.patch("/api/v2/experiments/%d" % rid, json={"metadata": json.dumps(seen)}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    return r.json()


def _config(client, world, body):
    r = client.patch("/api/v2/config", json=body, headers=world.h("sys"))
    assert r.status_code == 200, r.text


def test_a_reader_who_cant_see_the_linked_value_changes_an_input_and_every_affected_result_is_worked_out(
        client, world, pool, setup):
    rid = setup()
    answer = _alice_sends(client, world, rid, {"Force": "125"})
    saved = _saved(pool, rid)["extra_fields"]
    assert saved["Force"]["value"] == "125"
    assert saved["Ratio"]["value"] == "2.0"            # 250 / 125, from the frozen copy, in the same save
    assert saved["Twice"]["value"] == "4.0"            # through another calculated field
    assert saved["Plain"]["value"] == "250"
    assert saved["Strength"]["value"] == "250"         # its input didn't change: not worked out again
    assert USED in saved["Strength"]["description"]    # the frozen copy doesn't change
    seen = json.loads(answer["metadata"])["extra_fields"]       # the save's own answer still hides them
    for n in ("Strength", "Ratio", "Twice"):
        assert seen[n]["value"] is None and seen[n]["state"] == "unavailable", n
    assert seen["Plain"]["value"] == "250"
    assert "250 MPa" not in answer["metadata"] and "2.0" not in json.dumps(seen["Ratio"])
    full = _sys_meta(client, world, pool, setup, rid)
    assert full["extra_fields"]["Ratio"]["value"] == "2.0"     # who can open the material sees the result


def test_the_direct_field_route_works_it_out_the_same(client, world, pool, setup):
    rid = setup()
    r = client.patch("/api/v2/experiments/%d" % rid, json={"action": "updatemetadatafield", "Force": "125"},
                     headers=world.h("alice"))
    assert r.status_code == 200, r.text
    saved = _saved(pool, rid)["extra_fields"]
    assert (saved["Ratio"]["value"], saved["Twice"]["value"], saved["Plain"]["value"]) == ("2.0", "4.0", "250")
    assert json.loads(r.json()["metadata"])["extra_fields"]["Ratio"]["state"] == "unavailable"


def test_a_save_that_changes_no_input_changes_nothing_byte_for_byte(client, world, pool, setup):
    rid = setup()
    before = json.dumps(_saved(pool, rid), sort_keys=True)
    _alice_sends(client, world, rid, {})
    _alice_sends(client, world, rid, {"Ratio": "99"})   # a result she can't see, sent back: never stored
    assert json.dumps(_saved(pool, rid), sort_keys=True) == before


def test_with_no_frozen_copy_nothing_that_needs_it_is_worked_out_and_no_copy_is_added(client, world, pool, setup):
    rid = setup(frozen=False)
    _alice_sends(client, world, rid, {"Force": "125"})
    saved = _saved(pool, rid)["extra_fields"]
    assert saved["Force"]["value"] == "125"
    assert (saved["Ratio"]["value"], saved["Twice"]["value"]) == ("2.5", "5.0")     # left as saved
    assert "fx-used" not in json.dumps(saved)
    assert saved["Plain"]["value"] == "250"


@pytest.mark.parametrize("switch", ["master", "team"])
def test_with_calculated_fields_off_the_input_is_saved_and_nothing_is_worked_out(client, world, pool, setup, switch):
    rid = setup()
    _config(client, world, {"calculated_fields": "0"} if switch == "master"
            else {"calculated_fields_off_teams": str(world.teams["A"])})
    try:
        answer = _alice_sends(client, world, rid, {"Force": "125"})
        saved = _saved(pool, rid)["extra_fields"]
        assert saved["Force"]["value"] == "125"
        assert (saved["Ratio"]["value"], saved["Twice"]["value"], saved["Plain"]["value"]) == ("2.5", "5.0", "200")
        assert USED in saved["Strength"]["description"]
        assert json.loads(answer["metadata"])["extra_fields"]["Ratio"]["state"] == "unavailable"
    finally:
        _config(client, world, {"calculated_fields": "1", "calculated_fields_off_teams": ""})


def test_r25_a_blank_input_saves_missing_with_its_inputs_and_the_reader_sees_only_unavailable(
        client, world, pool, setup):
    rid = setup()
    answer = _alice_sends(client, world, rid, {"Force": ""})
    saved = _saved(pool, rid)["extra_fields"]
    assert saved["Ratio"] == {**saved["Ratio"], "value": None, "state": "missing", "inputs": ["Force"]}
    assert saved["Twice"]["state"] == "missing" and saved["Twice"]["inputs"] == ["Ratio"]
    assert saved["Plain"]["state"] == "missing" and saved["Plain"]["value"] is None
    seen = json.loads(answer["metadata"])["extra_fields"]
    assert seen["Ratio"] == {k: v for k, v in seen["Ratio"].items() if k not in ("inputs", "left_out", "entries")}
    assert seen["Ratio"]["state"] == "unavailable" and "inputs" not in seen["Ratio"]
    assert seen["Plain"]["state"] == "missing" and seen["Plain"]["inputs"] == ["Force"]
    full = _sys_meta(client, world, pool, setup, rid)
    assert full["extra_fields"]["Ratio"]["state"] == "missing" and full["extra_fields"]["Ratio"]["value"] is None
    # then a value again: worked out from the frozen copy, and the missing state goes
    _alice_sends(client, world, rid, {"Force": "50"})
    saved = _saved(pool, rid)["extra_fields"]
    assert saved["Ratio"]["value"] == "5.0" and "state" not in saved["Ratio"] and "inputs" not in saved["Ratio"]


def test_the_change_is_in_the_history_and_hidden_from_the_reader(client, world, pool, setup):
    rid = setup()
    _alice_sends(client, world, rid, {"Force": "125"})
    full = _as_one_who_can_open(pool, setup.item, lambda: client.get("/api/v2/experiments/%d" % rid,
                                                                     headers=world.h("sys")).json()["changelog"])
    assert any(e["target"] == "metadata_Ratio" and "2.0" in str(e["content"]) for e in full), full
    for entries in (client.get("/api/v2/experiments/%d" % rid, headers=world.h("alice")).json()["changelog"],
                    client.get("/api/v2/oap/entries/%d/changelog" % rid, headers=world.h("alice")).json()):
        entries = entries["entries"] if isinstance(entries, dict) else entries
        ratio = [e for e in entries if e["target"] in ("metadata_Ratio", "metadata_Twice")]
        assert ratio and all(e["content"] is None and e["state"] == "unavailable" for e in ratio)
        assert "2.0" not in json.dumps(ratio) and "250 MPa" not in json.dumps(entries)


def test_a_reader_who_can_see_every_value_is_never_overridden(client, world, pool, setup):
    rid = setup()
    meta = _saved(pool, rid)
    meta["extra_fields"]["Force"]["value"] = "125"
    meta["extra_fields"]["Ratio"]["value"] = "2.0"
    meta["extra_fields"]["Twice"]["value"] = "4.0"
    r = _as_one_who_can_open(pool, setup.item, lambda: client.patch(
        "/api/v2/experiments/%d" % rid, json={"metadata": json.dumps(meta)}, headers=world.h("sys")))
    assert r.status_code == 200, r.text
    assert _saved(pool, rid)["extra_fields"]["Plain"]["value"] == "200"    # the page's answers, as sent


def test_r25_a_number_beside_a_no_number_state_is_refused(client, world, pool, setup):
    rid = setup()
    for bad in ({"value": "5", "state": "missing", "inputs": ["Force"]}, {"value": "0", "state": "no numbers"},
                {"value": None, "state": "missing", "inputs": "Force"}):
        meta = _saved(pool, rid)
        meta["extra_fields"]["Plain"].update(bad)
        r = client.patch("/api/v2/experiments/%d" % rid, json={"metadata": json.dumps(meta)}, headers=world.h("sys"))
        assert r.status_code == 400 and "Plain" in r.text, (bad, r.text)
    meta = _saved(pool, rid)
    meta["extra_fields"]["Plain"].update({"value": None, "state": "missing", "inputs": ["Force"]})
    r = client.patch("/api/v2/experiments/%d" % rid, json={"metadata": json.dumps(meta)}, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    got = json.loads(client.get("/api/v2/experiments/%d" % rid, headers=world.h("sys")).json()["metadata"])
    assert got["extra_fields"]["Plain"]["value"] is None and got["extra_fields"]["Plain"]["inputs"] == ["Force"]


def test_the_switch_settings_are_checked(client, world):
    for body in ({"calculated_fields": "maybe"}, {"calculated_fields_off_teams": "1;2"},
                 {"calculated_fields_off_teams": "999999"}):
        r = client.patch("/api/v2/config", json=body, headers=world.h("sys"))
        assert r.status_code == 400, (body, r.text)
    r = client.patch("/api/v2/config", json=body, headers=world.h("alice"))
    assert r.status_code == 403
    _config(client, world, {"calculated_fields_off_teams": " %d , %d,%d" % (world.teams["B"], world.teams["A"],
                                                                         world.teams["B"])})
    got = client.get("/api/v2/config", headers=world.h("sys")).json()
    assert got["calculated_fields_off_teams"] == ",".join(str(i) for i in sorted((world.teams["A"], world.teams["B"])))
    assert got["calculated_fields"] == "1"
    _config(client, world, {"calculated_fields_off_teams": ""})


def test_r25_r77_exports_and_printable_copies_say_missing_value_and_no_numbers_in_words(client, world, pool, setup):
    import io

    from pypdf import PdfReader
    rid = setup()
    _alice_sends(client, world, rid, {"Force": ""})
    with pool.tx() as tx:                 # a total whose entries are all text that isn't a number (#9 R77)
        m = tx.val("SELECT metadata FROM oap.records WHERE kind_id = 1 AND id = :i", i=rid)
        m["extra_fields"]["Sum"] = {"type": "number", "value": None, "state": "no numbers", "left_out": 2, "entries": 2,
                                    "description": "[fx: total of P, Q]"}
        tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb) WHERE kind_id = 1 AND id = :i", m=json.dumps(m),
               i=rid)

    def outputs():
        csv = client.get("/api/v2/experiments/%d" % rid, params={"format": "csv"}, headers=world.h("sys"))
        pdf = client.get("/api/v2/experiments/%d" % rid, params={"format": "pdf"}, headers=world.h("sys"))
        assert csv.status_code == 200 and pdf.status_code == 200
        return csv.text, "".join(pg.extract_text() or "" for pg in PdfReader(io.BytesIO(pdf.content)).pages)
    csv, text = _as_one_who_can_open(pool, setup.item, outputs)
    for out in (csv, text):
        assert "Missing value: Force" in out and "Missing value: Ratio" in out
        assert "No numbers to use (2 of 2 entries left out)" in out
    csv = client.get("/api/v2/experiments/%d" % rid, params={"format": "csv"}, headers=world.h("alice")).text
    assert "Missing value: Force" in csv and "Missing value: Ratio" not in csv    # hidden: still only unavailable
