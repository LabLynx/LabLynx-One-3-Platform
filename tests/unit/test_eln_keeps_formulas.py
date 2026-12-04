# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names
""".eln export and import keep every field's whole definition, its formula included (#9 R45, R60; D.3901).

  TEMPLATE  A template with a calculated field, exported as .eln by a system administrator and imported again, arrives
            with the formula in the field's description byte for byte, and with each field's type, unit, group and
            options, and the template's field groups (#9 R45: nothing to set up again).
  RECORD    The same for an experiment: the imported record's metadata equals the exported one's.
  CRATE     The crate's PropertyValue for a calculated field carries its description, so a reader of the crate alone
            sees the formula.
  OLD FILE  A crate with no export.json beside a dataset still imports from variableMeasured, as before.
  WHO       An import that brings in a formula is refused for anyone but a system administrator (#103 R102 (3)),
            and nothing is created.
"""
import io
import json
import zipfile

from oap.exports import eln

FX = "Area of the cross-section. [fx: Width * Thickness -> mm², 2 dp]"


def _meta():
    return {"extra_fields": {
        "Width": {"type": "number", "value": "4", "unit": "mm", "units": ["mm", "cm"], "group_id": 1, "position": 1},
        "Thickness": {"type": "number", "value": "2.5", "unit": "mm", "units": ["mm", "cm"], "group_id": 1,
                      "position": 2},
        "Grade": {"type": "select", "value": "A", "options": ["A", "B"], "position": 3},
        "Area": {"type": "number", "value": "10.00", "unit": "mm²", "description": FX, "readonly": True,
                 "position": 4}},
        "lablynx": {"extra_fields_groups": [{"id": 1, "name": "Dimensions"}]}}


def _make(client, world, who, kind, title, meta, **more):
    r = client.post("/api/v2/%s" % kind, json=dict({"title": title, "metadata": json.dumps(meta)}, **more),
                    headers=world.h(who))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _export(client, world, who, kind, rid):
    r = client.get("/api/v2/%s/%d" % (kind, rid), params={"format": "eln"}, headers=world.h(who))
    assert r.status_code == 200, r.text
    return r.content


def _import(client, world, who, kind, data):
    return client.post("/api/v2/import", files={"file": ("x.eln", data)}, data={"entity_type": kind},
                       headers=world.h(who))


def _one(client, world, who, kind, title):
    rows = [r for r in client.get("/api/v2/%s" % kind, params={"q": title, "limit": 100},
                                  headers=world.h(who)).json() if r["title"] == title]
    return rows


def _meta_of(client, world, who, kind, rid):
    return json.loads(client.get("/api/v2/%s/%d" % (kind, rid), headers=world.h(who)).json()["metadata"])


def test_a_template_keeps_its_formula_types_units_and_groups(client, world):
    tid = _make(client, world, "sys", "experiments_templates", "ELN fx template", _meta(), team=None)
    data = _export(client, world, "sys", "experiments_templates", tid)
    r = _import(client, world, "sys", "experiments_templates", data)
    assert r.status_code == 201, r.text
    rows = _one(client, world, "sys", "experiments_templates", "ELN fx template")
    assert len(rows) == 2
    new = max(x["id"] for x in rows)
    got = _meta_of(client, world, "sys", "experiments_templates", new)
    want = _meta_of(client, world, "sys", "experiments_templates", tid)
    assert got["extra_fields"]["Area"]["description"] == FX
    assert got["extra_fields"] == want["extra_fields"]
    assert got["lablynx"]["extra_fields_groups"] == [{"id": 1, "name": "Dimensions"}]


def test_a_record_keeps_its_metadata_and_the_crate_names_the_formula(client, world):
    eid = _make(client, world, "sys", "experiments", "ELN fx record", _meta())
    data = _export(client, world, "sys", "experiments", eid)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        crate = json.loads(z.read([n for n in z.namelist() if n.endswith("ro-crate-metadata.json")][0]))
    pvs = [pv for e in crate["@graph"] for pv in (e.get("variableMeasured") or [])]
    assert {pv["propertyID"]: pv.get("description") for pv in pvs}["Area"] == FX
    assert _import(client, world, "sys", "experiments", data).status_code == 201
    rows = _one(client, world, "sys", "experiments", "ELN fx record")
    new = max(x["id"] for x in rows)
    assert _meta_of(client, world, "sys", "experiments", new)["extra_fields"] == \
        _meta_of(client, world, "sys", "experiments", eid)["extra_fields"]


def test_a_crate_without_export_json_still_imports_from_variable_measured():
    buf = io.BytesIO()
    graph = [{"@id": "./", "@type": "Dataset", "hasPart": [{"@id": "./r/"}]},
             {"@id": "./r/", "@type": "Dataset", "name": "Plain", "hasPart": [],
              "variableMeasured": [{"@type": "PropertyValue", "propertyID": "pH", "value": "7", "unitText": "pH"}]}]
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("e/ro-crate-metadata.json", json.dumps({"@graph": graph}))
    buf.seek(0)
    _z, recs = eln.read(buf)
    assert recs[0]["metadata"] is None
    assert recs[0]["extra_fields"] == {"pH": {"type": "text", "value": "7", "unit": "pH"}}


def test_an_import_bringing_a_formula_is_refused_for_anyone_but_a_system_administrator(client, world):
    eid = _make(client, world, "sys", "experiments", "ELN fx refused", _meta())
    data = _export(client, world, "sys", "experiments", eid)
    before = len(_one(client, world, "sys", "experiments", "ELN fx refused"))
    r = _import(client, world, "alice", "experiments", data)
    assert r.status_code == 403, r.text
    assert len(_one(client, world, "sys", "experiments", "ELN fx refused")) == before
