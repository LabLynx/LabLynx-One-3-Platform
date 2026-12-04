# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server (no network, no other product)
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""A43's PDF part for 3 alone (#103 v38 R49): the PDF of a record carries the record's own content.

The record's title, body, extra fields, tags, author, dates and the names of its files are each read back from the PDF's
text and compared with the record's own JSON export of the same record; a PDF with one of them missing is found and the
missing item is named. Nothing here is compared with another product.
"""
import html
import io
import json
import re

import pypdf


def _pdf_text(data):
    return "\n".join(p.extract_text() or "" for p in pypdf.PdfReader(io.BytesIO(data)).pages)


def _plain(body):
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", body or ""))).strip()


def expected(record):
    """What R49 says the PDF carries, from the record's JSON export: [(name, text)]."""
    out = [("title", record["title"]), ("body", _plain(record["body"]))]
    fields = (json.loads(record["metadata"] or "{}").get("extra_fields") or {}) if record.get("metadata") else {}
    out += [("extra field %s" % k, "%s: %s" % (k, v.get("value"))) for k, v in fields.items()]
    out += [("tag %s" % t, t) for t in (record.get("tags") or "").split("|") if t]
    out += [("author", record["fullname"]), ("date", record["date"]), ("created", record["created_at"]),
            ("last change", record["modified_at"])]
    out += [("file %s" % u["real_name"], u["real_name"]) for u in record.get("uploads") or []]
    return out


def missing(text, record):
    flat = re.sub(r"\s+", " ", text)
    return [name for name, want in expected(record) if re.sub(r"\s+", " ", str(want)) not in flat]


def _record(client, world):
    meta = {"extra_fields": {"Lot": {"type": "text", "value": "L-4417"}, "Operator": {"type": "text", "value": "R. Quint"}}}
    r = client.post("/api/v2/experiments", json={"title": "A43 content probe", "body": "<p>Body of the A43 probe &amp; more</p>",
                                                 "metadata": json.dumps(meta), "tags": ["a43-one", "a43-two"]},
                    headers=world.h("alice"))
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    for name in ("a43-data.csv", "a43-notes.txt"):
        assert client.post("/api/v2/experiments/%d/uploads" % eid, files={"file": (name, b"x,y\n1,2\n", "text/plain")},
                           headers=world.h("alice")).status_code in (200, 201)
    return eid


def _get(client, world, eid, fmt):
    r = client.get("/api/v2/experiments/%d" % eid, params={"format": fmt}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    return r


def test_the_pdf_carries_everything_the_records_json_export_holds(client, world):
    eid = _record(client, world)
    record = _get(client, world, eid, "json").json()
    names = [n for n, _ in expected(record)]
    for want in ("title", "body", "extra field Lot", "extra field Operator", "tag a43-one", "tag a43-two", "author", "date",
                 "created", "last change", "file a43-data.csv", "file a43-notes.txt"):
        assert want in names
    for fmt in ("pdf", "pdfa"):
        assert missing(_pdf_text(_get(client, world, eid, fmt).content), record) == [], fmt


def test_a_pdf_with_any_one_item_removed_is_found(client, world):
    eid = _record(client, world)
    record = _get(client, world, eid, "json").json()
    text = _pdf_text(_get(client, world, eid, "pdf").content)
    for name, want in expected(record):
        cut = re.sub(r"\s+", " ", text).replace(re.sub(r"\s+", " ", str(want)), "")
        assert name in missing(cut, record), name


def test_a_pdf_that_no_longer_matches_the_record_is_found(client, world):
    """A real PDF, not an edited text: the record's title and one tag change after its JSON export was taken, so the PDF
    made now lacks the exported title and tag, and both are named."""
    eid = _record(client, world)
    record = _get(client, world, eid, "json").json()
    assert client.patch("/api/v2/experiments/%d" % eid, json={"title": "A43 renamed"},
                        headers=world.h("alice")).status_code == 200
    tags = client.get("/api/v2/experiments/%d/tags" % eid, headers=world.h("alice")).json()
    one = [t for t in tags if t.get("tag") == "a43-one"]
    assert one, tags
    assert client.delete("/api/v2/experiments/%d/tags/%d" % (eid, one[0]["tag_id"]),
                         headers=world.h("alice")).status_code in (200, 204)
    found = missing(_pdf_text(_get(client, world, eid, "pdf").content), record)
    # the change moves the last-change time too when it lands in a later second, and that is found as well
    assert found[:2] == ["title", "tag a43-one"] and set(found) <= {"title", "tag a43-one", "last change"}, found
