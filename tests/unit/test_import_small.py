# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Import of one fixed, hand-made file (tests/fixtures/import-small.eln) on a scratch Platform.

The file is in the Platform's own import format and every value in it is made up (tests/fixtures/make_import_small.py
writes it and says what it holds). This proves the Platform's import code: it does not prove a move from any other
system, which belongs to the migration tool and its own tests.

  COUNTS  The answer counts 3 records; exactly 3 records, 3 attachments and 3 import entries in the audit trail are
          added; the file the root lists directly and the file the archive lacks are left out.
  IDS     Each new record has a new id, not used before the import, and the audit trail's import entry names that id.
  VALUES  Title, text, date, tags and extra fields are the file's; a record whose dataset has no date gets the day
          of the import.
  LINKS   Each attachment belongs to the record whose dataset names it, under the file's name, with the SHA-256 and
          size of the bytes in the archive; a record with no files has none.
  AGAIN   The same request sent again under the same request number answers as the first did and writes nothing:
          no record, attachment, audit entry or stored request is added. Another file under that number answers 409
          and writes nothing either.
  FIXED   The committed file is the one the builder writes, byte for byte, and its SHA-256 is pinned here, so a
          changed byte fails before any import runs.
"""
import datetime as dt
import hashlib
import importlib.util
import json
import os
import uuid
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(os.path.dirname(HERE), "fixtures")
FILE = os.path.join(FIXTURES, "import-small.eln")
SHA256 = "cdc173ce90b03265b1fd17100b6f1e3cf14f090a5ed87dcc2a717f078d9e7dbe"

_spec = importlib.util.spec_from_file_location("make_import_small", os.path.join(FIXTURES, "make_import_small.py"))
MAKE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(MAKE)

EXPECTED = {
    "Buffer prep, lot 7": {"date": "2026-11-02", "tags": ["buffer", "prep"], "body": "Phosphate buffer, pH 7.4",
                           "fields": {"pH": ("7.4", None), "Volume": ("500", "mL")},
                           "files": ["buffer/buffer.csv"]},
    "Balance calibration check": {"date": "2026-11-03", "tags": ["calibration"], "body": "Before and after adjustment",
                                  "fields": {}, "files": ["calibration/before.txt", "calibration/after.txt"]},
    "Notes only": {"date": None, "tags": [], "body": "No files, no tags", "fields": {}, "files": []},
}


def _bytes():
    with open(FILE, "rb") as fh:
        return fh.read()


def _counts(pool):
    with pool.tx(readonly=True) as tx:
        return {t: tx.val("SELECT count(*) FROM oap.%s" % t)
                for t in ("records", "uploads", "audit_events", "request_numbers")}


def _post(client, world, data, number, name="import-small.eln"):
    return client.post("/api/v2/import", files={"file": (name, data)}, data={"entity_type": "experiments"},
                       headers=dict(world.h("alice"), **{"X-OAP-Request-Number": number}))


def test_the_file_is_the_builders_and_its_hash_is_pinned():
    data = _bytes()
    assert hashlib.sha256(data).hexdigest() == SHA256
    assert MAKE.build() == data


def test_planted_one_changed_byte_fails_the_pin():
    data = bytearray(_bytes())
    data[len(data) // 2] ^= 1
    assert hashlib.sha256(bytes(data)).hexdigest() != SHA256


def test_counts_ids_values_links_and_a_second_import_writes_nothing(client, world, pool):
    data = _bytes()
    with pool.tx(readonly=True) as tx:
        top_before = tx.val("SELECT coalesce(max(id), 0) FROM oap.records")
    before = _counts(pool)
    number = str(uuid.uuid4())

    r = _post(client, world, data, number)
    assert r.status_code == 201, r.text
    assert r.headers["location"].endswith("/import/3")                    # COUNTS: the answer
    after = _counts(pool)
    assert after["records"] - before["records"] == 3                      # COUNTS: what was written
    assert after["uploads"] - before["uploads"] == 3

    with pool.tx(readonly=True) as tx:
        made = tx.all("SELECT id, rid FROM oap.records WHERE id > :top AND kind_id = "
                      "(SELECT kind_id FROM oap.records WHERE id > :top LIMIT 1) ORDER BY id", top=top_before)
        entries = tx.all("SELECT record_id FROM oap.audit_events WHERE target = 'import' AND new_value = 'imported' "
                         "AND record_id > :top ORDER BY record_id", top=top_before)
    ids = [m["id"] for m in made]
    assert len(ids) == len(set(ids)) == 3 and min(ids) > top_before         # IDS: new, unused before
    assert [e["record_id"] for e in entries] == ids                         # IDS: the audit trail names each

    z = zipfile.ZipFile(FILE)
    seen = {}
    for rec_id in ids:
        rec = client.get("/api/v2/experiments/%d" % rec_id, headers=world.h("alice")).json()
        want = EXPECTED[rec["title"]]
        seen[rec["title"]] = rec_id
        assert want["body"] in rec["body"]                                  # VALUES
        if want["date"]:
            assert str(rec["date"])[:10] == want["date"]
        else:                                                               # no date in the file: the day of import
            assert str(rec["date"])[:10] in {str(dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=d))
                                             for d in (-1, 0, 1)}
        assert sorted(t for t in (rec["tags"] or "").split("|") if t) == sorted(want["tags"])
        fields = (json.loads(rec["metadata"]) if rec["metadata"] else {}).get("extra_fields", {})
        assert {k: (v.get("value"), v.get("unit")) for k, v in fields.items()} == want["fields"]
        ups = client.get("/api/v2/experiments/%d/uploads" % rec_id, headers=world.h("alice")).json()
        got = sorted((u["real_name"], u["hash"], int(u["filesize"])) for u in ups)
        expect = sorted((os.path.basename(m), hashlib.sha256(z.read(MAKE.ROOT + m)).hexdigest(),
                         len(z.read(MAKE.ROOT + m))) for m in want["files"])
        assert got == expect                                                # LINKS: right record, right bytes
        assert all(u["item_id"] == rec_id for u in ups)
    assert sorted(seen) == sorted(EXPECTED)                                 # COUNTS: nothing extra, nothing lost

    # The reads above are themselves recorded (access recording, #103 R107), so the counts are taken again here: the
    # replays below must add nothing to these.
    after = _counts(pool)
    r2 = _post(client, world, data, number)                                 # AGAIN: the same request
    assert r2.status_code == 201 and r2.headers["location"] == r.headers["location"]
    assert _counts(pool) == after

    saved = MAKE.GRAPH                                                      # AGAIN: other content, same number
    MAKE.GRAPH = [dict(e, name="Notes, two") if e["@id"] == "./notes/" else e for e in saved]
    try:
        other = MAKE.build()
    finally:
        MAKE.GRAPH = saved
    assert other != data
    r3 = _post(client, world, other, number)
    assert r3.status_code == 409, r3.text
    assert _counts(pool) == after

    # planted: the same file under a new number is a new request, so the counts must move; this shows the counts
    # above would have seen a write
    r4 = _post(client, world, data, str(uuid.uuid4()))
    assert r4.status_code == 201
    moved = _counts(pool)
    assert moved["records"] - after["records"] == 3 and moved["uploads"] - after["uploads"] == 3
