# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""Uploads, exports (one record or a list, by format=, and the export queue) and import: files are
stored once by SHA-256, and no SQL is built from text."""
import csv
import hashlib
import io
import json
import os
import zipfile

from oap.exports import eln
from oap.pdf import archival as pdf


def _new(client, world, who="alice", kind="experiments", **body):
    r = client.post("/api/v2/%s" % kind, json=body or {"title": "t"}, headers=world.h(who))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _upload(client, world, eid, name="a.txt", data=b"hello file\n", who="alice", kind="experiments", **form):
    return client.post("/api/v2/%s/%d/uploads" % (kind, eid), files={"file": (name, data, "text/plain")},
                       data=form, headers=world.h(who))


def _blob_path(cfg, data):
    h = hashlib.sha256(data).hexdigest()
    return os.path.join(cfg.files_root, h[:2], h[2:4], h)


def test_upload_is_stored_once_per_sha256_and_reads_back(client, world, cfg, pool):
    eid = _new(client, world, title="Files")
    data = b"same bytes " * 100
    r = _upload(client, world, eid, "one.txt", data, comment="first")
    assert r.status_code == 201 and r.content == b""
    uid = int(r.headers["location"].rsplit("/", 1)[-1])
    r2 = _upload(client, world, eid, "two.txt", data)
    assert r2.status_code == 201
    assert os.path.exists(_blob_path(cfg, data))
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.file_blobs WHERE sha256 = :s", s=hashlib.sha256(data).digest()) == 1
        assert tx.val("SELECT count(*) FROM oap.uploads WHERE sha256 = :s", s=hashlib.sha256(data).digest()) == 2
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'upload.add' AND record_id = :r",
                      r=eid) == 2
    meta = client.get("/api/v2/experiments/%d/uploads/%d" % (eid, uid), headers=world.h("alice")).json()
    assert meta["real_name"] == "one.txt" and meta["comment"] == "first" and meta["type"] == "experiments"
    assert meta["hash"] == hashlib.sha256(data).hexdigest() and meta["filesize"] == len(data)
    b = client.get("/api/v2/experiments/%d/uploads/%d" % (eid, uid), params={"format": "binary"},
                   headers=world.h("alice"))
    assert b.status_code == 200 and b.content == data
    assert b.headers["x-content-type-options"] == "nosniff"
    assert b.headers["content-disposition"].startswith("attachment;")
    listed = client.get("/api/v2/experiments/%d/uploads" % eid, headers=world.h("alice")).json()
    assert sorted(u["real_name"] for u in listed) == ["one.txt", "two.txt"]
    rec = client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice")).json()
    assert len(rec["uploads"]) == 2


def test_upload_permissions_and_names_are_never_paths(client, world, cfg):
    eid = _new(client, world, title="Perm")
    assert _upload(client, world, eid, who="bea").status_code == 403          # another team: 403, as 2.x answers (task 858)
    assert _upload(client, world, eid, who="alice_ro").status_code == 403     # read-only key
    r = _upload(client, world, eid, "../../etc/passwd", b"x")
    assert r.status_code == 201
    uid = int(r.headers["location"].rsplit("/", 1)[-1])
    meta = client.get("/api/v2/experiments/%d/uploads/%d" % (eid, uid), headers=world.h("alice")).json()
    assert meta["real_name"] == "passwd"
    assert not os.path.exists(os.path.join(cfg.files_root, "..", "etc"))
    # a member of the team can read and download; someone outside cannot
    assert client.get("/api/v2/experiments/%d/uploads/%d" % (eid, uid), params={"format": "binary"},
                      headers=world.h("bob")).status_code == 200
    assert client.get("/api/v2/experiments/%d/uploads/%d" % (eid, uid), params={"format": "binary"},
                      headers=world.h("bea")).status_code == 403  # another team's: 403, as 2.x does (task 858)


def test_upload_locked_record_refuses(client, world):
    eid = _new(client, world, title="Locked")
    assert client.patch("/api/v2/experiments/%d" % eid, json={"action": "lock"},
                        headers=world.h("alice")).status_code == 200
    assert _upload(client, world, eid, who="admin").status_code == 423


def test_upload_too_large_is_413(client, world, pool):
    eid = _new(client, world, title="Big")
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('upload_max_size', '1000') "
               "ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value")
    try:
        r = _upload(client, world, eid, "big.bin", b"x" * 1001)
        assert r.status_code == 413
        assert client.get("/api/v2/import", headers=world.h("alice")).json()["max_filesize"] == 1000
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = 'upload_max_size'")


def test_edit_replace_delete_and_version_chain(client, world, pool):
    eid = _new(client, world, title="Versions")
    uid = int(_upload(client, world, eid, "v.txt", b"version one").headers["location"].rsplit("/", 1)[-1])
    r = client.patch("/api/v2/experiments/%d/uploads/%d" % (eid, uid), json={"comment": "described",
                                                                              "real_name": "renamed.txt"},
                     headers=world.h("alice"))
    assert r.status_code == 200 and r.json()["comment"] == "described" and r.json()["real_name"] == "renamed.txt"
    r = client.post("/api/v2/experiments/%d/uploads/%d" % (eid, uid), files={"file": ("v2.txt", b"version two")},
                    data={"action": "replace"}, headers=world.h("alice"))
    assert r.status_code == 201
    new = int(r.headers["location"].rsplit("/", 1)[-1])
    old = client.get("/api/v2/experiments/%d/uploads/%d" % (eid, uid), headers=world.h("alice")).json()
    assert old["state"] == 2                                      # stays readable
    assert client.get("/api/v2/experiments/%d/uploads/%d" % (eid, uid), params={"format": "binary"},
                      headers=world.h("alice")).content == b"version one"
    with pool.tx() as tx:
        row = tx.one("SELECT version, replaces_id FROM oap.uploads WHERE id = :i", i=new)
    assert row == {"version": 2, "replaces_id": uid}
    current = client.get("/api/v2/experiments/%d/uploads" % eid, headers=world.h("alice")).json()
    assert [u["id"] for u in current] == [new]
    assert client.delete("/api/v2/experiments/%d/uploads/%d" % (eid, new), headers=world.h("alice")).status_code == 204
    assert client.get("/api/v2/experiments/%d/uploads" % eid, headers=world.h("alice")).json() == []
    assert client.get("/api/v2/experiments/%d/uploads/%d" % (eid, new),
                      headers=world.h("alice")).status_code == 404


def test_immutable_upload_refuses_change(client, world, pool):
    eid = _new(client, world, title="Immutable")
    uid = int(_upload(client, world, eid).headers["location"].rsplit("/", 1)[-1])
    with pool.tx() as tx:
        tx.run("UPDATE oap.uploads SET immutable = true WHERE id = :i", i=uid)
    assert client.delete("/api/v2/experiments/%d/uploads/%d" % (eid, uid), headers=world.h("alice")).status_code == 403
    r = client.post("/api/v2/experiments/%d/uploads/%d" % (eid, uid), files={"file": ("x", b"y")},
                    data={"action": "replace"}, headers=world.h("alice"))
    assert r.status_code == 403


def test_compatibility_download_keeps_migrated_links_working(client, world, pool):
    eid = _new(client, world, title="Compat")
    uid = int(_upload(client, world, eid, "c.txt", b"compat bytes").headers["location"].rsplit("/", 1)[-1])
    with pool.tx() as tx:
        sn = tx.val("SELECT storage_name FROM oap.uploads WHERE id = :i", i=uid)
    r = client.get("/app/download.php", params={"f": sn, "name": "c.txt"}, headers=world.h("bob"))
    assert r.status_code == 200 and r.content == b"compat bytes"
    assert client.get("/app/download.php", params={"f": sn}, headers=world.h("bea")).status_code == 403  # another team's: 403, as 2.x does (task 858)
    assert client.get("/app/download.php", params={"f": "zz/none.txt"}, headers=world.h("bob")).status_code == 404
    assert client.get("/app/download.php", params={"f": sn}).status_code == 401


def test_duplicate_copies_files_only_when_asked(client, world):
    eid = _new(client, world, title="Dup")
    _upload(client, world, eid, "d.txt", b"dup")
    r = client.post("/api/v2/experiments/%d" % eid, json={"action": "duplicate"}, headers=world.h("alice"))
    plain = int(r.headers["location"].rsplit("/", 1)[-1])
    r = client.post("/api/v2/experiments/%d" % eid, json={"action": "duplicate", "copyFiles": True},
                    headers=world.h("alice"))
    withf = int(r.headers["location"].rsplit("/", 1)[-1])
    assert client.get("/api/v2/experiments/%d/uploads" % plain, headers=world.h("alice")).json() == []
    up = client.get("/api/v2/experiments/%d/uploads" % withf, headers=world.h("alice")).json()
    assert [u["real_name"] for u in up] == ["d.txt"]


def _meta(**fields):
    return json.dumps({"extra_fields": {k: {"type": "text", "value": v} for k, v in fields.items()}})


def test_record_exports_csv_json_pdf_zip_eln(client, world):
    eid = _new(client, world, title="Export me", body="<p>probe body</p>", metadata=_meta(Lot="L-7"),
               tags=["alpha", "beta"])
    _upload(client, world, eid, "data.csv", b"a,b\n1,2\n")
    g = lambda fmt: client.get("/api/v2/experiments/%d" % eid, params={"format": fmt}, headers=world.h("alice"))
    r = g("csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    text = r.content.decode("utf-8")
    assert text.startswith("﻿id,date,title,userid,fullname,body,")
    rows = list(csv.DictReader(io.StringIO(text.lstrip("﻿"))))
    assert rows[0]["title"] == "Export me" and rows[0]["body"] == "probe body" and rows[0]["Lot"] == "L-7"
    assert rows[0]["tags"] == "alpha|beta"
    r = g("json")
    assert r.status_code == 200 and r.json()["title"] == "Export me" and r.json()["uploads"][0]["real_name"] == "data.csv"
    r = g("pdf")
    assert r.status_code == 200 and r.content.startswith(b"%PDF-1.4") and r.content.rstrip().endswith(b"%%EOF")
    assert r.headers["content-type"] == "application/pdf"
    r = g("zip")
    z = zipfile.ZipFile(io.BytesIO(r.content))
    names = z.namelist()
    assert any(n.endswith("-LabLynx_OAP-PDF.pdf") for n in names) and any(n.endswith("/export.json") for n in names)
    assert any(n.endswith("/data.csv") for n in names)
    r = g("eln")
    z = zipfile.ZipFile(io.BytesIO(r.content))
    meta = [n for n in z.namelist() if n.endswith("ro-crate-metadata.json")]
    assert len(meta) == 1
    crate = json.loads(z.read(meta[0]))
    assert crate["@context"] == eln.CONTEXT
    ds = [e for e in crate["@graph"] if e.get("@type") == "Dataset" and e["@id"] != "./"]
    assert ds[0]["name"] == "Export me" and ds[0]["keywords"] == "alpha,beta"
    f = [e for e in crate["@graph"] if e.get("@type") == "File" and e.get("name") == "data.csv"][0]
    assert f["sha256"] == hashlib.sha256(b"a,b\n1,2\n").hexdigest()
    r = g("pdfa")
    assert r.status_code == 200 and r.content.startswith(b"%PDF-1.7") and b"<pdfaid:part>2</pdfaid:part>" in r.content
    r = g("zipa")
    z = zipfile.ZipFile(io.BytesIO(r.content))
    pdfa = [n for n in z.namelist() if n.endswith("-LabLynx_OAP-PDFA.pdf")]
    assert len(pdfa) == 1 and b"/OutputIntents" in z.read(pdfa[0])
    assert any(n.endswith("/data.csv") for n in z.namelist())
    assert g("docx").status_code == 400
    assert client.get("/api/v2/experiments/%d" % eid, params={"format": "pdf"},
                      headers=world.h("bea")).status_code == 403  # another team's: 403, as 2.x does (task 858)


def test_list_export_and_sync_limit(client, world):
    _new(client, world, title="List export A")
    r = client.get("/api/v2/experiments", params={"format": "csv", "q": "List export"}, headers=world.h("alice"))
    assert r.status_code == 200
    rows = list(csv.DictReader(io.StringIO(r.content.decode("utf-8").lstrip("﻿"))))
    assert [x["title"] for x in rows] == ["List export A"]
    r = client.get("/api/v2/experiments", params={"format": "json", "q": "List export"}, headers=world.h("alice"))
    assert isinstance(r.json(), list) and r.json()[0]["title"] == "List export A"


def test_export_roundtrips_through_import(client, world):
    eid = _new(client, world, title="Round trip", body="<p>kept</p>", metadata=_meta(Batch="B1"), tags=["rt"])
    _upload(client, world, eid, "raw.bin", b"\x00\x01raw")
    data = client.get("/api/v2/experiments/%d" % eid, params={"format": "eln"}, headers=world.h("alice")).content
    r = client.post("/api/v2/import", files={"file": ("x.eln", data)}, data={"entity_type": "experiments"},
                    headers=world.h("bob"))
    assert r.status_code == 201, r.text
    assert r.headers["location"].endswith("/import/1")
    rows = client.get("/api/v2/experiments", params={"q": "Round trip", "scope": 1}, headers=world.h("bob")).json()
    assert len(rows) == 1 and rows[0]["userid"] == world.users["bob"]
    rec = client.get("/api/v2/experiments/%d" % rows[0]["id"], headers=world.h("bob")).json()
    assert "kept" in rec["body"] and "Batch" in rec["metadata"] and rec["tags"] == "rt"
    up = rec["uploads"][0]
    assert up["real_name"] == "raw.bin" and up["hash"] == hashlib.sha256(b"\x00\x01raw").hexdigest()


def test_csv_import_and_refusals(client, world):
    text = "Title,Body,Tags,Instrument\nCSV one,<p>b1</p>,x|y,HPLC-2\nCSV two,,,\n"
    r = client.post("/api/v2/import", files={"file": ("in.csv", text.encode())}, data={"entity_type": "items"},
                    headers=world.h("alice"))
    assert r.status_code == 201, r.text
    assert r.headers["location"].endswith("/import/2")
    rows = client.get("/api/v2/items", params={"q": "CSV one"}, headers=world.h("alice")).json()
    rec = client.get("/api/v2/items/%d" % rows[0]["id"], headers=world.h("alice")).json()
    assert json.loads(rec["metadata"])["extra_fields"]["Instrument"]["value"] == "HPLC-2"
    assert sorted(rec["tags"].split("|")) == ["x", "y"]
    assert client.post("/api/v2/import", files={"file": ("in.txt", b"x")}, headers=world.h("alice")).status_code == 400
    assert client.post("/api/v2/import", files={"file": ("in.csv", b"Name\nx\n")},
                       headers=world.h("alice")).status_code == 400
    assert client.post("/api/v2/import", files={"file": ("in.eln", b"not a zip")},
                       headers=world.h("alice")).status_code == 400
    assert client.post("/api/v2/import", files={"file": ("in.csv", text.encode())},
                       headers=world.h("alice_ro")).status_code == 403
    # one bad row and nothing is imported (one transaction)
    bad = "title,date\nGood row,2026-01-01\nBad row,not-a-date\n"
    assert client.post("/api/v2/import", files={"file": ("bad.csv", bad.encode())},
                       headers=world.h("alice")).status_code == 400
    assert client.get("/api/v2/experiments", params={"q": "Good row"}, headers=world.h("alice")).json() == []
    lim = client.get("/api/v2/import", headers=world.h("alice")).json()
    assert lim["allowed_extensions"] == [".eln", ".csv"] and lim["max_filesize"] == 100 * 1024 * 1024


def test_eln_reader_refuses_paths_outside_the_archive():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("x/ro-crate-metadata.json", json.dumps({"@graph": [
            {"@id": "./", "@type": "Dataset", "hasPart": [{"@id": "./r/"}]},
            {"@id": "./r/", "@type": "Dataset", "name": "R", "hasPart": [{"@id": "../../evil"}, {"@id": "./r/ok.txt"}]},
            {"@id": "../../evil", "@type": "File"}, {"@id": "./r/ok.txt", "@type": "File", "name": "ok.txt"}]}))
        z.writestr("x/r/ok.txt", "ok")
        z.writestr("evil", "no")
    buf.seek(0)
    _z, recs = eln.read(buf)
    assert recs[0]["title"] == "R" and [f[0] for f in recs[0]["files"]] == ["ok.txt"]


def _crate(content):
    z = zipfile.ZipFile(io.BytesIO(content))
    meta = [n for n in z.namelist() if n.endswith("ro-crate-metadata.json")][0]
    root = meta[: -len("ro-crate-metadata.json")]
    return z, root, json.loads(z.read(meta))["@graph"]


def test_eln_packs_every_linked_record_as_2x_does(client, world):
    """Decided 2026-11-10, match 2.x: 2.x's .eln export packs, depth-first and once each, every
    record a record links to (named in its dataset's mentions) and every record linking to it (packed, not mentioned),
    then theirs in turn, leaving out what the requester may not read. Each is a Dataset in the root's hasPart, with
    its own files."""
    a = _new(client, world, title="Linked root")
    res = _new(client, world, kind="items", title="Linked resource")
    _upload(client, world, res, "res.txt", b"resource bytes\n", kind="items")
    back = _new(client, world, title="Back linker")
    far = _new(client, world, kind="items", title="Far resource")
    hidden = _new(client, world, who="bob", title="Hidden linker")
    alone = _new(client, world, title="Not linked")
    for src, kind, tgt in ((a, "items", res), (back, "items", res), (back, "items", far)):
        assert client.post("/api/v2/experiments/%d/%s_links/%d" % (src, kind, tgt),
                           headers=world.h("alice")).status_code == 201
    assert client.post("/api/v2/experiments/%d/items_links/%d" % (hidden, res), headers=world.h("bob")).status_code == 201
    assert client.patch("/api/v2/experiments/%d" % hidden, json={"canread": {"base": 10}},
                        headers=world.h("bob")).status_code == 200
    r = client.get("/api/v2/experiments/%d" % a, params={"format": "eln"}, headers=world.h("alice"))
    assert r.status_code == 200
    z, root, graph = _crate(r.content)
    by_id = {e["@id"]: e for e in graph}
    parts = [by_id[p["@id"]] for p in by_id["./"]["hasPart"]]
    names = [d["name"] for d in parts]
    # depth-first, as MakeEln: the record, what it links to, then what links to that, then what that links to
    assert names == ["Linked root", "Linked resource", "Back linker", "Far resource"], names
    assert "Hidden linker" not in names and "Not linked" not in names
    ds = {d["name"]: d for d in parts}
    assert all(d["@type"] == "Dataset" for d in parts)
    # each dataset's genre in 2.x's words, which an importer reads the entry's kind from
    assert [ds[n]["genre"] for n in names] == ["experiment", "resource", "experiment", "resource"]
    assert ds["Linked root"]["mentions"] == [{"@id": ds["Linked resource"]["@id"]}]
    assert sorted(m["@id"] for m in ds["Back linker"]["mentions"]) == sorted(
        [ds["Linked resource"]["@id"], ds["Far resource"]["@id"]])
    assert "mentions" not in ds["Linked resource"] and "mentions" not in ds["Far resource"]
    # the linked record's own files travel with it, each matching its sha256
    files = [by_id[p["@id"]] for p in ds["Linked resource"]["hasPart"] if by_id[p["@id"]].get("sha256")]
    assert [f["name"] for f in files] == ["res.txt"]
    member = root + files[0]["@id"][2:]
    assert hashlib.sha256(z.read(member)).hexdigest() == files[0]["sha256"] == hashlib.sha256(b"resource bytes\n").hexdigest()
    # every dataset folder is distinct; an unlinked record exports alone
    assert len({d["@id"] for d in parts}) == len(parts)
    r = client.get("/api/v2/experiments/%d" % alone, params={"format": "eln"}, headers=world.h("alice"))
    _z, _root, g2 = _crate(r.content)
    assert [e["name"] for e in g2 if e.get("@type") == "Dataset" and e["@id"] != "./"] == ["Not linked"]


def test_export_queue_renders_through_the_worker(client, world, cfg, pool):
    from oap.worker import runner
    eid = _new(client, world, title="Queued export")
    r = client.post("/api/v2/exports", json={"format": "json", "experiments": [eid]}, headers=world.h("alice"))
    assert r.status_code == 201
    xid = int(r.headers["location"].rsplit("/", 1)[-1])
    st = client.get("/api/v2/exports/%d" % xid, headers=world.h("alice")).json()
    assert st["state"] == 1 and st["format"] == "json"
    assert client.get("/api/v2/exports/%d" % xid, headers=world.h("bob")).status_code == 403
    assert client.post("/api/v2/exports", json={"format": "json", "experiments": [eid]},
                       headers=world.h("bea")).status_code == 403           # not readable by bea: 403, as 2.x does (task 858)
    assert client.post("/api/v2/exports", json={"format": "json"}, headers=world.h("alice")).status_code == 400
    runner.load_handlers()
    ctx = runner.make_ctx(cfg, pool=pool)
    runner.run_pass(ctx, "test-worker")
    st = client.get("/api/v2/exports/%d" % xid, headers=world.h("alice")).json()
    assert st["state"] == 3 and st["filesize"] > 0, st
    data = client.get("/api/v2/exports/%d" % xid, params={"format": "binary"}, headers=world.h("alice"))
    assert data.json()["title"] == "Queued export"
    assert client.delete("/api/v2/exports/%d" % xid, headers=world.h("alice")).status_code == 204
    assert client.get("/api/v2/exports/%d" % xid, headers=world.h("alice")).status_code == 404


def test_change_feed_lists_readable_changes_since_a_cursor(client, world):
    start = client.get("/api/v2/oap/changes", headers=world.h("alice")).json()
    assert start["changes"] == [] and start["next_cursor"].isdigit()
    eid = _new(client, world, title="Feed me")
    client.patch("/api/v2/experiments/%d" % eid, json={"title": "Fed"}, headers=world.h("alice"))
    page = client.get("/api/v2/oap/changes", params={"cursor": start["next_cursor"]}, headers=world.h("alice")).json()
    mine = [c for c in page["changes"] if c["kind"] == "entries" and c["id"] == eid]
    assert len(mine) == 1 and mine[0]["op"] == "create"
    later = client.get("/api/v2/oap/changes", params={"cursor": page["next_cursor"]}, headers=world.h("alice")).json()
    assert later["changes"] == []
    other = client.get("/api/v2/oap/changes", params={"cursor": start["next_cursor"]}, headers=world.h("bea")).json()
    assert not any(c["id"] == eid and c["kind"] == "entries" for c in other["changes"])   # not readable by bea
    assert client.get("/api/v2/oap/changes", params={"cursor": "0", "team": "1"},
                      headers=world.h("alice")).status_code == 403


def test_pdf_writer_wraps_and_paginates():
    doc = pdf.Document(title="T")
    for i in range(200):
        doc.paragraph("line %d " % i + "word " * 40)
    data = doc.bytes()
    assert data.startswith(b"%PDF-1.4") and data.count(b"/Type /Page ") > 5
    assert all(pdf.text_width(ln, 10) <= pdf.PAGE_W - 2 * pdf.MARGIN for ln in pdf.wrap("x" * 500, 495, 10))


# With the person's "Include PDF attachments in the PDF" on, a record's PDF carries the
# pages of each attached PDF after its own; off, it does not; a file that is not a readable PDF is named, never breaks it.
def _three_page_pdf(mark):
    doc = pdf.Document(title="Attached")
    for n in range(3):
        if n:
            doc._new_page()
        doc.paragraph("%s page %d" % (mark, n + 1))
    return doc.bytes()


def _pages(data):
    import pypdf
    return [p.extract_text() or "" for p in pypdf.PdfReader(io.BytesIO(data)).pages]


def _set_pdf_pref(client, world, value):
    r = client.patch("/api/v2/users/me", json={"append_pdfs": value}, headers=world.h("alice"))
    assert r.status_code == 200, r.text


def _record_with_attachments(client, world, title, mark):
    eid = _new(client, world, title=title, body="<p>own text</p>")
    for name, data in (("appendix.pdf", _three_page_pdf(mark)), ("broken.pdf", b"%PDF-1.4 this is not a real PDF"),
                       ("notes.txt", b"plain text")):
        assert client.post("/api/v2/experiments/%d/uploads" % eid, files={"file": (name, data, "application/pdf")},
                           headers=world.h("alice")).status_code == 201
    return eid


def test_record_pdf_appends_attached_pdfs_when_the_person_asks(client, world):
    eid = _record_with_attachments(client, world, "Attach on", "APPENDED-MARK")
    get = lambda fmt: client.get("/api/v2/experiments/%d" % eid, params={"format": fmt}, headers=world.h("alice"))
    try:
        _set_pdf_pref(client, world, 0)
        off = _pages(get("pdf").content)
        assert not any("APPENDED-MARK" in t for t in off)
        assert not any("PDF attachment:" in t for t in off)
        _set_pdf_pref(client, world, 1)
        on = _pages(get("pdf").content)
        assert len(on) == len(off) + 3
        assert [t.strip().splitlines()[0] for t in on[-3:]] == ["APPENDED-MARK page %d" % n for n in (1, 2, 3)]
        own = "\n".join(on[:-3])
        assert "its 3 pages follow this record" in own
        assert "not added to this PDF: it could not be read as a PDF" in own        # the broken file is named
        assert own.count("PDF attachment:") == 2                                    # notes.txt is not a PDF
        assert "page 1 of %d" % len(on) in on[0]                                   # the footer counts every page
        # PDF/A: no other file's pages, each PDF attachment named as not added
        archival = _pages(get("pdfa").content)
        assert not any("APPENDED-MARK" in t for t in archival)
        assert "\n".join(archival).replace("\n", " ").count("not added to an archival (PDF/A) copy") == 2
        # the ZIP's PDF carries them too; the ZIP-A's does not
        z = zipfile.ZipFile(io.BytesIO(get("zip").content))
        inner = [n for n in z.namelist() if n.endswith("-LabLynx_OAP-PDF.pdf")][0]
        assert len(_pages(z.read(inner))) == len(on)
    finally:
        _set_pdf_pref(client, world, 0)


def test_include_attachments_alone_does_not_append_as_in_2x(client, world):
    # 2.x's inc_files_pdf only lists the files; appending their pages is append_pdfs alone (decided 2026-11-12)
    eid = _record_with_attachments(client, world, "Attach list only", "LISTONLY-MARK")
    r = client.patch("/api/v2/users/me", json={"inc_files_pdf": 1, "append_pdfs": 0}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    try:
        pdf = client.get("/api/v2/experiments/%d" % eid, params={"format": "pdf"}, headers=world.h("alice"))
        assert pdf.status_code == 200, pdf.text
        assert not any("LISTONLY-MARK" in t for t in _pages(pdf.content))
    finally:
        client.patch("/api/v2/users/me", json={"inc_files_pdf": 0}, headers=world.h("alice"))


def test_list_pdf_puts_each_records_attachments_after_that_record(client, world):
    b = _new(client, world, title="Attach order B", body="<p>second record</p>")    # the list puts the newest first
    a = _record_with_attachments(client, world, "Attach order A", "FIRST-MARK")
    try:
        _set_pdf_pref(client, world, 1)
        r = client.get("/api/v2/experiments", params={"format": "pdf", "q": "Attach order"}, headers=world.h("alice"))
        assert r.status_code == 200, r.text
        pages = _pages(r.content)
        first = [i for i, t in enumerate(pages) if "FIRST-MARK" in t]
        second = [i for i, t in enumerate(pages) if "second record" in t]
        assert len(first) == 3 and second and max(first) < min(second), (a, b, first, second)
    finally:
        _set_pdf_pref(client, world, 0)


def test_a_pdf_without_its_cross_reference_table_is_still_appended():
    """A PDF written by hand without a cross-reference table (no startxref) is read as viewers read it; one with no
    objects at all is named, never appended."""
    from oap.exports import render
    bare = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 300]/Contents 4 0 R/Resources<<>>>>endobj\n"
            b"4 0 obj<</Length 27>>stream\n0 0 1 rg 20 20 260 260 re f\nendstream endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n")
    blob, pages = render._pdf_pages(bare)
    assert blob is not None and pages == 1
    assert len(_pages(blob)) == 1
    assert render._pdf_pages(b"%PDF-1.4 this is not a real PDF") == (None, "it could not be read as a PDF")
    assert render._pdf_pages(b"") == (None, "it could not be read as a PDF")
