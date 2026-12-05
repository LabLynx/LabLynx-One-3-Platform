# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""SE13 (ASVS V5.2.2, CWE-434): the type kept with an attachment comes from its own bytes and its name, never the
type the sender stated. A name claiming a signed type over other bytes is refused before anything is stored."""
import hashlib
import io
import os
import zipfile

import pytest

from oap import errors
from oap.files import filetype

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 40
PDF = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n"
HTML = b"<!doctype html><html><body><script>alert(1)</script></body></html>"


def _docx():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
    return buf.getvalue()


# ------------------------------------------------------------------ the decision on its own
@pytest.mark.parametrize("name,head,kept", [
    ("plot.png", PNG, "image/png"),
    ("report.pdf", PDF, "application/pdf"),
    ("photo.JPG", b"\xff\xd8\xff\xe0\x00\x10JFIF", "image/jpeg"),
    ("notes.docx", _docx(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    ("run.eln", _docx(), "application/vnd.eln+zip"),
    ("pic.webp", b"RIFF\x24\x00\x00\x00WEBPVP8 ", "image/webp"),
    ("data.csv", b"a,b\n1,2\n", "text/csv"),
    ("readme", b"plain words", "application/octet-stream"),
    ("instrument.dat", PNG, "image/png"),                       # no claim in the name: the bytes say what it is
    ("dump.txt", b"MZ\x90\x00\x03\x00\x00\x00", "application/octet-stream"),  # text named over binary bytes
    ("blob.txt", b"\x00\x01\x02binary", "application/octet-stream"),
    ("logo.svg", b'<?xml version="1.0"?>\n<!-- x -->\n<svg xmlns="http://www.w3.org/2000/svg"/>', "image/svg+xml"),
])
def test_the_kept_type_comes_from_bytes_and_name(name, head, kept):
    assert filetype.decide(name, head) == kept


@pytest.mark.parametrize("name,head", [
    ("result.png", HTML), ("report.pdf", HTML), ("notes.docx", PDF), ("scan.tiff", PNG), ("empty.png", b""),
    ("drawing.svg", HTML), ("table.xlsx", b"a,b\n1,2\n"),
])
def test_a_name_claiming_a_signed_type_over_other_bytes_is_refused(name, head):
    with pytest.raises(errors.OAPError) as ex:
        filetype.decide(name, head)
    assert ex.value.status == 415 and os.path.splitext(name)[1].lower() in ex.value.message


def test_an_import_keeps_a_mismatched_file_but_not_its_claimed_type():
    assert filetype.decide("result.png", HTML, strict=False) == "application/octet-stream"
    assert filetype.decide("drawing.svg", HTML, strict=False) == "application/octet-stream"


# ------------------------------------------------------------------ through the API
def _new(client, world):
    r = client.post("/api/v2/experiments", json={"title": "SE13"}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _up(client, world, eid, name, data, stated):
    return client.post("/api/v2/experiments/%d/uploads" % eid, files={"file": (name, data, stated)},
                       headers=world.h("alice"))


def _kept(pool, data):
    with pool.tx() as tx:
        return tx.val("SELECT mime FROM oap.uploads WHERE sha256 = :s ORDER BY id DESC LIMIT 1",
                      s=hashlib.sha256(data).digest())


def test_an_upload_keeps_the_type_its_bytes_prove_not_the_one_stated(client, world, pool):
    eid = _new(client, world)
    r = _up(client, world, eid, "plot.png", PNG, "text/html")          # stated text/html: never kept
    assert r.status_code == 201, r.text
    assert _kept(pool, PNG) == "image/png"
    uid = int(r.headers["location"].rsplit("/", 1)[-1])
    b = client.get("/api/v2/experiments/%d/uploads/%d" % (eid, uid), params={"format": "binary"},
                   headers=world.h("alice"))
    assert b.headers["content-type"].startswith("image/png")
    assert b.headers["x-content-type-options"] == "nosniff" and b.headers["content-disposition"].startswith("attachment;")
    notes = b"just notes, said to be a page"
    assert _up(client, world, eid, "notes.txt", notes, "text/html").status_code == 201
    assert _kept(pool, notes) == "text/plain"


def test_an_upload_whose_bytes_contradict_its_name_is_refused_and_nothing_is_attached(client, world, pool):
    eid = _new(client, world)
    r = _up(client, world, eid, "result.png", HTML, "image/png")
    assert r.status_code == 415, r.text
    assert ".png" in r.json()["message"]
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.file_blobs WHERE sha256 = :s", s=hashlib.sha256(HTML).digest()) == 0
    assert client.get("/api/v2/experiments/%d/uploads" % eid, headers=world.h("alice")).json() == []


def test_a_replacement_is_held_to_the_same_rule(client, world, pool):
    eid = _new(client, world)
    r = _up(client, world, eid, "plot.png", PNG, "image/png")
    uid = int(r.headers["location"].rsplit("/", 1)[-1])
    url = "/api/v2/experiments/%d/uploads/%d" % (eid, uid)
    bad = client.post(url, files={"file": ("plot.png", HTML, "image/png")}, data={"action": "replace"},
                      headers=world.h("alice"))
    assert bad.status_code == 415, bad.text
    good = client.post(url, files={"file": ("report.pdf", PDF, "text/html")}, data={"action": "replace"},
                       headers=world.h("alice"))
    assert good.status_code == 201, good.text
    assert _kept(pool, PDF) == "application/pdf"
