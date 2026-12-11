# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: record-kind - the stored kind code a record carries, as render.py reads it (Charter 7.3)
"""Findings of a security code review in the exports and the PDF writer, one test or a few per finding, each failing on
the code before the fix. No database."""
import hashlib
import io
import json
import os
import sys
import time
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap import errors  # noqa: E402
from oap.exports import eln, importer, render  # noqa: E402
from oap.pdf import svg  # noqa: E402

MB = 1024 * 1024


# --- F-002: an SVG's <use> expansions have a total budget -----------------------------------------------------------

class _Canvas:
    """What draw_into draws on: points, top-down, operators kept in a list."""
    k = 1.0
    h = 100.0

    def __init__(self):
        self.ops = []

    def _out(self, op):
        self.ops.append(op)

    def _gstate(self, fill_alpha=1.0, stroke_alpha=1.0):
        return "GS1"


def fan_out_svg(levels=12, branches=3):
    """Group i holds `branches` <use> of group i+1; the last holds one square. Drawn in full that is
    branches**(levels-1) squares (177,147 here), from a file of under 2 KB."""
    groups = []
    for i in range(levels - 1):
        groups.append('<g id="g%d">%s</g>' % (i, "".join('<use href="#g%d"/>' % (i + 1) for _ in range(branches))))
    groups.append('<g id="g%d"><rect width="1" height="1"/></g>' % (levels - 1))
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><defs>%s</defs><use href="#g0"/></svg>'
            % "".join(groups))


def squares_drawn(svg_text):
    canvas = _Canvas()
    t0 = time.monotonic()
    svg.SVGObject(svg_text).draw_into(canvas, 0, 0, 10, 10)
    return "\n".join(canvas.ops).count(" h f"), time.monotonic() - t0


def test_f002_a_self_multiplying_use_drawing_stops_at_the_budget():
    n, _secs = squares_drawn(fan_out_svg())
    assert n <= 50000, "an SVG of %d bytes drew %d squares" % (len(fan_out_svg()), n)


def test_f002_a_self_referencing_group_ends_quickly():
    text = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><g id="a"><use href="#a"/><use href="#a"/>'
            '<rect width="1" height="1"/></g></svg>')
    obj = svg.SVGObject(text)
    canvas = _Canvas()
    t0 = time.monotonic()
    obj.draw_into(canvas, 0, 0, 10, 10)
    assert time.monotonic() - t0 < 10 and len(canvas.ops) < 200000
    assert obj.truncated


def test_f002_an_ordinary_drawing_is_drawn_whole():
    n, _secs = squares_drawn(fan_out_svg(levels=4, branches=3))       # 27 squares
    assert n == 27


# --- F-003: a PDF export reads attached PDFs only up to the export limit ---------------------------------------------

def _tiny_pdf():
    from oap.pdf import archival as pdf
    doc = pdf.Document("tiny")
    doc.paragraph("an attached PDF")
    return doc.bytes()


class _Store:
    def __init__(self, blobs):
        self.blobs = {hashlib.sha256(b).digest(): b for b in blobs}
        self.opened = []

    def open(self, sha):
        self.opened.append(sha)
        return io.BytesIO(self.blobs[sha])


class _Tx:
    def __init__(self, files):
        self.files = files

    def all(self, _sql, **params):
        return self.files.get(params.get("rid"), [])


def _export_pdf(monkeypatch, files, store, limit_mb):
    import types
    seen = {}
    monkeypatch.setattr(render, "wants_attached_pdfs", lambda tx, p: True)
    monkeypatch.setattr(render.fstore, "for_settings", lambda cfg: store)
    monkeypatch.setattr(render, "to_pdf", lambda recs, title, archival, attached, tz=None: seen.setdefault("a", attached) and b"%PDF")
    rec = {"id": 1, "_rid": 1, "_kind": "experiments", "title": "F-003", "type": "experiments"}
    render.render(_Tx({1: files}), types.SimpleNamespace(export_max_mb=limit_mb), None, None, [1], "pdf",
                  "https://r2.test", recs=[rec])
    return seen["a"][1]


def test_f003_an_attached_pdf_past_the_export_limit_is_never_read(monkeypatch):
    small = _tiny_pdf()
    big = small + b"%" * (2 * MB)                                     # stands in for a 100 MB attachment
    store = _Store([small, big])
    files = [{"id": 1, "real_name": "small.pdf", "sha256": hashlib.sha256(small).digest(), "size": len(small)},
             {"id": 2, "real_name": "big.pdf", "sha256": hashlib.sha256(big).digest(), "size": len(big)}]
    got = _export_pdf(monkeypatch, files, store, limit_mb=1)
    assert hashlib.sha256(big).digest() not in store.opened, "the over-limit PDF was read into memory"
    assert got[2][0] is None and "limit" in got[2][1], got[2]
    assert got[1][0] is not None                                      # the one within the limit is still added


def test_f003_a_file_larger_than_its_recorded_size_is_read_no_further_than_the_limit(monkeypatch):
    big = _tiny_pdf() + b"%" * (2 * MB)
    store = _Store([big])
    files = [{"id": 1, "real_name": "lies.pdf", "sha256": hashlib.sha256(big).digest(), "size": 10}]
    got = _export_pdf(monkeypatch, files, store, limit_mb=1)
    assert got[1][0] is None and "limit" in got[1][1], got[1]


# --- F-016: an .eln import creates at most OAP_IMPORT_MAX_RECORDS records -------------------------------------------

def _eln(n):
    buf = io.BytesIO()
    graph = [{"@id": "./", "@type": "Dataset", "hasPart": [{"@id": "./r%d/" % i} for i in range(n)]}]
    graph += [{"@id": "./r%d/" % i, "@type": "Dataset", "name": "Record %d" % i} for i in range(n)]
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("x/ro-crate-metadata.json", json.dumps({"@graph": graph}))
    return buf


def _import(monkeypatch, n, most):
    import types
    created = []
    monkeypatch.setattr(importer.U, "max_bytes", lambda tx: 100 * MB)
    monkeypatch.setattr(importer.S, "_check_can_write_key", lambda p: None)
    monkeypatch.setattr(importer, "_create", lambda *a, **k: created.append(a[5]["title"]))
    buf = _eln(n)
    cfg = types.SimpleNamespace(import_max_records=most)
    try:
        return importer.run(None, cfg, None, None, "f016.eln", buf, len(buf.getvalue()), {}), created
    except errors.OAPError as e:
        return e, created


def test_f016_an_eln_listing_more_records_than_the_limit_is_refused_before_any_is_created(monkeypatch):
    got, created = _import(monkeypatch, 5, most=3)
    assert isinstance(got, errors.OAPError) and got.status == 413, got
    assert created == []


def test_f016_an_eln_within_the_limit_imports_every_record(monkeypatch):
    got, created = _import(monkeypatch, 3, most=3)
    assert got == 3 and created == ["Record 0", "Record 1", "Record 2"]


def test_f016_the_limit_is_a_server_setting_with_a_default():
    from oap import settings
    assert settings.Settings.__dataclass_fields__["import_max_records"].default == 10000
    assert settings._MAP["OAP_IMPORT_MAX_RECORDS"] == "import_max_records"                   # noqa: SLF001
    assert "import_max_records" in settings._INTS                                           # noqa: SLF001


# --- F-021: an attachment's name stays inside its record's folder in a ZIP or .eln -----------------------------------

BAD_NAMES = ["../../evil.txt", "..\\..\\win.txt", "/etc/abs.txt", "..", "new\nline.txt"]


def _archive_world():
    blob = b"data"
    sha = hashlib.sha256(blob).digest()
    store = _Store([blob])
    files = {1: [{"id": i + 1, "real_name": n, "sha256": sha, "size": len(blob), "mime": "text/plain"}
                 for i, n in enumerate(BAD_NAMES)]}
    rec = {"id": 1, "_rid": 1, "_kind": "experiments", "title": "F-021", "body": "", "type": "experiments",
           "elabid": "20261127-f021", "userid": 1, "firstname": "A", "lastname": "T"}
    return _Tx(files), store, [rec]


def _check_members(names, folder_prefix):
    attached = [n for n in names if not n.endswith((".pdf", "export.json", "ro-crate-metadata.json"))]
    assert len(attached) == len(BAD_NAMES), names
    for n in attached:
        parts = n.split("/")
        assert n.startswith(folder_prefix) and ".." not in parts and "\\" not in n, n
        assert not any(ord(c) < 32 for c in n) and len(parts) == folder_prefix.count("/") + 1, n


def test_f021_zip_member_names_stay_in_the_record_folder():
    tx, store, recs = _archive_world()
    data = render.to_zip(tx, store, recs, "F-021")
    folder = render._folder(recs[0]) + "/"                                        # noqa: SLF001
    _check_members(zipfile.ZipFile(io.BytesIO(data)).namelist(), folder)


def test_f021_eln_member_names_stay_in_the_record_folder():
    tx, store, recs = _archive_world()
    data = eln.build(tx, store, recs, "2026-11-27", "https://r2.test", render.files_of)
    names = zipfile.ZipFile(io.BytesIO(data)).namelist()
    root = names[0].split("/")[0]
    _check_members(names, "%s/%s/" % (root, render._folder(recs[0])))            # noqa: SLF001


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
