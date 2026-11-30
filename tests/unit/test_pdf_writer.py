# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The PDF writer is the Platform's, one package with two modes."""
import io
import os
import re

import pikepdf

from oap import pdf
from oap.exports import render
from oap.pdf import archival

OAP_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PDF_DIR = os.path.join(OAP_DIR, "oap", "pdf")


def test_the_drawing_mode_writes_a_pdf_with_the_core_fonts_alone():
    """Core fonts need neither fontTools nor Pillow, so the Platform can draw without them."""
    doc = pdf.FPDF("P", "mm", "A4")
    doc.add_page()
    doc.set_font("Helvetica", "B", 12)
    doc.cell(0, 8, "Record 42", new_x="LMARGIN", new_y="NEXT")
    doc.set_font("Helvetica", "", 10)
    doc.multi_cell(0, 5, "A paragraph long enough to wrap across the page more than once, " * 4)
    data = bytes(doc.output())
    assert data.startswith(b"%PDF-")
    with pikepdf.open(io.BytesIO(data)) as p:
        assert len(p.pages) == 1


def test_the_exports_write_with_the_writers_archival_mode():
    assert render.pdf is archival
    doc = archival.Document(title="T", archival=True)
    doc.heading("T")
    doc.paragraph("text")
    with pikepdf.open(io.BytesIO(doc.bytes())) as p:
        assert len(p.pages) == 1


def test_no_pdf_writing_code_outside_the_writer():
    """A file that writes a PDF header or a PDF cross-reference table lives in oap/pdf only."""
    mark = re.compile(rb"%PDF-1\.|b\"xref\\n|'xref\\n'|\"xref\\n\"")
    found = []
    for root, dirs, names in os.walk(os.path.join(OAP_DIR, "oap")):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        if os.path.commonpath([root, PDF_DIR]) == PDF_DIR:
            continue
        for n in names:
            if n.endswith(".py") and mark.search(open(os.path.join(root, n), "rb").read()):
                found.append(os.path.relpath(os.path.join(root, n), OAP_DIR))
    assert not found, found


def test_the_writer_is_offered_under_agpl_only():
    """Every source file of the writer says AGPL-3.0-only and the guide says what that means."""
    for n in os.listdir(PDF_DIR):
        if n.endswith(".py"):
            head = open(os.path.join(PDF_DIR, n), encoding="utf-8").read(200)
            assert "SPDX-License-Identifier: AGPL-3.0-only" in head, n
    guide = open(os.path.join(OAP_DIR, "docs", "application-guide.md"), encoding="utf-8").read()
    assert "offered under AGPL-3.0 only" in guide
    assert "anyone other than LabLynx that includes the PDF writer does so on AGPL-3.0 terms" in guide
    assert "LabLynx's own applications are not\naffected" in guide or "LabLynx's own applications are not affected" in guide
    notice = open(os.path.join(OAP_DIR, "NOTICE"), encoding="utf-8").read()
    assert "fontTools" in notice and "Pillow" in notice
