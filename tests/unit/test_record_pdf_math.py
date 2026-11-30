# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - exports a record in the Compatibility API's shape, and names the PDF format's own Resources key; a line naming one of the platform's own routes is not covered
"""The record PDF draws a record's TeX as math, as 2.x does: MathJax 3.2.2 under Node.js turns
each expression into SVG (oap/pdf/texmath.py, mathjax/tex2svg.js) and the writer draws it once as a Form XObject.

Needs Node.js (the api and worker images carry it, build/api/Dockerfile). pikepdf, test-only, reads the files back."""
import hashlib
import json
import os
import re
import sys

import pytest

from oap.exports import render
from oap.pdf import archival, document, svg, texmath

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
pikepdf = pytest.importorskip("pikepdf")
import pdfa_check  # noqa: E402

MATH = ("<p>Inline $x^2+y^2=z^2$ and \\(\\frac{a}{b}\\), a price of \\$5</p>"
        "<p>$$\\begin{align} a &amp;= b \\\\ c &amp;= d \\end{align}$$</p>")
PLAIN = "<p>Inline x^2+y^2=z^2 and a price of 5</p>"


def _rec(body, title="Math"):
    return {"title": title, "type": "experiments", "date": "2026-11-11", "fullname": "Pat Example", "body": body}


def _forms(blob):
    return len(re.findall(rb"/Subtype /Form", blob))


def _page_text(blob):
    doc = pikepdf.open(__import__("io").BytesIO(blob))
    return b"".join(p.Contents.read_bytes() for p in doc.pages).decode("latin-1")


# ------------------------------------------------------------------------------------------- finding TeX

def test_find_reads_the_delimiters_new_reads():
    runs = texmath.find("a $x$ b $$y$$ c \\(z\\) d \\[w\\] e")
    maths = [(r[1], r[2]) for r in runs if r[0] == "math"]
    assert maths == [("x", False), ("y", True), ("z", False), ("w", True)]
    assert [r[1] for r in runs if r[0] == "text"] == ["a ", " b ", " c ", " d ", " e"]


def test_find_an_escaped_dollar_is_a_dollar_and_braces_must_balance():
    assert texmath.find("costs \\$5 and \\$6") == [("text", "costs $5 and $6")]
    runs = texmath.find("$\\text{a $ b}$ after")
    assert runs[0] == ("math", "\\text{a $ b}", False, "$\\text{a $ b}$")
    assert texmath.find("an open $\\frac{ never closes") == [("text", "an open $\\frac{ never closes")]


def test_find_a_bare_environment_is_a_block():
    runs = texmath.find("x \\begin{align} a &= b \\end{align} y")
    assert runs[1] == ("math", "\\begin{align} a &= b \\end{align}", True, "\\begin{align} a &= b \\end{align}")


def test_paragraphs_is_none_without_tex_and_splits_blocks():
    assert texmath.paragraphs(PLAIN) is None
    assert texmath.paragraphs("<p>a dollar \\$5 only</p>") is None
    paras = texmath.paragraphs("<p>one $x$</p><div>two<br>three &amp; $y$</div>")
    assert len(paras) == 2
    assert paras[1][0] == ("text", "two\nthree & ")


# ------------------------------------------------------------------------------------------- the PDF

def test_the_pdf_draws_each_formula_as_a_drawn_object_and_plain_text_draws_none():
    with_math = render.to_pdf([_rec(MATH)], "Math")
    plain = render.to_pdf([_rec(PLAIN)], "Plain")
    assert with_math[:4] == b"%PDF"
    assert _forms(plain) == 0
    assert _forms(with_math) == 3                  # x^2+y^2=z^2, a/b and the align block
    text = _page_text(with_math)
    assert len(re.findall(r"/X\d+ Do", text)) == 3
    assert "$" not in text.replace("$5", "")        # no delimiter is left in the text, the escaped dollar prints
    assert "(Inline) Tj" in text and "a price of $5" in text


def test_numbered_equations_are_laid_out_across_the_line():
    blob = render.to_pdf([_rec(MATH)], "Math")
    doc = pikepdf.open(__import__("io").BytesIO(blob))
    boxes = sorted(float(x.BBox[2]) - float(x.BBox[0]) for x in doc.pages[0].Resources.XObject.values())
    width = archival.PAGE_W - 2 * archival.MARGIN
    assert boxes[-1] >= width                      # the align block (with its numbers) spans the text width


def test_each_record_numbers_its_equations_from_one():
    a = render.to_pdf([_rec(MATH, "A"), _rec(MATH, "B")], "Two")
    doc = pikepdf.open(__import__("io").BytesIO(a))
    bodies = [x.read_bytes() for p in doc.pages for x in p.Resources.XObject.values()]
    # the same formulas in both records draw the same, number (1) and (2) included
    assert len(bodies) == 6 and bodies[:3] == bodies[3:]


def test_the_archival_pdf_with_math_is_still_pdfa():
    blob = render.to_pdf([_rec(MATH)], "Math", True)
    assert _forms(blob) == 3
    assert pdfa_check.check(blob) == []


def test_without_node_math_prints_as_typed_and_the_export_still_works(monkeypatch):
    monkeypatch.setenv("OAP_NODE", "/bin/false")
    monkeypatch.setattr(texmath, "_cache", {})
    blob = render.to_pdf([_rec(MATH)], "Math")
    assert _forms(blob) == 0
    assert "$x^2+y^2=z^2$" in _page_text(blob)


def test_mathjax_files_that_differ_from_the_pins_are_never_run(monkeypatch, tmp_path):
    pins = json.load(open(texmath.VENDOR, encoding="utf-8"))
    pins["files"]["es5/node-main.js"] = "0" * 64
    bad = tmp_path / "vendor.json"
    bad.write_text(json.dumps(pins))
    monkeypatch.setattr(texmath, "VENDOR", str(bad))
    monkeypatch.setattr(texmath, "_checked", {})
    monkeypatch.setattr(texmath, "_cache", {})
    assert texmath.vendored_ok() is False
    assert _forms(render.to_pdf([_rec(MATH)], "Math")) == 0


def test_the_vendored_files_are_the_pinned_release():
    pins = json.load(open(texmath.VENDOR, encoding="utf-8"))
    assert pins["name"] == "mathjax" and pins["version"] == "3.2.2" and pins["license"] == "Apache-2.0"
    base = os.path.join(texmath.MJ_DIR, "mathjax-3.2.2")
    on_disk = sorted(os.path.relpath(os.path.join(d, n), base) for d, _s, ns in os.walk(base) for n in ns)
    assert on_disk == sorted(pins["files"])
    for rel, want in pins["files"].items():
        assert hashlib.sha256(open(os.path.join(base, rel), "rb").read()).hexdigest() == want, rel


def test_tex2svg_reports_the_release_and_refuses_bad_tex_alone():
    got = texmath.render([[{"tex": "x^2", "display": False}, {"tex": "\\frac{", "display": False}]], 800)
    assert got[0][0].startswith("<svg") and got[0][1] is None


# ------------------------------------------------------------------------------------------- the writer

def test_a_nested_svg_maps_its_viewbox_into_its_viewport():
    art = ('<svg xmlns="http://www.w3.org/2000/svg" width="100" height="50">'
           '<svg x="10" y="0" width="20" height="50" viewBox="0 0 2 5" preserveAspectRatio="xMinYMin">'
           '<rect width="2" height="5"/></svg></svg>')
    doc = document.FPDF("P", "pt", (200, 200))
    doc.add_page()
    svg.SVGObject(art).draw_into(doc, 0, 0, 100, 50)
    ops = "\n".join(doc._pages[1])
    assert "10 0 0 10 10 0 cm" in ops               # scale min(20/2, 50/5) = 10, placed at x 10


def test_a_form_is_drawn_once_and_placed_by_name():
    doc = document.FPDF("P", "pt", (200, 200))
    doc.add_page()
    art = svg.SVGObject('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" '
                        'fill-opacity="0.5"/></svg>')
    i = doc.svg_form(art, 20, 20)
    doc.place_form(i, 10, 10)
    doc.place_form(i, 50, 10)
    blob = bytes(doc.output())
    pdf = pikepdf.open(__import__("io").BytesIO(blob))
    xo = pdf.pages[0].Resources.XObject
    assert list(xo.keys()) == ["/X1"] and xo["/X1"].Subtype == "/Form"
    assert "/ExtGState" in xo["/X1"].Resources              # the form names the transparency it uses
    assert len(re.findall(rb"/X1 Do", pdf.pages[0].Contents.read_bytes())) == 2
