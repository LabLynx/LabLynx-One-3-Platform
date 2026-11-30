# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - exports a record in the Compatibility API's shape, and names the PDF format's own Resources key; a line naming one of the platform's own routes is not covered
"""LabLynx OAP's PDF/A-2b files against tests/pdfa_check.py: they pass, and each rule refuses a file broken for
that rule, so a rule that stopped reading the file would show here. pikepdf is a test-only library; a run
without it skips these, and the acceptance check then reports them as not passed."""
import functools
import io
import os
import re
import sys

import pytest

from oap.exports import render
from oap.pdf import archival as pdf

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
pikepdf = pytest.importorskip("pikepdf")
import pdfa_check  # noqa: E402


@functools.lru_cache(maxsize=1)
def _doc():
    d = pdf.Document(title="Résumé — αβγ Ж", author="Alice Test", subject="test", archival=True)
    d.heading("Heading with ü, €, ✓ and 漢")          # 漢 is not in DejaVu Sans: it prints as '?'
    d.field("Date", "2026-10-28")
    d.paragraph("Plain paragraph. " * 60)
    return d.bytes()


def _record():
    rec = {"title": "Batch 7 — Ölprobe", "type": "experiments", "date": "2026-10-28", "fullname": "Alice Test",
           "tags": "a|b", "body": "<p>Body with <b>bold</b> and ✓</p>", "steps": [{"body": "step", "finished": 1}],
           "comments": [{"fullname": "Bob", "created_at": "2026-10-28 10:00:00", "comment": "Looks good"}],
           "uploads": [{"real_name": "x.csv", "filesize": 3, "hash": "ab" * 32}],
           "changelog": [{"created_at": "2026-10-28", "fullname": "Alice", "target": "title", "content": "x"}],
           "metadata": '{"extra_fields": {"Yield": {"value": "42", "unit": "%"}}}'}
    return render.to_pdf([rec, rec], "Two records", True)


def _edit(fn):
    """The good file with one change made through pikepdf, saved with nothing else touched."""
    with pikepdf.open(io.BytesIO(_doc())) as doc:
        fn(doc)
        out = io.BytesIO()
        doc.save(out, object_stream_mode=pikepdf.ObjectStreamMode.disable, fix_metadata_version=False,
                 compress_streams=False, stream_decode_level=pikepdf.StreamDecodeLevel.none)
    return out.getvalue()


def _bytes(fn):
    return lambda: fn(_doc())


def _catalog(key, value):
    def apply(doc):
        doc.Root[key] = value(doc)
    return lambda: _edit(apply)


def _page(key, value):
    def apply(doc):
        doc.pages[0].obj[key] = value(doc)
    return lambda: _edit(apply)


def _prepend(doc, ops):
    page = doc.pages[0]
    page.obj.Contents = doc.make_stream(ops + b"\n" + page.obj.Contents.read_bytes())


def _content(ops):
    return lambda: _edit(lambda doc: _prepend(doc, ops))


def _no_intent(ops):
    def apply(doc):
        del doc.Root.OutputIntents
        _prepend(doc, ops)
    return lambda: _edit(apply)


def _xmp(old, new):
    def apply(doc):
        raw = doc.Root.Metadata.read_bytes()
        assert old in raw
        doc.Root.Metadata = doc.make_stream(raw.replace(old, new), Type=pikepdf.Name.Metadata, Subtype=pikepdf.Name.XML)
    return lambda: _edit(apply)


def _ext_state(key, value):
    def apply(doc):
        doc.pages[0].obj.Resources.ExtGState = pikepdf.Dictionary(G0=pikepdf.Dictionary({key: value}))
    return lambda: _edit(apply)


def _xobject(subtype, keys=None):
    def apply(doc):
        s = pikepdf.Stream(doc, b"x")
        s.Subtype = pikepdf.Name("/" + subtype)
        for k, v in (keys or {}).items():
            s[k] = v
        doc.pages[0].obj.Resources.XObject = pikepdf.Dictionary(X0=doc.make_indirect(s))
    return lambda: _edit(apply)


def _stream_key(key, value):
    def apply(doc):
        s = pikepdf.Stream(doc, b"x")
        s[key] = value
        doc.Root.Junk = doc.make_indirect(s)
    return lambda: _edit(apply)


def _font(fn):
    def apply(doc):
        fonts = doc.pages[0].obj.Resources.Font
        fn(fonts[list(fonts.keys())[0]])
    return lambda: _edit(apply)


def _no_key(path, key):
    def fn(font):
        target = font
        for step in path:
            target = target[step] if isinstance(step, int) else target[step]
        del target[key]
    return _font(fn)


def _wider(font):
    w = font.DescendantFonts[0].W
    w[1] = pikepdf.Array([int(w[1][0]) + 50])


def _encoding(font):
    font.Encoding = pikepdf.Name("/Bogus")


def _second_intent(doc):
    first = doc.Root.OutputIntents[0]
    other = pikepdf.Dictionary(Type=pikepdf.Name.OutputIntent, S=pikepdf.Name.GTS_PDFA1,
                               DestOutputProfile=doc.make_stream(first.DestOutputProfile.read_bytes(), N=3))
    doc.Root.OutputIntents.append(doc.make_indirect(other))


def _profile_ref(doc):
    doc.Root.OutputIntents[0].DestOutputProfileRef = pikepdf.Dictionary()


def _bad_profile(doc):
    doc.Root.OutputIntents[0].DestOutputProfile = doc.make_stream(b"junk" * 50, N=3)


def _length_plus_one(data):
    m = re.search(rb"/Length (\d+)", data)
    return data[:m.start()] + b"/Length %d" % (int(m.group(1)) + 5) + data[m.end():]


def _no_metadata(doc):
    del doc.Root.Metadata


D = pikepdf.Dictionary
N = pikepdf.Name
PART, CONF = b"<pdfaid:part>2</pdfaid:part>", b"<pdfaid:conformance>B</pdfaid:conformance>"
BROKEN = {
    "6.1.2-1": _bytes(lambda d: b"x" + d),
    "6.1.2-2": _bytes(lambda d: d.replace(b"%\xe2\xe3\xcf\xd3", b"%abcd", 1)),
    "14.4-1": _bytes(lambda d: d.replace(b"/ID [<", b"/XD [<")),
    "6.1.3-2": _bytes(lambda d: re.sub(rb"trailer\n<<", b"trailer\n<< /Encrypt 1 0 R ", d, count=1)),
    "7.5.5-3": _bytes(lambda d: d + b"junk\n"),
    "6.1.4-2": _bytes(lambda d: d.replace(b"\nxref\n0 ", b"\nxref \n0 ")),
    "6.1.7.1-1": _bytes(_length_plus_one),
    "6.1.7.1-2": _bytes(lambda d: d.replace(b"stream\n", b"stream\r", 1)),
    "6.1.7.1-3": _stream_key("/F", pikepdf.String("x")),
    "6.1.7.2-1": _stream_key("/Filter", N.LZWDecode),
    "6.1.9-1": _bytes(lambda d: d.replace(b"\n2 0 obj\n", b"\n2  0 obj\n")),
    "6.1.13-1": _catalog("/Junk", lambda doc: 2 ** 31 + 5),
    "6.1.13-3": _catalog("/Junk", lambda doc: pikepdf.String("x" * 32768)),
    "6.1.13-4": _catalog("/Junk", lambda doc: pikepdf.Name("/" + "a" * 128)),
    "6.1.13-7": _bytes(lambda d: re.sub(rb"/Size \d+", b"/Size 9000000", d)),
    "6.1.13-8": _content(b"q " * 29 + b"Q " * 29),
    "6.2.2-1": _content(b"xyz"),
    "7.8.3-2": _content(b"BT /F9 12 Tf ET"),
    "6.2.3-2": lambda: _edit(_second_intent),
    "Annex A-3": lambda: _edit(_profile_ref),
    "14.11.5-1": lambda: _edit(_bad_profile),
    "6.2.4.3-2": _no_intent(b"0 0 0 rg"),
    "6.2.4.3-3": _content(b"0 0 0 1 k"),
    "6.2.4.3-4": _no_intent(b"0.5 g"),
    "6.2.5-1": _ext_state("/TR", N.Identity),
    "6.2.5-2": _ext_state("/TR2", N.Identity),
    "6.2.5-3": _ext_state("/HTP", N.Identity),
    "11.3.5-1": _ext_state("/BM", N.Bogus),
    "6.2.6-1": _content(b"/Bogus ri"),
    "6.2.8-1": _xobject("Image", {"/Alternates": pikepdf.Array()}),
    "6.2.8-2": _xobject("Image", {"/OPI": D()}),
    "6.2.8-3": _xobject("Image", {"/Interpolate": True}),
    "6.2.9-1": _xobject("Form", {"/OPI": D()}),
    "6.2.9-2": _xobject("Form", {"/Ref": D()}),
    "6.2.9-3": _xobject("PS"),
    "9.6.2.1-1": _no_key([], "/Type"),
    "9.6.2.1-2": _no_key([], "/Subtype"),
    "9.9-1": _no_key(["/DescendantFonts", 0, "/FontDescriptor"], "/FontFile2"),
    "6.2.11.3.1-1": _no_key(["/DescendantFonts", 0], "/CIDSystemInfo"),
    "9.7.4-1": _no_key(["/DescendantFonts", 0], "/CIDToGIDMap"),
    "9.7.5.2-1": _font(_encoding),
    "6.2.11.5-1": _font(_wider),
    "9.6.6.4-2": _content(b"BT /F1 12 Tf <7FFF> Tj ET"),
    "6.2.11.8-1": _content(b"BT /F1 12 Tf <0000> Tj ET"),
    "6.3.2-1": _page("/Annots", lambda doc: pikepdf.Array([D(Subtype=N.Text)])),
    "12.5.6.1-1": _page("/Annots", lambda doc: pikepdf.Array([D(Subtype=N.Sound, F=4)])),
    "6.4.2-1": _catalog("/AcroForm", lambda doc: D(XFA=pikepdf.Array())),
    "6.4.2-2": _catalog("/NeedsRendering", lambda doc: True),
    "12.6.4.1-1": _catalog("/OpenAction", lambda doc: D(S=N.Launch)),
    "6.5.2-1": _catalog("/AA", lambda doc: D()),
    "6.5.2-2": _page("/AA", lambda doc: D()),
    "6.10-1": _catalog("/Names", lambda doc: D(AlternatePresentations=D())),
    "6.10-2": _page("/PresSteps", lambda doc: D()),
    "6.11-1": _catalog("/Requirements", lambda doc: pikepdf.Array()),
    "14.3.2-1": lambda: _edit(_no_metadata),
    "6.6.2.1-2": _xmp(b"<?xpacket begin=", b'<?xpacket bytes="1" begin='),
    "6.6.2.1-3": _xmp(b"<?xpacket begin=", b'<?xpacket encoding="UTF-8" begin='),
    "6.6.4-1": _xmp(PART, b""),
    "6.6.4-2": _xmp(PART, b"<pdfaid:part>3</pdfaid:part>"),
    "6.6.4-3": _xmp(CONF, b"<pdfaid:conformance>A</pdfaid:conformance>"),
    "6.6.4-4": _xmp(PART, b'<x:part xmlns:x="http://www.aiim.org/pdfa/ns/id/">2</x:part>'),
    "6.6.4-5": _xmp(CONF, b'<x:conformance xmlns:x="http://www.aiim.org/pdfa/ns/id/">B</x:conformance>'),
}


def test_pdfa_rules_pass_our_files():
    for blob in (_doc(), _record()):
        assert pdfa_check.check(blob) == []


def test_pdfa_rules_saving_through_pikepdf_changes_no_verdict():
    assert pdfa_check.check(_edit(lambda doc: None)) == []


def test_pdfa_rules_each_has_a_broken_file():
    assert set(BROKEN) == set(pdfa_check.RULES)


@pytest.mark.parametrize("rule_id", sorted(BROKEN))
def test_pdfa_rules_refuse_the_file_broken_for_each(rule_id):
    found = pdfa_check.check(BROKEN[rule_id]())
    assert rule_id in {f[0] for f in found}, found


def test_pdfa_rules_state_what_they_leave_out():
    covered = len(pdfa_check.RULES)
    left = sum(int(re.search(r"(\d+) rules?\)", k).group(1)) for k in pdfa_check.NOT_COVERED)
    assert covered + left == pdfa_check.PROFILE_RULES, (covered, left)
