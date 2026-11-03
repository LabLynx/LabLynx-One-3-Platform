# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - not the platform's word: Resources here is the PDF format's own dictionary key (ISO 32000-1), read from exported files
"""A test-only check of a PDF/A-2b file, in Python, reading the file with pikepdf and never with oap/exports.

Rule ids are the clause and test number of the published PDF/A-2B validation profile (veraPDF's, read at
demo.verapdf.org/api/profiles/2b on 2026-10-31; it has 144 rules). Ids beginning 6. are clauses of ISO 19005-2;
the others are the ISO 32000-1 sections the profile cites. RULES says what this check enforces, and NOT_COVERED
says what it leaves out and why.

This is not a validator and it certifies nothing. It covers the rules a file from LabLynx OAP's own writer could
break, and it was written by the same hands as the writer, so it is a second reading of the file, not an
independent one. There is no open PDF/A validator in Python or Node.js to use instead (2026-10-31).
"""
import io
import re
import struct
import xml.etree.ElementTree as ET

import pikepdf

PROFILE_RULES = 144
NOT_COVERED = {
    "XMP extension schemas (6.6.2.3.1, 6.6.2.3.2, 6.6.2.3.3: 21 rules)": "the writer declares none",
    "digital signatures (Annex B, 12.8.1, 12.8.4: 5 rules)": "the writer signs nothing inside the PDF",
    "JPEG 2000 data (6.2.8.3: 5 rules)": "the writer embeds no images",
    "image and mask details (8.9.5.1: 2 rules)": "the writer embeds no images",
    "inline images (6.1.10: 1 rule)": "the writer emits none",
    "optional content (6.9: 4 rules)": "the writer emits none",
    "embedded files (6.8: 2 rules)": "the writer emits none",
    "separation, DeviceN and overprint color (6.2.4.4, 8.6.6.5, 8.6.7, 6.1.13-9: 4 rules)": "the writer emits none",
    "halftones (6.2.5-4, 6.2.5-5, Table 130: 3 rules)": "the writer emits none",
    "simple fonts, font-name encoding (9.6.2.1-3 to -6, 9.9-7, 6.2.11.4.2-1, 6.2.11.6, 7.3.5: 11 rules)":
        "the writer's archival fonts are composite with plain ASCII names; some of these are real gaps",
    "embedded CMap files (6.2.11.3.3, 6.1.13-10, 9.7.5.2-3: 3 rules)": "the writer uses Identity-H, never embedding one",
    "CIDSet (6.2.11.4.2-2: 1 rule)": "the writer writes no CIDSet",
    "annotation, widget and named-action detail (6.3.2-2, 6.3.3, 6.4.1, 12.6.4.11: 9 rules)": "the writer emits none",
    "hexadecimal strings, reals and page size (6.1.6, 6.1.13-2, -5, -11: 5 rules)": "not read here: real gaps",
    "ICC input profiles (8.6.5.5: 1 rule)": "the writer has no ICCBased color space",
    "XMP package conformance (two unnumbered rules: 2 rules)": "needs a full XMP parser: real gaps",
    "transparency without an output intent (11.3.4-2: 1 rule)": "the writer always has an output intent",
    "amd and corr prefixes (6.6.4-6, -7: 2 rules)": "the writer writes neither property",
}
FILTERS = {"ASCIIHexDecode", "ASCII85Decode", "RunLengthDecode", "FlateDecode", "CCITTFaxDecode", "JBIG2Decode",
           "DCTDecode", "JPXDecode"}
OPERATORS = set("b B b* B* BDC BI BMC BT BX c cm CS cs d d0 d1 Do DP EI EMC ET EX f F f* G g gs h i ID j J K k l "
                "m M MP n q Q re RG rg ri s S SC sc SCN scn sh T* Tc Td TD Tf Tj TJ TL Tm Tr Ts Tw Tz v w W W* y "
                "' \" INLINE".split())
ACTIONS = {"Launch", "Sound", "Movie", "ResetForm", "ImportData", "Hide", "SetOCGState", "Rendition", "Trans",
           "GoTo3DView", "JavaScript"}
INTENTS = {"RelativeColorimetric", "AbsoluteColorimetric", "Perceptual", "Saturation"}
BLENDS = {"Normal", "Compatible", "Multiply", "Screen", "Overlay", "Darken", "Lighten", "ColorDodge", "ColorBurn",
          "HardLight", "SoftLight", "Difference", "Exclusion", "Hue", "Saturation", "Color", "Luminosity"}
PDFAID = "http://www.aiim.org/pdfa/ns/id/"
RULES = {}


def rule(rule_id, text):
    def add(fn):
        RULES[rule_id] = (text, fn)
        return fn
    return add


def name(value):
    return str(value).lstrip("/")


class File:
    """The bytes, what pikepdf reads from them, and the walks the rules share."""

    def __init__(self, data):
        self.data = data
        self.pdf = None
        self.open_error = ""
        self._ops = None
        self._programs = {}
        try:
            self.pdf = pikepdf.open(io.BytesIO(data))
        except pikepdf.PdfError as e:
            self.open_error = str(e)

    def every(self):
        """Every object reachable from the trailer, once, indirect or not."""
        seen, todo = set(), [self.pdf.trailer]
        while todo:
            o = todo.pop()
            if isinstance(o, pikepdf.Object) and o.is_indirect:
                if o.objgen in seen:
                    continue
                seen.add(o.objgen)
            yield o
            if isinstance(o, pikepdf.Array):
                todo.extend(o)
            elif isinstance(o, (pikepdf.Dictionary, pikepdf.Stream)):
                for k in o.keys():
                    if k != "/Parent":
                        todo.append(o[k])

    def streams(self):
        return [o for o in self.every() if isinstance(o, pikepdf.Stream)]

    def dicts(self):
        return [o for o in self.every() if isinstance(o, (pikepdf.Dictionary, pikepdf.Stream))]

    def pages(self):
        return list(self.pdf.pages)

    def ops(self):
        """Each page's content, as (page number, page, operands, operator)."""
        if self._ops is None:
            self._ops = []
            for n, page in enumerate(self.pages(), 1):
                for operands, operator in pikepdf.parse_content_stream(page):
                    self._ops.append((n, page, operands, str(operator)))
        return self._ops

    def program(self, font):
        if font.objgen not in self._programs:
            self._programs[font.objgen] = font_program(font)
        return self._programs[font.objgen]

    def fonts(self):
        """Each composite or simple font a page's resources name, with that name."""
        out = []
        for n, page in enumerate(self.pages(), 1):
            res = page.obj.get("/Resources")
            fonts = res.get("/Font") if res is not None else None
            for key in (fonts.keys() if fonts is not None else []):
                out.append((n, key, fonts[key]))
        return out

    def intents(self):
        arr = self.pdf.Root.get("/OutputIntents")
        return list(arr) if arr is not None else []

    def rgb_intent(self):
        return any(i.get("/DestOutputProfile") is not None and int(i.DestOutputProfile.get("/N", 0)) == 3
                   for i in self.intents())

    def has_intent(self):
        return any(name(i.get("/S", "")) == "GTS_PDFA1" for i in self.intents())

    def xmp(self):
        meta = self.pdf.Root.get("/Metadata")
        return meta.read_bytes() if isinstance(meta, pikepdf.Stream) else b""

    def trailer_text(self):
        m = list(re.finditer(rb"trailer\s*<<(.*?)>>\s*startxref", self.data, re.S))
        return m[-1].group(1) if m else b""

    def stream_spans(self):
        """Walks the objects in file order by /Length, as a reader does, so a font's bytes are never read as syntax."""
        pos = 0
        while True:
            m = re.compile(rb"\d+ +\d+ +obj\s").search(self.data, pos)
            if not m:
                return
            end = self.data.find(b"endobj", m.end())
            at = self.data.find(b"stream", m.end())
            if at < 0 or at > end >= 0 and b"/Length" not in self.data[m.end():at]:
                pos = max(end, m.end())
                continue
            head = self.data[m.end():at]
            length = re.search(rb"/Length (\d+)", head)
            if not length:
                pos = at + 6
                continue
            n = int(length.group(1))
            start = at + 6
            yield start, n
            pos = start + n


def font_program(font):
    """unitsPerEm, widths by glyph and the glyphs with an outline, read from the embedded program's own tables."""
    desc = font.DescendantFonts[0].FontDescriptor
    raw = desc.FontFile2.read_bytes()
    tables = {}
    for i in range(struct.unpack(">H", raw[4:6])[0]):
        tag, _sum, off, size = struct.unpack(">4sIII", raw[12 + 16 * i:28 + 16 * i])
        tables[tag] = (off, size)
    head, hhea, maxp = (raw[tables[t][0]:tables[t][0] + tables[t][1]] for t in (b"head", b"hhea", b"maxp"))
    upem = struct.unpack(">H", head[18:20])[0]
    long_loca = struct.unpack(">h", head[50:52])[0]
    glyphs = struct.unpack(">H", maxp[4:6])[0]
    metrics = struct.unpack(">H", hhea[34:36])[0]
    off = tables[b"hmtx"][0]
    advance = [struct.unpack(">H", raw[off + 4 * i:off + 4 * i + 2])[0] for i in range(metrics)]
    advance += [advance[-1]] * (glyphs - metrics)
    off = tables[b"loca"][0]
    fmt, step = (">I", 4) if long_loca else (">H", 2)
    loca = [struct.unpack(fmt, raw[off + step * i:off + step * (i + 1)])[0] * (1 if long_loca else 2)
            for i in range(glyphs + 1)]
    outlined = {g for g in range(glyphs) if loca[g + 1] > loca[g]}
    return upem, advance, outlined, glyphs


def declared_widths(cid_font):
    out = {}
    w = list(cid_font.get("/W", []))
    i = 0
    while i < len(w) - 1:
        if isinstance(w[i + 1], pikepdf.Array):
            for k, value in enumerate(w[i + 1]):
                out[int(w[i]) + k] = float(value)
            i += 2
        else:
            for g in range(int(w[i]), int(w[i + 1]) + 1):
                out[g] = float(w[i + 2])
            i += 3
    return out


def shown_glyphs(f):
    """(page, font, glyph id) for every glyph a page shows in a composite font."""
    font_of = {}
    current = {}
    for n, page, operands, op in f.ops():
        if op == "Tf":
            current[n] = str(operands[0])
            continue
        if op not in ("Tj", "'", '"', "TJ"):
            continue
        res = page.obj.get("/Resources")
        fonts = res.get("/Font") if res is not None else None
        font = fonts.get(current.get(n, "")) if fonts is not None else None
        if font is None or "/DescendantFonts" not in font:
            continue
        font_of.setdefault(n, font)
        parts = operands[-1] if op != "TJ" else [x for x in operands[0] if isinstance(x, pikepdf.String)]
        for s in ([parts] if op != "TJ" else parts):
            raw = bytes(s)
            for i in range(0, len(raw) - 1, 2):
                yield n, font, struct.unpack(">H", raw[i:i + 2])[0]


# File structure


@rule("6.1.2-1", "the file begins at byte zero with %PDF-1.n and one end-of-line marker")
def header(f):
    if not re.match(rb"%PDF-1\.[0-7](\r\n|\n|\r)", f.data):
        yield "the file does not begin with the header"


@rule("6.1.2-2", "the header is followed by a comment of at least four bytes above 127")
def binary_comment(f):
    if not re.match(rb"%PDF-1\.[0-7](?:\r\n|\n|\r)%[\x80-\xff]{4}", f.data):
        yield "no binary comment after the header"


@rule("14.4-1", "the trailer has an ID of two strings")
def trailer_id(f):
    if not re.search(rb"/ID\s*\[\s*<[0-9A-Fa-f]+>\s*<[0-9A-Fa-f]+>\s*\]", f.trailer_text()):
        yield "the trailer has no file identifier"


@rule("6.1.3-2", "the trailer has no Encrypt key")
def not_encrypted(f):
    if b"/Encrypt" in f.trailer_text():
        yield "the trailer has an Encrypt key"


@rule("7.5.5-3", "nothing follows the last end-of-file marker but one end-of-line marker")
def nothing_after_eof(f):
    tail = f.data[f.data.rfind(b"%%EOF") + 5:]
    if tail not in (b"", b"\n", b"\r", b"\r\n"):
        yield "%d bytes after the last %%%%EOF" % len(tail)


@rule("6.1.4-2", "the xref keyword and the subsection header are one end-of-line marker apart")
def xref_keyword(f):
    if not re.search(rb"(?:^|[\r\n])xref(\r\n|\n|\r)\d+ \d+(\r\n|\n|\r| )", f.data):
        yield "no well-formed xref keyword"


@rule("6.1.7.1-1", "each stream's Length matches its bytes")
def stream_length(f):
    for start, n in f.stream_spans():
        body = f.data[start:start + n + 16]
        if not re.match(rb"(\r\n|\n)", body):
            continue                                    # 6.1.7.1-2 reports it
        skip = 2 if body.startswith(b"\r\n") else 1
        if not re.match(rb"(\r\n|\n|\r)?endstream", f.data[start + skip + n:start + skip + n + 12]):
            yield "the stream at byte %d does not end where its Length says" % start


@rule("6.1.7.1-2", "the stream keyword is followed by CR LF or LF")
def stream_keyword(f):
    for start, _n in f.stream_spans():
        if not re.match(rb"(\r\n|\n)", f.data[start:start + 2]):
            yield "the stream at byte %d has no proper end-of-line marker" % start


@rule("6.1.7.1-3", "a stream has no F, FFilter or FDecodeParms key")
def no_external_streams(f):
    for s in f.streams():
        for key in ("/F", "/FFilter", "/FDecodeParms"):
            if key in s:
                yield "a stream has %s" % key


@rule("6.1.7.2-1", "stream filters are the standard ones, not LZW or Crypt")
def filters(f):
    for s in f.streams():
        value = s.get("/Filter")
        for item in (value if isinstance(value, pikepdf.Array) else [] if value is None else [value]):
            if name(item) not in FILTERS:
                yield "a stream uses %s" % name(item)


@rule("6.1.9-1", "an object is headed by one number, one space, one number, one space and obj")
def object_headers(f):
    entries = re.findall(rb"(\d{10}) (\d{5}) n", f.data[f.data.rfind(b"xref\n0 "):])
    for offset, _generation in entries:
        if not re.match(rb"\d+ \d+ obj(\r\n|\n|\r| )", f.data[int(offset):int(offset) + 32]):
            yield "no well-formed object at byte %d" % int(offset)


@rule("6.1.13-1", "no integer above 2147483647 or below -2147483648")
def integers(f):
    for o in f.every():
        if isinstance(o, int) and not isinstance(o, bool) and abs(o) > 2147483647:
            yield "integer %d" % o


@rule("6.1.13-3", "no string longer than 32767 bytes")
def strings(f):
    for o in f.every():
        if isinstance(o, pikepdf.String) and len(bytes(o)) > 32767:
            yield "a string of %d bytes" % len(bytes(o))


@rule("6.1.13-4", "no name longer than 127 bytes")
def names(f):
    for o in f.every():
        if isinstance(o, pikepdf.Name) and len(str(o).encode()) - 1 > 127:
            yield "a name of %d bytes" % (len(str(o).encode()) - 1)
        if isinstance(o, (pikepdf.Dictionary, pikepdf.Stream)):
            for k in o.keys():
                if len(k.encode()) - 1 > 127:
                    yield "a key of %d bytes" % (len(k.encode()) - 1)


@rule("6.1.13-7", "no more than 8388607 indirect objects")
def object_count(f):
    size = re.search(rb"/Size (\d+)", f.trailer_text())
    if not size or int(size.group(1)) - 1 > 8388607:
        yield "the trailer's Size is wrong or too large"


@rule("6.1.13-8", "q and Q are nested no more than 28 levels")
def nesting(f):
    depth, deepest = 0, 0
    for _n, _page, _operands, op in f.ops():
        depth += (op == "q") - (op == "Q")
        deepest = max(deepest, depth)
    if deepest > 28:
        yield "q nested %d levels" % deepest


# Graphics


@rule("6.2.2-1", "content streams use only the operators of ISO 32000-1")
def known_operators(f):
    for n, _page, _operands, op in f.ops():
        if op not in OPERATORS:
            yield "page %d uses %s" % (n, op)


@rule("7.8.3-2", "a content stream's fonts and XObjects are in its resources")
def resources_named(f):
    for n, page, operands, op in f.ops():
        if op in ("Tf", "Do"):
            res = page.obj.get("/Resources")
            group = res.get("/Font" if op == "Tf" else "/XObject") if res is not None else None
            if group is None or str(operands[0]) not in group:
                yield "page %d names %s, which its resources lack" % (n, operands[0])


@rule("6.2.3-2", "every output intent with a profile has the same indirect profile")
def one_profile(f):
    profiles = {i.DestOutputProfile.objgen for i in f.intents() if "/DestOutputProfile" in i}
    if len(profiles) > 1:
        yield "%d different output profiles" % len(profiles)


@rule("Annex A-3", "an output intent has no DestOutputProfileRef")
def no_profile_ref(f):
    for i in f.intents():
        if "/DestOutputProfileRef" in i:
            yield "an output intent has DestOutputProfileRef"


@rule("14.11.5-1", "a PDF/A output intent carries a valid output or monitor profile")
def valid_profile(f):
    if not f.has_intent():
        yield "no GTS_PDFA1 output intent"
    for i in f.intents():
        if "/DestOutputProfile" not in i:
            continue
        raw = i.DestOutputProfile.read_bytes()
        if (len(raw) < 128 or struct.unpack(">I", raw[:4])[0] != len(raw) or raw[36:40] != b"acsp"
                or raw[12:16] not in (b"mntr", b"prtr") or raw[8] >= 5):
            yield "the output profile is not a valid output or monitor profile"
        elif {3: b"RGB ", 4: b"CMYK", 1: b"GRAY"}.get(int(i.DestOutputProfile.get("/N", 0))) != raw[16:20]:
            yield "the output profile's N does not match its color space"


@rule("6.2.4.3-2", "DeviceRGB is used only with an RGB output intent")
def device_rgb(f):
    if any(op in ("rg", "RG") for _n, _p, _o, op in f.ops()) and not f.rgb_intent():
        yield "DeviceRGB with no RGB output intent"


@rule("6.2.4.3-3", "DeviceCMYK is used only with a CMYK output intent")
def device_cmyk(f):
    if any(op in ("k", "K") for _n, _p, _o, op in f.ops()):
        if not any("/DestOutputProfile" in i and int(i.DestOutputProfile.get("/N", 0)) == 4 for i in f.intents()):
            yield "DeviceCMYK with no CMYK output intent"


@rule("6.2.4.3-4", "DeviceGray is used only with an output intent")
def device_gray(f):
    if any(op in ("g", "G") for _n, _p, _o, op in f.ops()) and not f.has_intent():
        yield "DeviceGray with no output intent"


def ext_states(f):
    for page in f.pages():
        res = page.obj.get("/Resources")
        states = res.get("/ExtGState") if res is not None else None
        for key in (states.keys() if states is not None else []):
            yield states[key]


@rule("6.2.5-1", "an ExtGState has no TR key")
def no_tr(f):
    for g in ext_states(f):
        if "/TR" in g:
            yield "an ExtGState has TR"


@rule("6.2.5-2", "an ExtGState's TR2 is Default")
def no_tr2(f):
    for g in ext_states(f):
        if "/TR2" in g and name(g.TR2) != "Default":
            yield "an ExtGState has TR2"


@rule("6.2.5-3", "an ExtGState has no HTP key")
def no_htp(f):
    for g in ext_states(f):
        if "/HTP" in g:
            yield "an ExtGState has HTP"


@rule("11.3.5-1", "blend modes are those of ISO 32000-1")
def blend_modes(f):
    for g in ext_states(f):
        value = g.get("/BM")
        for item in (value if isinstance(value, pikepdf.Array) else [] if value is None else [value]):
            if name(item) not in BLENDS:
                yield "blend mode %s" % name(item)


@rule("6.2.6-1", "rendering intents are the four defined ones")
def rendering_intents(f):
    for n, _page, operands, op in f.ops():
        if op == "ri" and name(operands[0]) not in INTENTS:
            yield "page %d uses rendering intent %s" % (n, name(operands[0]))
    for g in ext_states(f):
        if "/RI" in g and name(g.RI) not in INTENTS:
            yield "an ExtGState uses rendering intent %s" % name(g.RI)


def xobjects(f, subtype):
    return [s for s in f.streams() if name(s.get("/Subtype", "")) == subtype]


@rule("6.2.8-1", "an image has no Alternates key")
def no_alternates(f):
    for s in xobjects(f, "Image"):
        if "/Alternates" in s:
            yield "an image has Alternates"


@rule("6.2.8-2", "an image has no OPI key")
def image_no_opi(f):
    for s in xobjects(f, "Image"):
        if "/OPI" in s:
            yield "an image has OPI"


@rule("6.2.8-3", "an image's Interpolate is false")
def no_interpolate(f):
    for s in xobjects(f, "Image"):
        if "/Interpolate" in s and bool(s.Interpolate):
            yield "an image has Interpolate true"


@rule("6.2.9-1", "a form XObject has no OPI, Subtype2 PS or PS key")
def form_keys(f):
    for s in xobjects(f, "Form"):
        if "/OPI" in s or "/PS" in s or name(s.get("/Subtype2", "")) == "PS":
            yield "a form XObject has a forbidden key"


@rule("6.2.9-2", "there are no reference XObjects")
def no_reference_xobjects(f):
    for s in xobjects(f, "Form"):
        if "/Ref" in s:
            yield "a form XObject has Ref"


@rule("6.2.9-3", "there are no PostScript XObjects")
def no_postscript(f):
    if xobjects(f, "PS"):
        yield "a PostScript XObject"


# Fonts


@rule("9.6.2.1-1", "a font dictionary's Type is Font")
def font_type(f):
    for n, key, font in f.fonts():
        if name(font.get("/Type", "")) != "Font":
            yield "page %d font %s has no Type" % (n, key)


@rule("9.6.2.1-2", "a font dictionary has a valid Subtype")
def font_subtype(f):
    for n, key, font in f.fonts():
        if name(font.get("/Subtype", "")) not in ("Type1", "MMType1", "TrueType", "Type3", "Type0", "CIDFontType0",
                                                  "CIDFontType2"):
            yield "page %d font %s has no valid Subtype" % (n, key)


@rule("9.9-1", "every font is embedded")
def fonts_embedded(f):
    for n, key, font in f.fonts():
        program = font.DescendantFonts[0] if "/DescendantFonts" in font else font
        desc = program.get("/FontDescriptor")
        if desc is None or not any(k in desc for k in ("/FontFile", "/FontFile2", "/FontFile3")):
            yield "page %d font %s is not embedded" % (n, key)


# The profile asks nothing of CIDSystemInfo under Identity-H; ISO 32000-1, Table 117 requires it, so this does too.
@rule("6.2.11.3.1-1", "a composite font's CIDFont has CIDSystemInfo")
def cid_system_info(f):
    for n, key, font in f.fonts():
        if "/DescendantFonts" in font:
            info = font.DescendantFonts[0].get("/CIDSystemInfo")
            if info is None or not all(k in info for k in ("/Registry", "/Ordering", "/Supplement")):
                yield "page %d font %s has no CIDSystemInfo" % (n, key)


@rule("9.7.4-1", "an embedded Type 2 CIDFont has a CIDToGIDMap")
def cid_to_gid(f):
    for n, key, font in f.fonts():
        if "/DescendantFonts" in font and name(font.DescendantFonts[0].get("/Subtype", "")) == "CIDFontType2":
            if "/CIDToGIDMap" not in font.DescendantFonts[0]:
                yield "page %d font %s has no CIDToGIDMap" % (n, key)


@rule("9.7.5.2-1", "a composite font's CMap is predefined, here Identity-H or Identity-V")
def cmap_name(f):
    for n, key, font in f.fonts():
        if "/DescendantFonts" in font and name(font.get("/Encoding", "")) not in ("Identity-H", "Identity-V"):
            yield "page %d font %s has CMap %s" % (n, key, font.get("/Encoding", ""))


def embedded_composite(f):
    done = set()
    for _n, _key, font in f.fonts():
        if "/DescendantFonts" in font and font.objgen not in done and "/FontFile2" in font.DescendantFonts[0].get(
                "/FontDescriptor", {}):
            done.add(font.objgen)
            yield font


@rule("6.2.11.5-1", "the widths declared agree with the embedded font program")
def widths_agree(f):
    for font in embedded_composite(f):
        upem, advance, _outlined, _count = f.program(font)
        for gid, declared in declared_widths(font.DescendantFonts[0]).items():
            actual = advance[gid] * 1000.0 / upem if gid < len(advance) else -1
            if abs(actual - declared) > 1:
                yield "glyph %d declares width %g and the program says %g" % (gid, declared, actual)


@rule("9.6.6.4-2", "each glyph shown is defined in the embedded program")
def glyphs_defined(f):
    for n, font, gid in shown_glyphs(f):
        _upem, advance, outlined, count = f.program(font)
        blank = gid < count and gid not in outlined
        if gid >= count or (blank and advance[gid] == 0):
            yield "page %d shows glyph %d, which the program does not define" % (n, gid)


@rule("6.2.11.8-1", "no text refers to .notdef")
def no_notdef(f):
    for n, _font, gid in shown_glyphs(f):
        if gid == 0:
            yield "page %d shows .notdef" % n


# Annotations, forms and actions


@rule("6.3.2-1", "every annotation has an F key")
def annotations_flagged(f):
    for page in f.pages():
        for a in page.obj.get("/Annots", []):
            if name(a.get("/Subtype", "")) != "Popup" and "/F" not in a:
                yield "an annotation has no F key"


@rule("12.5.6.1-1", "no forbidden annotation types")
def annotation_types(f):
    for page in f.pages():
        for a in page.obj.get("/Annots", []):
            if name(a.get("/Subtype", "")) in ("3D", "Sound", "Screen", "Movie"):
                yield "a %s annotation" % name(a.Subtype)


@rule("6.4.2-1", "the form dictionary has no XFA key")
def no_xfa(f):
    if "/AcroForm" in f.pdf.Root and "/XFA" in f.pdf.Root.AcroForm:
        yield "the form dictionary has XFA"


@rule("6.4.2-2", "the Catalog has no NeedsRendering key")
def no_needs_rendering(f):
    if "/NeedsRendering" in f.pdf.Root:
        yield "the Catalog has NeedsRendering"


@rule("12.6.4.1-1", "no forbidden actions")
def actions(f):
    for d in f.dicts():
        if "/S" in d and name(d.S) in ACTIONS:
            yield "a %s action" % name(d.S)


@rule("6.5.2-1", "the Catalog has no AA key")
def catalog_aa(f):
    if "/AA" in f.pdf.Root:
        yield "the Catalog has AA"


@rule("6.5.2-2", "a page has no AA key")
def page_aa(f):
    for n, page in enumerate(f.pages(), 1):
        if "/AA" in page.obj:
            yield "page %d has AA" % n


@rule("6.10-1", "the name dictionary has no AlternatePresentations")
def no_alternate_presentations(f):
    if "/Names" in f.pdf.Root and "/AlternatePresentations" in f.pdf.Root.Names:
        yield "the name dictionary has AlternatePresentations"


@rule("6.10-2", "a page has no PresSteps")
def no_pres_steps(f):
    for n, page in enumerate(f.pages(), 1):
        if "/PresSteps" in page.obj:
            yield "page %d has PresSteps" % n


@rule("6.11-1", "the Catalog has no Requirements key")
def no_requirements(f):
    if "/Requirements" in f.pdf.Root:
        yield "the Catalog has Requirements"


# Metadata


@rule("14.3.2-1", "the Catalog has a metadata stream")
def has_metadata(f):
    if not isinstance(f.pdf.Root.get("/Metadata"), pikepdf.Stream):
        yield "the Catalog has no metadata stream"


def xpacket_head(f):
    m = re.search(rb"<\?xpacket\b.*?\?>", f.xmp(), re.S)
    return m.group(0) if m else b""


@rule("6.6.2.1-2", "the XMP packet header has no bytes attribute")
def no_bytes_attribute(f):
    if b"bytes=" in xpacket_head(f):
        yield "the XMP header has a bytes attribute"


@rule("6.6.2.1-3", "the XMP packet header has no encoding attribute")
def no_encoding_attribute(f):
    if b"encoding=" in xpacket_head(f):
        yield "the XMP header has an encoding attribute"


def pdfaid(f, prop):
    try:
        root = ET.fromstring(f.xmp())
    except ET.ParseError:
        return None
    for el in root.iter():
        if el.tag == "{%s}%s" % (PDFAID, prop):
            return (el.text or "").strip()
        value = el.attrib.get("{%s}%s" % (PDFAID, prop))
        if value is not None:
            return value.strip()
    return None


@rule("6.6.4-1", "the XMP carries the PDF/A identification schema")
def identification(f):
    if pdfaid(f, "part") is None or pdfaid(f, "conformance") is None:
        yield "no PDF/A identification in the XMP"


@rule("6.6.4-2", "pdfaid:part is 2")
def part_two(f):
    if pdfaid(f, "part") != "2":
        yield "pdfaid:part is %s" % pdfaid(f, "part")


@rule("6.6.4-3", "pdfaid:conformance is B")
def conformance_b(f):
    if pdfaid(f, "conformance") != "B":
        yield "pdfaid:conformance is %s" % pdfaid(f, "conformance")


@rule("6.6.4-4", "part has the prefix pdfaid")
def part_prefix(f):
    if pdfaid(f, "part") is not None and b"pdfaid:part" not in f.xmp():
        yield "part does not have the prefix pdfaid"


@rule("6.6.4-5", "conformance has the prefix pdfaid")
def conformance_prefix(f):
    if pdfaid(f, "conformance") is not None and b"pdfaid:conformance" not in f.xmp():
        yield "conformance does not have the prefix pdfaid"


BYTE_RULES = {"6.1.2-1", "6.1.2-2", "14.4-1", "6.1.3-2", "7.5.5-3", "6.1.4-2", "6.1.7.1-1", "6.1.7.1-2", "6.1.9-1",
              "6.1.13-7"}


def check(data):
    """[(rule id, what was found)]: an empty list means none of RULES was broken."""
    f = File(data)
    found = []
    for rule_id, (_text, fn) in RULES.items():
        if f.pdf is None and rule_id not in BYTE_RULES:
            continue
        try:
            found += [(rule_id, msg) for msg in fn(f)]
        except (pikepdf.PdfError, KeyError, AttributeError, IndexError, struct.error, ValueError, TypeError) as e:
            found.append((rule_id, "the rule could not read the file: %s" % e))
    if f.pdf is None:
        found.append(("open", f.open_error))
    return found
