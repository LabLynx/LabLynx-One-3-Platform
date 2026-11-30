# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Serialize a drawn document as a PDF 1.4 file (ISO 32000-1, sections 7.3 to 7.5), or, in the
archival mode, as PDF/A-2b (ISO 19005-2, conformance B).

The file is: header, numbered indirect objects, a cross-reference table giving each object's
byte offset, and a trailer naming the catalog and the document information dictionary. The
archival mode adds what PDF/A asks of the same file: a PDF 1.7 header, every font embedded (a core
font is refused), an sRGB output intent (icc.py), XMP metadata naming PDF/A-2 conformance B and
agreeing with the document information, and a file identifier in the trailer.
"""
import hashlib
import re
import zlib

from . import icc
from .fonts import FPDFException, escape_bytes, whole_text

PRODUCER = "LabLynx PDF writer"


class _File:
    def __init__(self, compress):
        self.buf = bytearray()
        self.offsets = {}
        self.n = 0
        self.compress = compress

    def reserve(self):
        self.n += 1
        return self.n

    def write(self, s):
        self.buf += s.encode("latin-1") if isinstance(s, str) else s

    def obj(self, num, body):
        self.offsets[num] = len(self.buf)
        self.write("%d 0 obj\n" % num)
        self.write(body)
        self.write("\nendobj\n")

    def stream(self, num, data, extra="", compress=None):
        if isinstance(data, str):
            data = data.encode("latin-1")
        compress = self.compress if compress is None else compress
        filt = ""
        if compress:
            data = zlib.compress(data)
            filt = "/Filter /FlateDecode "
        self.offsets[num] = len(self.buf)
        self.write("%d 0 obj\n<<%s%s/Length %d>>\nstream\n" % (num, filt, extra, len(data)))
        self.write(data)
        self.write("\nendstream\nendobj\n")


def _date(dt):
    s = dt.strftime("D:%Y%m%d%H%M%S")
    off = dt.utcoffset()
    if off is None or off.total_seconds() == 0:
        return s + "Z"
    mins = int(off.total_seconds() // 60)
    sign = "+" if mins >= 0 else "-"
    mins = abs(mins)
    return s + "%s%02d'%02d'" % (sign, mins // 60, mins % 60)


def _text(s):
    s = whole_text(s)
    try:
        return "(" + escape_bytes(s.encode("latin-1")) + ")"
    except UnicodeEncodeError:
        return "<" + (b"\xfe\xff" + s.encode("utf-16-be")).hex().upper() + ">"


def _subset_tag(font):
    h = hashlib.sha1(("%s|%s" % (font.ps_name, sorted(font.used))).encode()).digest()
    return "".join(chr(65 + b % 26) for b in h[:6])


def _widths_array(font, gids):
    """The /W array: runs of consecutive glyph numbers with their widths."""
    out = []
    run_start, run = None, []
    prev = None
    for g in gids:
        if prev is not None and g == prev + 1:
            run.append(font.gw[g])
        else:
            if run:
                out.append("%d [%s]" % (run_start, " ".join(str(w) for w in run)))
            run_start, run = g, [font.gw[g]]
        prev = g
    if run:
        out.append("%d [%s]" % (run_start, " ".join(str(w) for w in run)))
    return "[" + " ".join(out) + "]"


def _to_unicode(font, gids):
    lines = ["/CIDInit /ProcSet findresource begin", "12 dict begin", "begincmap",
             "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def",
             "/CMapName /Adobe-Identity-UCS def", "/CMapType 2 def",
             "1 begincodespacerange", "<0000> <FFFF>", "endcodespacerange"]
    items = [(g, font.used[g]) for g in gids if g in font.used]
    for i in range(0, len(items), 100):
        chunk = items[i:i + 100]
        lines.append("%d beginbfchar" % len(chunk))
        for g, ch in chunk:
            lines.append("<%04X> <%s>" % (g, whole_text(ch).encode("utf-16-be").hex().upper()))
        lines.append("endbfchar")
    lines += ["endcmap", "CMapName currentdict /CMap defineresource pop", "end", "end"]
    return "\n".join(lines)


def write_document(pdf):
    archival = getattr(pdf, "archival", False)
    f = _File(pdf.compress)
    f.write(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" if archival else b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    pages_id = f.reserve()
    page_ids = []
    nb = pdf.page
    bodies = {}
    for n in range(1, nb + 1):
        body = "\n".join(pdf._pages[n])
        if pdf.str_alias_nb_pages:
            body = _replace_alias(pdf, body, pdf.str_alias_nb_pages, str(nb))
        bodies[n] = body

    # ---- fonts
    font_refs = []
    for font in sorted(pdf.fonts.values(), key=lambda x: x.i):
        if font.kind == "core":
            if not getattr(font, "used_any", True):
                continue
            if archival:
                raise FPDFException("Archival (PDF/A) output embeds every font, and %s is a core font that "
                                    "is never embedded: use a TrueType face (add_font)" % font.name)
            fid = f.reserve()
            enc = "" if font.name in ("Symbol", "ZapfDingbats") else " /Encoding /WinAnsiEncoding"
            f.obj(fid, "<</Type /Font /Subtype /Type1 /BaseFont /%s%s>>" % (font.name, enc))
            font_refs.append((font.i, fid))
            continue
        if not font.used:
            continue
        gids = sorted(set(font.used) | {0})
        tag = _subset_tag(font)
        base = "%s+%s" % (tag, font.ps_name)
        type0 = f.reserve()
        cid = f.reserve()
        desc = f.reserve()
        ff = f.reserve()
        tu = f.reserve()
        program = font.subset_program()
        f.obj(type0, "<</Type /Font /Subtype /Type0 /BaseFont /%s /Encoding /Identity-H "
                     "/DescendantFonts [%d 0 R] /ToUnicode %d 0 R>>" % (base, cid, tu))
        f.obj(cid, "<</Type /Font /Subtype /CIDFontType2 /BaseFont /%s "
                   "/CIDSystemInfo <</Registry (Adobe) /Ordering (Identity) /Supplement 0>> "
                   "/FontDescriptor %d 0 R /DW %d /W %s /CIDToGIDMap /Identity>>"
              % (base, desc, font.missing_width, _widths_array(font, gids)))
        flags = 4 | (64 if font.italic_angle else 0)
        f.obj(desc, "<</Type /FontDescriptor /FontName /%s /Flags %d /FontBBox [%s] "
                    "/ItalicAngle %s /Ascent %d /Descent %d /CapHeight %d /StemV 80 "
                    "/MissingWidth %d /FontFile2 %d 0 R>>"
              % (base, flags, " ".join(str(v) for v in font.bbox),
                 ("%g" % font.italic_angle), font.ascent, font.descent, font.cap_height,
                 font.missing_width, ff))
        f.stream(ff, program, extra="/Length1 %d " % len(program), compress=True)
        f.stream(tu, _to_unicode(font, gids))
        font_refs.append((font.i, type0))

    # ---- images
    img_refs = []
    for info in sorted(pdf.images.values(), key=lambda x: x["i"]):
        iid = f.reserve()
        smask = ""
        if info.get("smask") is not None:
            sid = f.reserve()
            f.stream(sid, info["smask"], extra="/Type /XObject /Subtype /Image /Width %d "
                     "/Height %d /ColorSpace /DeviceGray /BitsPerComponent 8 "
                     % (info["w"], info["h"]), compress=True)
            smask = "/SMask %d 0 R " % sid
        if info["filter"] == "DCTDecode":
            f.offsets[iid] = len(f.buf)
            data = info["data"]
            f.write("%d 0 obj\n<</Type /XObject /Subtype /Image /Width %d /Height %d "
                    "/ColorSpace /%s /BitsPerComponent 8 %s%s/Filter /DCTDecode /Length %d>>"
                    "\nstream\n" % (iid, info["w"], info["h"], info["cs"],
                                    "/Decode [1 0 1 0 1 0 1 0] " if info["cs"] == "DeviceCMYK"
                                    and info.get("adobe_invert") else "", smask, len(data)))
            f.write(data)
            f.write("\nendstream\nendobj\n")
        else:
            f.stream(iid, info["data"], extra="/Type /XObject /Subtype /Image /Width %d "
                     "/Height %d /ColorSpace /%s /BitsPerComponent 8 %s"
                     % (info["w"], info["h"], info["cs"], smask), compress=True)
        img_refs.append((info["i"], iid))

    # ---- graphics states
    gs_refs = []
    for (fa, sa), name in pdf._gstates.items():
        gid = f.reserve()
        f.obj(gid, "<</Type /ExtGState /ca %.4f /CA %.4f>>" % (fa, sa))
        gs_refs.append((name, gid))

    # ---- drawn objects (Form XObjects): each names the states it uses
    fonts_by, imgs_by, gs_by = dict(font_refs), dict(img_refs), dict(gs_refs)
    form_refs = []
    for form in getattr(pdf, "forms", ()):
        xid = f.reserve()
        used_g = sorted({m for m in re.findall(r"/(GS\d+) gs", form["body"])} & set(gs_by))
        res = "/ExtGState <<%s>>" % " ".join("/%s %d 0 R" % (g, gs_by[g]) for g in used_g) if used_g else ""
        f.stream(xid, form["body"], extra="/Type /XObject /Subtype /Form /FormType 1 /BBox [%s] /Resources <<%s>> "
                 % (" ".join("%.4f" % v for v in form["bbox"]), res))
        form_refs.append((form["i"], xid))
    forms_by = dict(form_refs)

    # ---- pages, each naming only the fonts, images, drawn objects and states it uses
    for n in range(1, nb + 1):
        body = bodies[n]
        page_id = f.reserve()
        content_id = f.reserve()
        page_ids.append(page_id)
        used_f = sorted({int(m) for m in re.findall(r"/F(\d+) [\d.]+ Tf", body)} & set(fonts_by))
        used_i = sorted({int(m) for m in re.findall(r"/I(\d+) Do", body)} & set(imgs_by))
        used_x = sorted({int(m) for m in re.findall(r"/X(\d+) Do", body)} & set(forms_by))
        used_g = sorted({m for m in re.findall(r"/(GS\d+) gs", body)} & set(gs_by))
        res = ["/ProcSet [/PDF /Text /ImageB /ImageC /ImageI]"]
        if used_f:
            res.append("/Font <<%s>>" % " ".join("/F%d %d 0 R" % (i, fonts_by[i]) for i in used_f))
        if used_i or used_x:
            res.append("/XObject <<%s>>" % " ".join(["/I%d %d 0 R" % (i, imgs_by[i]) for i in used_i]
                                                    + ["/X%d %d 0 R" % (i, forms_by[i]) for i in used_x]))
        if used_g:
            res.append("/ExtGState <<%s>>" % " ".join("/%s %d 0 R" % (g, gs_by[g])
                                                      for g in used_g))
        wpt, hpt = pdf._page_dims[n]
        f.obj(page_id, "<</Type /Page /Parent %d 0 R /MediaBox [0 0 %.2f %.2f] "
                       "/Resources <<%s>> /Contents %d 0 R>>"
              % (pages_id, wpt, hpt, " ".join(res), content_id))
        f.stream(content_id, body.encode("latin-1"))
    f.obj(pages_id, "<</Type /Pages /Kids [%s] /Count %d>>"
          % (" ".join("%d 0 R" % p for p in page_ids), nb))

    # ---- information and catalog
    info_id = f.reserve()
    info = ["/Producer %s" % _text(pdf.producer or PRODUCER)]
    for key, val in (("Title", pdf.title), ("Author", pdf.author), ("Subject", pdf.subject),
                     ("Keywords", pdf.keywords), ("Creator", pdf.creator)):
        if val:
            info.append("/%s %s" % (key, _text(str(val))))
    if pdf.creation_date:
        info.append("/CreationDate (%s)" % _date(pdf.creation_date))
        if archival:
            info.append("/ModDate (%s)" % _date(pdf.creation_date))
    f.obj(info_id, "<<%s>>" % " ".join(info))
    archive = ""
    if archival:
        meta = f.reserve()
        f.stream(meta, _xmp(pdf), extra="/Type /Metadata /Subtype /XML ", compress=False)
        profile = icc.srgb()
        prof = f.reserve()
        f.stream(prof, profile, extra="/N 3 ", compress=False)
        intent = f.reserve()
        f.obj(intent, "<</Type /OutputIntent /S /GTS_PDFA1 /OutputConditionIdentifier (sRGB IEC61966-2.1) "
                      "/Info (sRGB IEC61966-2.1) /DestOutputProfile %d 0 R>>" % prof)
        archive = " /Metadata %d 0 R /OutputIntents [%d 0 R]" % (meta, intent)
    cat_id = f.reserve()
    lang = " /Lang %s" % _text(pdf.lang) if pdf.lang else ""
    f.obj(cat_id, "<</Type /Catalog /Pages %d 0 R /OpenAction [%d 0 R /FitH null] "
                  "/PageLayout /OneColumn%s%s>>" % (pages_id, page_ids[0], lang, archive))

    xref = len(f.buf)
    f.write("xref\n0 %d\n" % (f.n + 1))
    f.write("0000000000 65535 f \n")
    for i in range(1, f.n + 1):
        f.write("%010d 00000 n \n" % f.offsets[i])
    ident = ""
    if archival:
        fid = hashlib.md5(bytes(f.buf[:xref]) + _date(pdf.creation_date or _now()).encode()).hexdigest().upper()  # noqa: S324 (an id)
        ident = " /ID [<%s> <%s>]" % (fid, fid)
    f.write("trailer\n<</Size %d /Root %d 0 R /Info %d 0 R%s>>\nstartxref\n%d\n%%%%EOF\n"
            % (f.n + 1, cat_id, info_id, ident, xref))
    return bytes(f.buf)


def _now():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc)


def _xml(s):
    s = "".join(ch for ch in whole_text(s) if ch >= " " and ch != "\x7f")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _xmp(pdf):
    """The archival mode's metadata: PDF/A-2 conformance B, and the document information again,
    value for value, as PDF/A requires the two to agree."""
    when = pdf.creation_date or _now()
    off = when.utcoffset()
    iso = when.strftime("%Y-%m-%dT%H:%M:%S") + ("Z" if off is None or not off.total_seconds() else
                                                 when.strftime("%z")[:3] + ":" + when.strftime("%z")[3:])
    x = ('<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>\n'
         '<x:xmpmeta xmlns:x="adobe:ns:meta/">\n'
         '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">\n'
         '<rdf:Description rdf:about="" xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/" '
         'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/" '
         'xmlns:pdf="http://ns.adobe.com/pdf/1.3/">\n'
         '<pdfaid:part>2</pdfaid:part><pdfaid:conformance>B</pdfaid:conformance>\n'
         '<pdf:Producer>%s</pdf:Producer>\n'
         '<xmp:CreateDate>%s</xmp:CreateDate><xmp:ModifyDate>%s</xmp:ModifyDate>\n'
         % (_xml(pdf.producer or PRODUCER), iso, iso))
    if pdf.title:
        x += '<dc:title><rdf:Alt><rdf:li xml:lang="x-default">%s</rdf:li></rdf:Alt></dc:title>\n' % _xml(pdf.title)
    if pdf.author:
        x += '<dc:creator><rdf:Seq><rdf:li>%s</rdf:li></rdf:Seq></dc:creator>\n' % _xml(pdf.author)
    if pdf.subject:
        x += ('<dc:description><rdf:Alt><rdf:li xml:lang="x-default">%s</rdf:li></rdf:Alt></dc:description>\n'
              % _xml(pdf.subject))
    if pdf.keywords:
        x += '<pdf:Keywords>%s</pdf:Keywords>\n' % _xml(pdf.keywords)
    if pdf.creator:
        x += '<xmp:CreatorTool>%s</xmp:CreatorTool>\n' % _xml(pdf.creator)
    x += '</rdf:Description>\n</rdf:RDF>\n</x:xmpmeta>\n<?xpacket end="w"?>'
    return x.encode("utf-8")


def _replace_alias(pdf, body, alias, value):
    out = body.replace(_lit(alias), _lit(value))
    for font in pdf.fonts.values():
        if font.kind == "ttf":
            a = font.pdf_string(alias)[1:-1]
            v = font.pdf_string(value)[1:-1]
            if a:
                out = out.replace(a, v)
    return out


def _lit(s):
    return escape_bytes(s.encode("latin-1"))
