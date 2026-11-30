# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Fonts for the LabLynx PDF writer: the Latin core fonts and embedded TrueType faces.

A core font is never embedded. Every PDF reader carries Helvetica, Times and Courier, so the
writer only needs their advance widths (from the Adobe AFM metrics in _corefonts.py) to measure
and place text, and writes the text as single bytes in WinAnsiEncoding. It therefore takes the characters
WinAnsiEncoding has: Latin-1 plus the typographic ones Windows code page 1252 adds (dashes, curly
quotes, the bullet, the ellipsis, the euro sign, the trade mark sign and a few letters), and
refuses anything else rather than printing a wrong character. A byte 0x80-0x9F given directly
(the bullet "\x95", say) is written as that WinAnsi code.

A TrueType face is embedded as a CIDFontType2 font with Identity-H encoding, so any character
the face has can be printed. Only the glyphs a document used are kept (fontTools' subsetter),
with their glyph numbers unchanged, so the codes written while the page was drawn stay right
whatever else the document goes on to use. A character the face does not have is left out of
the printed text, and measured as the face's missing-glyph width.
"""
import io

from . import _corefonts

CORE_FAMILIES = {
    "helvetica": ("Helvetica", "Helvetica-Bold", "Helvetica-Oblique", "Helvetica-BoldOblique"),
    "arial": ("Helvetica", "Helvetica-Bold", "Helvetica-Oblique", "Helvetica-BoldOblique"),
    "times": ("Times-Roman", "Times-Bold", "Times-Italic", "Times-BoldItalic"),
    "courier": ("Courier", "Courier-Bold", "Courier-Oblique", "Courier-BoldOblique"),
}


class FontFace:
    """A text style: emphasis ("B", "I", "U" or "BOLD", "ITALICS", "UNDERLINE", combined),
    text color, fill color, size in points and family. Any of them may be None, meaning
    "whatever is current"."""

    def __init__(self, family=None, emphasis=None, size_pt=None, color=None, fill_color=None):
        self.family = family
        self.emphasis = _emphasis(emphasis)
        self.size_pt = size_pt
        self.color = _rgb_tuple(color)
        self.fill_color = _rgb_tuple(fill_color)

    def __repr__(self):
        return "FontFace(family=%r, emphasis=%r, size_pt=%r, color=%r, fill_color=%r)" % (
            self.family, self.emphasis, self.size_pt, self.color, self.fill_color)


def _emphasis(e):
    if e is None:
        return None
    s = str(getattr(e, "name", e)).upper()
    out = ""
    for word, letter in (("BOLD", "B"), ("ITALICS", "I"), ("ITALIC", "I"), ("UNDERLINE", "U")):
        if word in s:
            out += letter
            s = s.replace(word, "")
    for letter in "BIU":
        if letter in s and letter not in out:
            out += letter
    return "".join(c for c in "BIU" if c in out)


def _rgb_tuple(c):
    if c is None:
        return None
    if isinstance(c, str):
        t = c.strip().lstrip("#")
        if len(t) == 3:
            t = "".join(ch * 2 for ch in t)
        return tuple(int(t[i:i + 2], 16) for i in (0, 2, 4))
    if isinstance(c, (int, float)):
        return (c, c, c)
    return tuple(c)


class FPDFException(Exception):
    """Raised for a call the writer cannot honor."""


class FPDFUnicodeEncodingException(FPDFException):
    """A core font was given a character outside Latin-1."""


# The characters WinAnsiEncoding (Windows code page 1252) places at 0x80-0x9F, which Latin-1
# leaves to control codes: what a core font can print beyond Latin-1.
_WINANSI = {bytes([b]).decode("cp1252"): b for b in range(0x80, 0xA0)
            if b not in (0x81, 0x8D, 0x8F, 0x90, 0x9D)}


class CoreFont:
    """One of the twelve Latin core fonts. Never embedded."""

    kind = "core"

    def __init__(self, base_name, index):
        self.name = base_name
        self.i = index
        self.cw = _corefonts.WIDTHS[base_name]
        self.desc = _corefonts.DESCRIPTORS[base_name]
        self.used_any = False
        self.up, self.ut = -100, 50                 # underline position and thickness

    def encode(self, text):
        try:
            return text.encode("latin-1")
        except UnicodeEncodeError:
            pass
        out = bytearray()
        for i, c in enumerate(text):
            o = ord(c)
            if o < 256:
                out.append(o)
                continue
            b = _WINANSI.get(c)
            if b is None:
                raise FPDFUnicodeEncodingException(
                    'Character "%s" at index %d in text is outside the range of characters '
                    'supported by the font used: "%s". Please consider using a Unicode font.'
                    % (c, i, self.name))
            out.append(b)
        return bytes(out)

    def can_encode(self, ch):
        return ord(ch) < 256 or ch in _WINANSI

    def char_width(self, ch):
        """Advance of one character in 1/1000 em."""
        o = ord(ch)
        if o > 255:
            o = _WINANSI.get(ch)
            if o is None:
                return 0
        return self.cw[o]

    def str_width(self, text):
        cw = self.cw
        total = 0
        for c in text:
            o = ord(c)
            if o > 255:
                o = _WINANSI.get(c)
                if o is None:
                    continue
            total += cw[o]
        return total

    def drawable(self, text):
        return text

    def pdf_string(self, text):
        self.used_any = True
        return "(" + escape_bytes(self.encode(text)) + ")"


class TTFFont:
    """A TrueType face, embedded and subset when the document is written."""

    kind = "ttf"

    def __init__(self, path, index, family, style, reader="fonttools"):
        self.path = path
        self.i = index
        self.family = family
        self.style = style
        # Two readers, one face. The drawing mode reads and subsets with fontTools; the archival mode
        # (FPDF(archival=True)) with the writer's own reader (ttf.py), which needs no package and keeps
        # every glyph number, so the Platform's exports run on a server without fontTools.
        self.reader = reader
        self.__dict__.update(_load_builtin(path) if reader == "builtin" else _load_ttf(path))
        self.used = {}                                         # gid -> unicode text

    def char_width(self, ch):
        g = self.cmap.get(ord(ch))
        if g is None:
            return self.missing_width
        return self._gw_name(g)

    def _gw_name(self, gname):
        gid = self._gid(gname)
        return self.gw[gid]

    def _gid(self, gname):
        return self.gid_of[gname]

    def str_width(self, text):
        total = 0
        cmap = self.cmap
        for c in text:
            g = cmap.get(ord(c))
            total += self.missing_width if g is None else self._gw_name(g)
        return total

    def drawable(self, text):
        """The text with the characters this face cannot print taken out."""
        return "".join(c for c in text if ord(c) in self.cmap)

    def encode(self, text):
        out = bytearray()
        for c in text:
            g = self.cmap.get(ord(c))
            if g is None:
                continue
            gid = self._gid(g)
            self.used.setdefault(gid, c)
            out += bytes(((gid >> 8) & 0xFF, gid & 0xFF))
        return bytes(out)

    def pdf_string(self, text):
        return "<" + self.encode(text).hex().upper() + ">"

    def subset_program(self):
        """The face cut down to the glyphs used, glyph numbers kept."""
        if self.reader == "builtin":
            return self._tt.subset(sorted(set(self.used) | {0}))
        from fontTools import subset
        from fontTools.ttLib import TTFont
        opts = subset.Options()
        opts.retain_gids = True
        opts.notdef_outline = True
        opts.name_IDs = ["*"]
        opts.name_legacy = True
        opts.name_languages = ["*"]
        opts.layout_features = []
        opts.hinting = False
        opts.drop_tables += ["GSUB", "GPOS", "GDEF", "kern", "DSIG"]
        font = TTFont(io.BytesIO(self.data))
        gids = sorted(set(self.used) | {0})
        sub = subset.Subsetter(options=opts)
        sub.populate(gids=gids)
        sub.subset(font)
        buf = io.BytesIO()
        font.save(buf)
        font.close()
        return buf.getvalue()


_TTF_CACHE = {}


def _load_ttf(path):
    """What a face says about itself, read once per file (and again if the file changes)."""
    import os
    from fontTools.ttLib import TTFont
    key = (os.path.abspath(path), os.path.getmtime(path), os.path.getsize(path))
    got = _TTF_CACHE.get(key)
    if got is not None:
        return got
    with open(path, "rb") as fh:
        data = fh.read()
    tt = TTFont(io.BytesIO(data), lazy=False)
    upm = tt["head"].unitsPerEm
    order = tt.getGlyphOrder()
    hmtx = tt["hmtx"].metrics
    scale = 1000.0 / upm
    gw = [int(round(hmtx[g][0] * scale)) for g in order]
    ps = None
    for rec in tt["name"].names:
        if rec.nameID == 6:
            try:
                ps = rec.toUnicode()
                break
            except Exception:                                  # noqa: BLE001
                pass
    os2 = tt["OS/2"] if "OS/2" in tt else None
    hhea = tt["hhea"]
    head = tt["head"]
    got = {
        "data": data,
        "upm": upm,
        "cmap": dict(tt.getBestCmap() or {}),
        "glyph_order": order,
        "gid_of": {n: i for i, n in enumerate(order)},
        # integer thousandths of an em, the precision a PDF width array carries
        "gw": gw,
        "missing_width": gw[0] if gw else 600,
        "ps_name": "".join(c for c in (ps or "Font") if c.isalnum() or c in "-_") or "Font",
        "ascent": int(round((getattr(os2, "sTypoAscender", None) or hhea.ascent) * scale)),
        "descent": int(round((getattr(os2, "sTypoDescender", None) or hhea.descent) * scale)),
        "cap_height": int(round((getattr(os2, "sCapHeight", 0) or hhea.ascent) * scale)),
        "bbox": [int(round(v * scale)) for v in (head.xMin, head.yMin, head.xMax, head.yMax)],
        "italic_angle": float(tt["post"].italicAngle) if "post" in tt else 0.0,
        "up": (tt["post"].underlinePosition * scale) if "post" in tt else -100,
        "ut": (tt["post"].underlineThickness * scale) if "post" in tt else 50,
    }
    tt.close()
    _TTF_CACHE[key] = got
    return got


def _load_builtin(path):
    """What a face says about itself, read by the writer's own TrueType reader (ttf.py): the same
    fields _load_ttf gives, with the character map naming glyph numbers rather than glyph names."""
    import os
    from . import ttf
    key = ("builtin", os.path.abspath(path), os.path.getmtime(path), os.path.getsize(path))
    got = _TTF_CACHE.get(key)
    if got is not None:
        return got
    f = ttf.Font(path)
    if not f.embeddable:
        raise FPDFException("The font %s does not allow embedding" % os.path.basename(path))
    gw = [int(round(f.width(g))) for g in range(f.num_glyphs)]
    got = {
        "_tt": f,
        "data": f.data,
        "upm": f.units,
        "cmap": dict(f.cmap),
        "glyph_order": list(range(f.num_glyphs)),
        "gid_of": {g: g for g in range(f.num_glyphs)},
        "gw": gw,
        "missing_width": gw[0] if gw else 600,
        "ps_name": "".join(c for c in (f.ps_name or "Font") if c.isalnum() or c in "-_") or "Font",
        "ascent": f.scale(f.ascent),
        "descent": f.scale(f.descent),
        "cap_height": f.scale(f.cap_height),
        "bbox": [f.scale(v) for v in f.bbox],
        "italic_angle": f.italic_angle,
        "up": -100,
        "ut": 50,
    }
    _TTF_CACHE[key] = got
    return got


def whole_text(s):
    """`s` with any lone surrogate (half of a character, which no encoding can write) replaced by
    U+FFFD, the replacement character."""
    s = str(s)
    try:
        s.encode("utf-16-be")
        return s
    except UnicodeEncodeError:
        return s.encode("utf-16-be", "surrogatepass").decode("utf-16-be", "replace")


def escape_bytes(b):
    """Bytes as the inside of a PDF literal string."""
    s = b.decode("latin-1")
    return (s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            .replace("\r", "\\r"))
