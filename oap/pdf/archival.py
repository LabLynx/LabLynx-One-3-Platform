# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The record-export layout (LabLynx OAP's own, the same content as 2.x), drawn by the PDF writer.

This module lays a record out: headings, labelled fields, paragraphs, a footer on every page. It
writes no PDF itself. Every page is drawn through the writer (document.FPDF) and the file is
written by the writer's one serializer (writer.py), in one of its two modes:

  * PDF (archival=False): PDF 1.4 with the standard Helvetica fonts every PDF reader carries, so it
    needs no runtime package (WeasyPrint was the obvious choice, but its hyphenation
    dependency is not under a permissive license). Text is set in WinAnsi (Latin-1); a character
    outside it is written as '?'.
  * PDF/A-2b (archival=True): the writer's archival mode. DejaVu Sans and DejaVu Sans Bold
    (Bitstream Vera license, kept in pdf/fonts with their license) are embedded as CIDFontType2
    with Identity-H, subset to the glyphs used, with widths and a ToUnicode map, read by the
    writer's own TrueType reader (ttf.py, no package); an sRGB output intent (icc.py); XMP metadata
    naming PDF/A-2 conformance B and matching the document information; a file identifier in the
    trailer. Any character the font has prints; one it lacks prints as '?'.

    doc = Document(title="...", archival=True)
    doc.heading("Title"); doc.field("Date", "2026-10-28"); doc.paragraph("text ..."); data = doc.bytes()
"""
import os

from . import ttf
from .document import FPDF

PAGE_W, PAGE_H = 595.28, 841.89        # A4 in points
MARGIN = 50
BODY = 10
LINE = 13
FONT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts")
FONT_FILES = {"F1": "DejaVuSans.ttf", "F2": "DejaVuSans-Bold.ttf"}
PRODUCER = "LabLynx OAP"

# Helvetica advance widths (per 1000 em) for printable ASCII 32..126; others use 556.
_W = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556,
      556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667,
      556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556,
      556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722,
      500, 500, 500, 334, 260, 334, 584]


def text_width(s, size, bold=False):
    w = sum(_W[ord(ch) - 32] if 32 <= ord(ch) <= 126 else 556 for ch in s)
    return w * size / 1000.0 * (1.06 if bold else 1.0)


def _latin1(s):
    return "".join(ch if ord(ch) < 256 and (ch >= " " or ch == "\t") else "?" for ch in str(s).replace("\t", "    "))


def _clean(s):
    return "".join(ch for ch in str(s).replace("\t", "    ") if ch >= " " and ch != "\x7f")


class StandardFonts:
    """Helvetica and Helvetica-Bold, WinAnsi: how the plain layout measures and what it hands the writer."""

    family = "helvetica"

    def width(self, s, size, bold=False):
        return text_width(s, size, bold)

    def prepare(self, s, bold=False):
        return _latin1(s)

    def install(self, doc):
        pass


_FONT_CACHE = {}


def _font(name):
    if name not in _FONT_CACHE:
        _FONT_CACHE[name] = ttf.Font(os.path.join(FONT_DIR, name))
    return _FONT_CACHE[name]


class EmbeddedFonts:
    """DejaVu Sans (regular) and Bold: how the archival layout measures, and the faces the writer embeds."""

    family = "dejavu"

    def __init__(self):
        self.fonts = {False: _font(FONT_FILES["F1"]), True: _font(FONT_FILES["F2"])}
        self.used = {False: {}, True: {}}            # gid -> the text it stands for (ToUnicode)

    def _gid(self, font, ch):
        g = font.cmap.get(ord(ch))
        return g if g else font.cmap.get(ord("?"), 0)

    def width(self, s, size, bold=False):
        f = self.fonts[bold]
        return sum(f.width(self._gid(f, ch)) for ch in _clean(s)) * size / 1000.0

    def prepare(self, s, bold=False):
        """The text as it prints: a character the face lacks becomes '?', never the .notdef glyph."""
        f = self.fonts[bold]
        out = []
        for ch in _clean(s):
            ok = bool(f.cmap.get(ord(ch)))
            self.used[bold].setdefault(self._gid(f, ch), ch if ok else "?")
            out.append(ch if ok else "?")
        return "".join(out)

    def install(self, doc):
        doc.add_font(self.family, "", os.path.join(FONT_DIR, FONT_FILES["F1"]))
        doc.add_font(self.family, "B", os.path.join(FONT_DIR, FONT_FILES["F2"]))


def wrap(text, width, size, bold=False, fonts=None):
    measure = (fonts.width if fonts else text_width)
    out = []
    for para in str(text or "").split("\n"):
        words = para.split(" ")
        line = ""
        for w in words:
            cand = (line + " " + w) if line else w
            if measure(cand, size, bold) <= width:
                line = cand
                continue
            if line:
                out.append(line)
            while measure(w, size, bold) > width:          # a single word longer than the line
                cut = len(w)
                while cut > 1 and measure(w[:cut], size, bold) > width:
                    cut -= 1
                out.append(w[:cut])
                w = w[cut:]
            line = w
        out.append(line)
    return out


class Document:
    """A record laid out page by page; bytes() draws it through the writer in the mode asked for."""

    def __init__(self, title="", author="", subject="", archival=False):
        self.info = {"Title": title, "Author": author, "Subject": subject, "Producer": PRODUCER}
        self.archival = archival
        self.fonts = EmbeddedFonts() if archival else StandardFonts()
        self.pages = []                    # each page: what to draw, in PDF coordinates (from the foot)
        self._ops = None
        self._y = 0
        self._new_page()

    def _new_page(self):
        self._ops = []
        self.pages.append(self._ops)
        self._y = PAGE_H - MARGIN

    def _need(self, h):
        if self._y - h < MARGIN:
            self._new_page()

    def _text(self, bold, size, gray, x, y, text):
        return ("text", bold, size, gray, x, y, text)

    def _line(self, text, size=BODY, bold=False, x=MARGIN, gray=0):
        self._need(size + 3)
        self._y -= size + 3
        self._ops.append(self._text(bold, size, gray, x, self._y, text))

    def heading(self, text, size=16):
        for ln in wrap(text, PAGE_W - 2 * MARGIN, size, True, self.fonts):
            self._line(ln, size, True)
        self.space(4)

    def subheading(self, text):
        self.space(6)
        self._line(text, 12, True)
        self._need(4)
        self._ops.append(("rule", MARGIN, self._y - 2, PAGE_W - MARGIN, self._y - 2))
        self._y -= 6

    def field(self, label, value):
        label = "%s: " % label
        lw = self.fonts.width(label, BODY, True)
        lines = wrap(value if value not in (None, "") else "-", PAGE_W - 2 * MARGIN - lw, BODY, fonts=self.fonts)
        self._need(LINE)
        self._y -= LINE
        self._ops.append(self._text(True, BODY, 0, MARGIN, self._y, label))
        self._ops.append(self._text(False, BODY, 0, MARGIN + lw, self._y, lines[0]))
        for ln in lines[1:]:
            self._line(ln, BODY, x=MARGIN + lw)

    def paragraph(self, text, size=BODY, gray=0):
        for ln in wrap(text, PAGE_W - 2 * MARGIN, size, fonts=self.fonts):
            self._line(ln, size, gray=gray)

    def space(self, h=LINE / 2):
        self._y -= h

    def flow(self, paras, size=BODY):
        """Paragraphs of text and drawn formulas (texmath): runs ("text", s) and ("math", box, display), box a
        texmath.MathBox. An inline formula sits on the text's baseline and the line grows to hold it; a block formula
        has a line of its own, centered. Laid out like paragraph(): wrapped at spaces, a "\n" breaks the line."""
        width = PAGE_W - 2 * MARGIN
        space_w = self.fonts.width(" ", size)
        for runs in paras:
            line, x, gap = [], 0.0, False            # items: ("text", s, x) or ("math", box, x)

            def put(item_w, item, glue):
                nonlocal line, x, gap
                lead = space_w if (glue and line) else 0.0
                if line and x + lead + item_w > width:
                    self._flow_line(line, size)
                    line, x, lead = [], 0.0, 0.0
                if item[0] == "text" and line and line[-1][0] == "text" and lead:
                    prev = line[-1]
                    line[-1] = ("text", prev[1] + " " + item[1], prev[2])
                else:
                    line.append((item[0], item[1], x + lead))
                x += lead + item_w

            for run in runs:
                if run[0] == "math" and run[2]:
                    if line:
                        self._flow_line(line, size)
                    line, x = [], 0.0
                    self._flow_block(run[1], size)
                    gap = False
                    continue
                if run[0] == "math":
                    box = run[1]
                    if box.w > width:
                        box.scaled(width / box.w)
                    put(box.w, ("math", box), gap)
                    gap = False
                    continue
                parts = run[1].split("\n")
                for k, part in enumerate(parts):
                    if k:
                        self._flow_line(line, size, empty_ok=True)
                        line, x, gap = [], 0.0, False
                    if part.startswith(" "):
                        gap = True
                    words = part.split(" ")
                    for j, w in enumerate(words):
                        if not w:
                            continue
                        glue = gap or j > 0
                        for piece in wrap(w, width, size, fonts=self.fonts):
                            put(self.fonts.width(piece, size), ("text", piece), glue)
                            glue = False
                        gap = False
                    if part.endswith(" "):
                        gap = True
            if line:
                self._flow_line(line, size)

    def _flow_line(self, line, size, empty_ok=False):
        if not line:
            if empty_ok:
                self._line("", size)
            return
        above = max([size + 3] + [b.h - b.depth + 2 for kind, b, _x in line if kind == "math"])
        below = max([0.0] + [b.depth - 2 for kind, b, _x in line if kind == "math"])
        self._need(above + below)
        self._y -= above
        base = self._y
        for kind, item, x in line:
            if kind == "math":
                self._ops.append(("form", item, MARGIN + x, base - item.depth))
            else:
                self._ops.append(self._text(False, size, 0, MARGIN + x, base, item))
        self._y -= below

    def _flow_block(self, box, size):
        width = PAGE_W - 2 * MARGIN
        if box.w > width:
            box.scaled(width / box.w)
        self._need(box.h + 8)
        self._y -= box.h + 4
        self._ops.append(("form", box, MARGIN + (width - box.w) / 2, self._y))
        self._y -= 4

    # ------------------------------------------------------------------ drawing, by the writer
    def bytes(self, inserted=None):
        """The file. inserted maps a count of this document's own pages to how many pages another PDF puts after them
        (a record's attached PDFs, render.py), so each footer's 'page n of N' counts the whole file."""
        inserted = inserted or {}
        doc = FPDF("P", "pt", (PAGE_W, PAGE_H), archival=self.archival)
        doc.set_auto_page_break(False)
        doc.set_margins(0, 0, 0)
        doc.set_producer(self.info["Producer"])
        for key, setter in (("Title", doc.set_title), ("Author", doc.set_author), ("Subject", doc.set_subject)):
            if self.info.get(key):
                setter(self.info[key])
        self.fonts.install(doc)
        forms = {}
        total = len(self.pages) + sum(inserted.values())
        for n, ops in enumerate(self.pages, 1):
            doc.add_page()
            shown = n + sum(c for after, c in inserted.items() if after < n)
            for op in ops + [self._text(False, 8, 0.4, MARGIN, MARGIN / 2,
                                        "%s - page %d of %d" % (self.info["Title"][:80], shown, total))]:
                if op[0] == "form":
                    _kind, box, x, y = op
                    if id(box) not in forms:
                        forms[id(box)] = doc.svg_form(box.obj, box.w, box.h, pad=box.h)
                    doc.place_form(forms[id(box)], x, y)
                    continue
                if op[0] == "rule":
                    _kind, x1, y1, x2, y2 = op
                    doc.set_draw_color(153)
                    doc.set_line_width(0.5)
                    doc.line(x1, PAGE_H - y1, x2, PAGE_H - y2)
                    continue
                _kind, bold, size, gray, x, y, text = op
                doc.set_font(self.fonts.family, "B" if bold else "", size)
                doc.set_text_color(round(gray * 255))
                doc.text(x, PAGE_H - y, self.fonts.prepare(text, bold))
        return bytes(doc.output())
