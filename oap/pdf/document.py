# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The LabLynx PDF writer: one document, drawn page by page, written to PDF 1.4.

Written from the PDF specification (ISO 32000-1). The drawing calls keep the names and the
meaning LabLynx.One's PDF modules were written against, so a module only changes the line that
creates the document. Coordinates are in the document's unit (millimetres unless asked
otherwise) measured from the TOP-left corner of the page, the way a page is laid out; the
writer turns them into PDF's bottom-up points as each operator is written.

The page model, in brief:
  * a page opens with add_page(), which closes the one before it (running its footer) and then
    runs the new page's header; the font, colors and line width in force before the header ran
    are restored after it, so page furniture cannot leak into the body;
  * cell() draws one line of text in a box; multi_cell() wraps text into lines inside a column
    and draws them one under the other, breaking the page between lines when automatic page
    breaks are on;
  * the current position (x, y) moves as text is drawn, and every call says where it leaves it.
"""
import datetime
import math
import os

from . import fonts as _fonts
from .enums import Align, MethodReturnValue, XPos, YPos
from .fonts import CoreFont, FPDFException, TTFFont

PAGE_FORMATS = {                     # width, height in points
    "a3": (841.89, 1190.55),
    "a4": (595.28, 841.89),
    "a5": (420.94, 595.28),
    "letter": (612.0, 792.0),
    "legal": (612.0, 1008.0),
}
UNITS = {"pt": 1.0, "mm": 72 / 25.4, "cm": 72 / 2.54, "in": 72.0}
KAPPA = 4.0 * (2.0 ** 0.5 - 1.0) / 3.0     # a quarter circle as one cubic Bezier


def _finite(v, what="a number"):
    """`v` as a float, refused when it is not a finite number: NaN or infinity would write an
    operand no PDF reader can parse."""
    try:
        v = float(v)
    except (TypeError, ValueError):
        raise FPDFException("%s is not a number: %r" % (what, v)) from None
    if not math.isfinite(v):
        raise FPDFException("%s is not a finite number: %r" % (what, v))
    return v


def _f(v):
    """A number as a PDF operand, two decimals, without a negative zero."""
    s = "%.2f" % _finite(v)
    return "0.00" if s == "-0.00" else s


def _color_op(args, stroke):
    """(r, g, b) in 0-255, or a single gray level, as a PDF color operator."""
    args = tuple(min(255.0, max(0.0, _finite(a, "a color"))) for a in args)
    if len(args) == 1:
        g = args[0] / 255.0
        return "%.3f %s" % (g, "G" if stroke else "g")
    r, g, b = (a / 255.0 for a in args[:3])
    return "%.4f %.4f %.4f %s" % (r, g, b, "RG" if stroke else "rg")


def _norm_color(r, g=-1, b=-1):
    if isinstance(r, (tuple, list)):
        vals = tuple(r)
        return vals[:3] if len(vals) >= 3 else (vals[0],)
    if isinstance(r, str):
        return _fonts._rgb_tuple(r)
    if g in (-1, None) and b in (-1, None):
        return (r,)
    return (r, g, b)


def _pdf_text_string(s):
    """A document-information string: PDFDocEncoding where it fits, UTF-16 otherwise."""
    s = _fonts.whole_text(s)
    try:
        b = s.encode("latin-1")
        return "(" + _fonts.escape_bytes(b) + ")"
    except UnicodeEncodeError:
        b = b"\xfe\xff" + s.encode("utf-16-be")
        return "<" + b.hex().upper() + ">"


class FPDF:
    """A PDF document. Drawing calls, and output() for the bytes."""

    def __init__(self, orientation="portrait", unit="mm", format="A4", font_cache_dir=None,
                 archival=False, **_ignored):
        # ARCHIVAL MODE: the same drawing, written as PDF/A-2b (writer.py): every font
        # embedded, so only add_font faces may be used; an sRGB output intent; XMP metadata agreeing
        # with the document information; a file identifier. Faces are read by the writer's own reader.
        self.archival = bool(archival)
        self.k = UNITS[str(unit).lower()] if isinstance(unit, str) else float(unit)
        self._fmt_pt = self._page_format(format)
        self.def_orientation = self._orientation(orientation)
        self.cur_orientation = self.def_orientation
        self._set_dims(self._fmt_pt, self.def_orientation)
        margin = 28.346456692913385 / self.k          # one centimetre
        self.l_margin = margin
        self.t_margin = margin
        self.r_margin = margin
        self.c_margin = margin / 10.0
        self.x = margin
        self.y = margin
        self.auto_page_break = True
        self.b_margin = margin * 2
        self.page_break_trigger = self.h - self.b_margin
        self.compress = True
        self.page = 0
        self._pages = {}                 # number -> list of operator strings
        self._page_dims = {}             # number -> (width pt, height pt)
        self.fonts = {}                  # key -> CoreFont | TTFFont
        self._font_files = {}            # family+style -> path, from add_font
        self.images = {}                 # key -> image record
        self._gstates = {}               # (fill alpha, stroke alpha) -> name
        self.forms = []                  # Form XObjects: {"i", "bbox", "body"}, drawn by name /X<i>
        self.font_family = ""
        self.font_style = ""
        self.underline = False
        self.font_size_pt = 12
        self.font_size = 12 / self.k
        self.current_font = None
        self.line_width = 0.567 / self.k
        self._draw_color = "0 G"
        self._fill_color = "0 g"
        self._text_color = "0 g"
        self.draw_color = (0,)
        self.fill_color = (0,)
        self.text_color = (0,)
        self._dash = None
        self._stream_font = None
        self._lasth = 0
        self.in_header = False
        self.in_footer = False
        self.str_alias_nb_pages = None
        self.title = self.author = self.subject = self.keywords = self.creator = None
        self.producer = None
        self.lang = None
        self.creation_date = datetime.datetime.now(datetime.timezone.utc)
        self._closed = False
        self._buffer = None

    # ------------------------------------------------------------------ page geometry

    @staticmethod
    def _orientation(o):
        o = str(o or "P").lower()
        return "L" if o in ("l", "landscape") else "P"

    def _page_format(self, fmt):
        if isinstance(fmt, str):
            try:
                return PAGE_FORMATS[fmt.lower()]
            except KeyError:
                raise FPDFException("Unknown page format: %s" % fmt) from None
        return (fmt[0] * self.k, fmt[1] * self.k)

    def _set_dims(self, fmt_pt, orientation):
        wpt, hpt = fmt_pt
        if orientation == "L":
            wpt, hpt = hpt, wpt
        self.w_pt, self.h_pt = wpt, hpt
        self.w = wpt / self.k
        self.h = hpt / self.k

    @property
    def epw(self):
        return self.w - self.l_margin - self.r_margin

    @property
    def eph(self):
        return self.h - self.t_margin - self.b_margin

    @property
    def pages_count(self):
        return self.page

    def set_margins(self, left, top, right=-1):
        self.l_margin = left
        self.t_margin = top
        self.r_margin = left if right == -1 else right

    def set_left_margin(self, margin):
        self.l_margin = margin
        if self.page > 0 and self.x < margin:
            self.x = margin

    def set_top_margin(self, margin):
        self.t_margin = margin

    def set_right_margin(self, margin):
        self.r_margin = margin

    def set_auto_page_break(self, auto, margin=None):
        if margin is None:
            margin = 2 * 28.346456692913385 / self.k
        self.auto_page_break = bool(auto)
        self.b_margin = margin
        self.page_break_trigger = self.h - margin

    def accept_page_break(self):
        return self.auto_page_break

    def set_compression(self, compress):
        self.compress = bool(compress)

    # ------------------------------------------------------------------ metadata

    def set_title(self, title):
        self.title = title

    def set_author(self, author):
        self.author = author

    def set_subject(self, subject):
        self.subject = subject

    def set_keywords(self, keywords):
        self.keywords = keywords

    def set_creator(self, creator):
        self.creator = creator

    def set_producer(self, producer):
        self.producer = producer

    def set_creation_date(self, date=None):
        self.creation_date = date or datetime.datetime.now(datetime.timezone.utc)

    def set_lang(self, lang):
        self.lang = lang

    def alias_nb_pages(self, alias="{nb}"):
        self.str_alias_nb_pages = alias

    # ------------------------------------------------------------------ pages

    def header(self):
        """Drawn at the top of every page. Override it."""

    def footer(self):
        """Drawn at the foot of every page. Override it."""

    def page_no(self):
        return self.page

    def _out(self, op):
        if self.page > 0:
            self._pages[self.page].append(op)

    def add_page(self, orientation="", format="", same=False, **_ignored):
        if self._closed:
            raise FPDFException("The document is closed")
        family, style, size_pt = self.font_family, self.font_style + (
            "U" if self.underline else ""), self.font_size_pt
        lw = self.line_width
        dc, fc, tc = self.draw_color, self.fill_color, self.text_color
        dash = self._dash
        if self.page > 0:
            self.in_footer = True
            self.footer()
            self.in_footer = False
        self.page += 1
        self._pages[self.page] = []
        self._stream_font = None
        if same:
            orientation = self.cur_orientation
        orient = self._orientation(orientation) if orientation else self.def_orientation
        fmt = self._page_format(format) if format else self._fmt_pt
        self.cur_orientation = orient
        self._set_dims(fmt, orient)
        self.page_break_trigger = self.h - self.b_margin
        self._page_dims[self.page] = (self.w_pt, self.h_pt)
        self.x = self.l_margin
        self.y = self.t_margin
        self._out("2 J")
        self._out("%s w" % _f(lw * self.k))
        if dc != (0,):
            self._out(self._draw_color)
        if fc != (0,):
            self._out(self._fill_color)
        if dash:
            self._out(dash)
        self.in_header = True
        self.header()
        self.in_header = False
        if self.line_width != lw:
            self.set_line_width(lw)
        if family and (family, style, size_pt) != (
                self.font_family, self.font_style + ("U" if self.underline else ""),
                self.font_size_pt):
            self.set_font(family, style, size_pt)
        if self.draw_color != dc:
            self.set_draw_color(*dc)
        if self.fill_color != fc:
            self.set_fill_color(*fc)
        self.text_color = tc
        self._text_color = _color_op(tc, False)
        if self._dash != dash:
            self._dash = dash
            self._out(dash or "[] 0 d")

    def _perform_page_break_if_need_be(self, h):
        if (self.y + h > self.page_break_trigger and not self.in_header
                and not self.in_footer and self.accept_page_break()):
            x = self.x
            self.add_page(same=True)
            self.x = x
            return True
        return False

    def will_page_break(self, height):
        return (self.y + height > self.page_break_trigger and not self.in_header
                and not self.in_footer and self.accept_page_break())

    # ------------------------------------------------------------------ position

    def get_x(self):
        return self.x

    def get_y(self):
        return self.y

    def set_x(self, x):
        self.x = x if x >= 0 else self.w + x

    def set_y(self, y):
        self.x = self.l_margin
        self.y = y if y >= 0 else self.h + y

    def set_xy(self, x, y):
        self.set_y(y)
        self.set_x(x)

    def ln(self, h=None):
        self.x = self.l_margin
        self.y += self._lasth if h is None else h

    # ------------------------------------------------------------------ color and lines

    def set_draw_color(self, r, g=-1, b=-1):
        c = _norm_color(r, g, b)
        self.draw_color = c
        self._draw_color = _color_op(c, True)
        self._out(self._draw_color)

    def set_fill_color(self, r, g=-1, b=-1):
        c = _norm_color(r, g, b)
        self.fill_color = c
        self._fill_color = _color_op(c, False)
        self._out(self._fill_color)

    def set_text_color(self, r, g=-1, b=-1):
        c = _norm_color(r, g, b)
        self.text_color = c
        self._text_color = _color_op(c, False)

    def set_line_width(self, width):
        self.line_width = width
        self._out("%s w" % _f(width * self.k))

    def set_dash_pattern(self, dash=0, gap=0, phase=0):
        dash, gap, phase = (_finite(v, "a dash pattern") for v in (dash, gap, phase))
        if dash > 0 and gap > 0:
            op = "[%.3f %.3f] %.3f d" % (dash * self.k, gap * self.k, abs(phase) * self.k)
        else:
            op = None
        if op != self._dash:
            self._dash = op
            self._out(op or "[] 0 d")

    # ------------------------------------------------------------------ fonts

    def add_font(self, family=None, style="", fname=None, uni="DEPRECATED", **_ignored):
        if fname is None:
            raise FPDFException("add_font needs the path of a TrueType file")
        fname = str(fname)
        if not os.path.exists(fname):
            raise FileNotFoundError("TTF Font file not found: %s" % fname)
        if family is None:
            family = os.path.splitext(os.path.basename(fname))[0]
        family = family.lower()
        style = "".join(sorted(str(style or "").upper().replace("U", ""), reverse=True))
        style = "BI" if style in ("IB", "BI") else style
        key = family + style
        if key in self.fonts:
            return
        self.fonts[key] = TTFFont(fname, len(self.fonts) + 1, family, style,
                                  reader="builtin" if self.archival else "fonttools")

    def set_font(self, family=None, style="", size=0):
        family = (family or self.font_family or "").lower()
        if not family:
            raise FPDFException("No font family given and no font set yet")
        style = str(style or "").upper()
        self.underline = "U" in style
        style = style.replace("U", "")
        style = "BI" if style in ("IB", "BI") else style
        if size == 0 or size is None:
            size = self.font_size_pt
        if family in ("arial",) and family + style not in self.fonts:
            family = "helvetica"
        key = family + style
        if key not in self.fonts and family not in _fonts.CORE_FAMILIES:
            # a TrueType family without the style asked for is drawn in the nearest it has
            # (bold italic as bold, then italic; italic as regular) rather than refused
            for alt in {"BI": ("B", "I", ""), "B": ("",), "I": ("",)}.get(style, ()):
                if family + alt in self.fonts:
                    style, key = alt, family + alt
                    break
        if key not in self.fonts:
            if family in _fonts.CORE_FAMILIES:
                names = _fonts.CORE_FAMILIES[family]
                base = names[{"": 0, "B": 1, "I": 2, "BI": 3}[style]]
                self.fonts[key] = CoreFont(base, len(self.fonts) + 1)
            else:
                raise FPDFException("Undefined font: %s - Use built-in fonts or FPDF.add_font() "
                                    "beforehand" % key)
        self.font_family = family
        self.font_style = style
        self.font_size_pt = size
        self.font_size = size / self.k
        self.current_font = self.fonts[key]

    def set_font_size(self, size):
        self.font_size_pt = size
        self.font_size = size / self.k

    def set_stretching(self, stretching):
        if stretching != 100:
            raise FPDFException("Horizontal stretching is not supported")

    def get_string_width(self, s, normalized=False, markdown=False):
        if self.current_font is None:
            raise FPDFException("No font set")
        return self.current_font.str_width(str(s)) * self.font_size / 1000.0

    # ------------------------------------------------------------------ text

    def _select_font_op(self):
        """Select the current font for the page, in a text object of its own, if the page
        is not already set in it. Returns the operator, or "" when nothing is needed."""
        font = self.current_font
        want = (font.i, round(self.font_size_pt, 2))
        if self._stream_font == want:
            return ""
        self._stream_font = want
        return "BT /F%d %s Tf ET " % (font.i, _f(self.font_size_pt))

    def _text_op(self, x, y_base, text, word_spacing=0.0, inner=False):
        """The operators that print `text` with its baseline starting at (x, y_base).

        The font is selected at page level ahead of the text, the way text extractors expect;
        with `inner`, a font other than the page's is selected inside a saved state around
        just this text, leaving the page's font as it was (flowing HTML text does this)."""
        font = self.current_font
        if font is None:
            raise FPDFException("No font set")
        k, hp = self.k, self.h
        if not math.isfinite(word_spacing):
            word_spacing = 0.0
        want = (font.i, round(self.font_size_pt, 2))
        pre = ""
        tf = ""
        if inner and self._stream_font != want:
            tf = "/F%d %s Tf " % (font.i, _f(self.font_size_pt))
        else:
            pre = self._select_font_op()
        head = "BT %s %s Td %s" % (_f(x * k), _f((hp - y_base) * k), tf)
        if word_spacing and font.kind == "core":
            body = "%.3f Tw %s Tj 0 Tw" % (word_spacing * k, font.pdf_string(text))
        elif word_spacing:
            adj = -word_spacing * k * 1000.0 / self.font_size_pt
            parts = text.split(" ")
            arr = [font.pdf_string(parts[0])]
            for part in parts[1:]:
                arr.append("%.3f" % adj)
                arr.append(font.pdf_string(" " + part))
            body = "[%s] TJ" % " ".join(arr)
        else:
            body = "%s Tj" % font.pdf_string(text)
        op = head + body + " ET"
        if self.underline and text:
            op += " " + self._underline_op(x, y_base, text, word_spacing)
        if self._text_color != self._fill_color or tf:
            op = "q %s %s Q" % (self._text_color, op) if self._text_color != self._fill_color \
                else "q %s Q" % op
        return pre + op

    def text(self, x, y, text=""):
        """Print `text` with its baseline starting at (x, y), in the current font and text color,
        with no cell, wrapping or page break around it (the archival layout places every line)."""
        if self.page <= 0:
            raise FPDFException("No page open, you need to call add_page() first")
        self._out(self._text_op(_finite(x, "a position"), _finite(y, "a position"), str(text)))

    def _underline_op(self, x, y_base, text, ws):
        w = self.get_string_width(text) + ws * text.count(" ")
        font = self.current_font
        ut, up = font.ut, font.up
        k = self.k
        yy = y_base - up / 1000.0 * self.font_size
        return "%s %s %s %s re f" % (_f(x * k), _f((self.h - yy) * k), _f(w * k),
                                     _f(-ut / 1000.0 * self.font_size_pt))

    def _border_ops(self, x, y, w, h, border):
        k, hp = self.k, self.h
        ops = []
        b = str(border).upper()
        if "L" in b:
            ops.append("%s %s m %s %s l S" % (_f(x * k), _f((hp - y) * k), _f(x * k),
                                              _f((hp - (y + h)) * k)))
        if "T" in b:
            ops.append("%s %s m %s %s l S" % (_f(x * k), _f((hp - y) * k), _f((x + w) * k),
                                              _f((hp - y) * k)))
        if "R" in b:
            ops.append("%s %s m %s %s l S" % (_f((x + w) * k), _f((hp - y) * k),
                                              _f((x + w) * k), _f((hp - (y + h)) * k)))
        if "B" in b:
            ops.append("%s %s m %s %s l S" % (_f(x * k), _f((hp - (y + h)) * k),
                                              _f((x + w) * k), _f((hp - (y + h)) * k)))
        return ops

    def _rect_op(self, x, y, w, h, op):
        k = self.k
        return "%s %s %s %s re %s" % (_f(x * k), _f((self.h - y) * k), _f(w * k),
                                      _f(-h * k), op)

    def cell(self, w=None, h=None, text="", border=0, ln="DEPRECATED", align=Align.L,
             fill=False, link="", center=False, markdown=False, new_x=XPos.RIGHT,
             new_y=YPos.TOP, txt=None, **_ignored):
        if txt is not None:
            text = txt
        text = "" if text is None else str(text)
        if ln != "DEPRECATED":
            new_x, new_y = {0: (XPos.RIGHT, YPos.TOP), 1: (XPos.LMARGIN, YPos.NEXT),
                            2: (XPos.LEFT, YPos.NEXT)}[int(ln)]
        new_x, new_y = XPos.coerce(new_x), YPos.coerce(new_y)
        align = Align.coerce(align)
        if self.current_font is None and text:
            raise FPDFException("No font set")
        if h is None:
            h = self.font_size
        if w is None:
            w = self.get_string_width(text) + 2 * self.c_margin
        if w == 0:
            w = self.w - self.r_margin - self.x
        page_break = self._perform_page_break_if_need_be(h)
        if center:
            self.x = self.l_margin + (self.epw - w) / 2
        x, y = self.x, self.y
        self._draw_box(x, y, w, h, border, fill)
        sw = 0.0
        tx = x + self.c_margin
        if text:
            shown = self.current_font.drawable(text)
            sw = self.get_string_width(text)
            if align == Align.R:
                tx = x + w - self.c_margin - sw
            elif align == Align.C:
                tx = x + (w - sw) / 2
            if shown:
                self._out(self._text_op(tx, y + 0.5 * h + 0.3 * self.font_size, shown))
        self._lasth = h
        self._move_after(new_x, new_y, x, y, w, h, tx, sw)
        return page_break

    def _draw_box(self, x, y, w, h, border, fill):
        if fill or border == 1 or border is True:
            if fill and (border == 1 or border is True):
                op = "B"
            elif fill:
                op = "f"
            else:
                op = "S"
            self._out(self._rect_op(x, y, w, h, op))
        if isinstance(border, str) and border not in ("0", "1"):
            for op in self._border_ops(x, y, w, h, border):
                self._out(op)

    def _move_after(self, new_x, new_y, x, y, w, h, tx, sw):
        if new_x == XPos.RIGHT:
            self.x = x + w
        elif new_x == XPos.LEFT:
            self.x = x
        elif new_x == XPos.LMARGIN:
            self.x = self.l_margin
        elif new_x == XPos.RMARGIN:
            self.x = self.w - self.r_margin
        elif new_x == XPos.START:
            self.x = tx
        elif new_x in (XPos.END, XPos.WCONT):
            self.x = tx + sw
        elif new_x == XPos.CENTER:
            self.x = x + w / 2
        if new_y in (YPos.NEXT, YPos.LAST):
            self.y = y + h
        elif new_y == YPos.TOP:
            self.y = y
        elif new_y == YPos.TMARGIN:
            self.y = self.t_margin
        elif new_y == YPos.BMARGIN:
            self.y = self.h - self.b_margin

    # -- wrapping

    def _wrap(self, text, maxw):
        """`text` as the lines it takes inside `maxw`: (line, ends_its_paragraph) pairs.

        A line breaks at its last space; a word wider than the whole column breaks between
        characters. Explicit newlines end a paragraph. The space a line breaks at is not part of
        either line; spaces inside a line, and at the very end of a paragraph, are kept."""
        font = self.current_font
        scale = self.font_size / 1000.0
        out = []
        for para in text.split("\n"):
            n = len(para)
            start = 0
            i = 0
            width = 0
            last_space = -1
            while i < n:
                c = para[i]
                cw = font.char_width(c)
                if c == " ":
                    last_space = i
                if (width + cw) * scale > maxw and i > start:
                    if last_space != -1:
                        out.append((para[start:last_space], False))
                        start = last_space + 1
                    else:
                        out.append((para[start:i], False))
                        start = i
                    i = start
                    width = 0
                    last_space = -1
                    continue
                width += cw
                i += 1
            out.append((para[start:], True))
        return out

    def multi_cell(self, w, h=None, text="", border=0, align=Align.J, fill=False,
                   split_only=False, link="", ln="DEPRECATED", max_line_height=None,
                   markdown=False, print_sh=False, new_x=XPos.RIGHT, new_y=YPos.NEXT,
                   wrapmode="WORD", dry_run=False, output=MethodReturnValue.PAGE_BREAK,
                   center=False, padding=0, txt=None, **_ignored):
        if txt is not None:
            text = txt
        text = "" if text is None else str(text)
        if ln != "DEPRECATED":
            new_x, new_y = {0: (XPos.RIGHT, YPos.NEXT), 1: (XPos.LMARGIN, YPos.NEXT),
                            2: (XPos.LEFT, YPos.NEXT), 3: (XPos.RIGHT, YPos.TOP)}[int(ln)]
        new_x, new_y = XPos.coerce(new_x), YPos.coerce(new_y)
        align = Align.coerce(align)
        outputs = self._output_flags(output)
        if self.current_font is None:
            raise FPDFException("No font set")
        if h is None:
            h = self.font_size
        if max_line_height and h > max_line_height:
            h = max_line_height
        if w == 0:
            w = self.w - self.r_margin - self.x
        maxw = w - 2 * self.c_margin
        lines = self._wrap(text.replace("\r", ""), maxw)
        if split_only:
            return [ln_ for ln_, _ in lines]
        if dry_run:
            result = []
            if "PAGE_BREAK" in outputs:
                result.append(self.y + h * len(lines) > self.page_break_trigger
                              and self.auto_page_break)
            if "LINES" in outputs:
                result.append([ln_ for ln_, _ in lines])
            if "HEIGHT" in outputs:
                result.append(h * len(lines))
            return result[0] if len(result) == 1 else tuple(result)

        if center:
            self.x = self.l_margin + (self.epw - w) / 2
        x0 = self.x
        page_break = False
        top = last_top = self.y
        boxed = fill or border == 1 or border is True or (
            isinstance(border, str) and border not in ("0", "1", ""))

        def close_segment(seg, end_y, first, last):
            if not boxed:
                return
            seg_y = seg["y"]
            ops = []
            if fill or border == 1 or border is True:
                op = "B" if (fill and (border == 1 or border is True)) else (
                    "f" if fill else "S")
                ops.append(self._rect_op(x0, seg_y, w, end_y - seg_y, op))
            if isinstance(border, str) and border not in ("0", "1", ""):
                b = "".join(c for c in border.upper() if c in "LR" or (c == "T" and first)
                            or (c == "B" and last))
                ops += self._border_ops(x0, seg_y, w, end_y - seg_y, b)
            self._pages[seg["page"]][seg["start"]:seg["start"]] = ops

        seg = None
        seg_first = True
        for i, (line, last) in enumerate(lines):
            before_y = self.y
            if self._perform_page_break_if_need_be(h):
                page_break = True
                if seg is not None:
                    close_segment(seg, before_y, seg_first, False)
                    seg_first = False
                seg = None
            if seg is None:
                seg = {"page": self.page, "start": len(self._pages[self.page]), "y": self.y}
                if i == 0:
                    top = self.y
            line_align = align
            ws = 0.0
            if align == Align.J:
                if last:
                    line_align = Align.L
                else:
                    spaces = line.count(" ")
                    if spaces:
                        ws = (maxw - self.get_string_width(line)) / spaces
            self._line_text(x0, self.y, w, h, line, line_align, ws)
            last_top = self.y
            self.y += h
        if seg is not None:
            close_segment(seg, self.y, seg_first, True)
        self._lasth = h
        if new_x == XPos.RIGHT:
            self.x = x0 + w
        elif new_x in (XPos.LEFT, XPos.START):
            self.x = x0
        elif new_x == XPos.LMARGIN:
            self.x = self.l_margin
        elif new_x == XPos.RMARGIN:
            self.x = self.w - self.r_margin
        elif new_x in (XPos.END, XPos.WCONT):
            self.x = x0 + self.c_margin + self.get_string_width(lines[-1][0])
        elif new_x == XPos.CENTER:
            self.x = x0 + w / 2
        if new_y == YPos.TOP:
            self.y = top
        elif new_y == YPos.LAST:
            self.y = last_top
        elif new_y == YPos.TMARGIN:
            self.y = self.t_margin
        elif new_y == YPos.BMARGIN:
            self.y = self.h - self.b_margin
        if "LINES" in outputs and "PAGE_BREAK" not in outputs:
            return [ln_ for ln_, _ in lines]
        return page_break

    @staticmethod
    def _output_flags(output):
        if isinstance(output, (list, tuple, set)):
            return {str(getattr(o, "name", o)).upper() for o in output}
        s = str(getattr(output, "name", output) or "PAGE_BREAK").upper()
        return {p.strip() for p in s.replace("+", "|").split("|")}

    def _line_text(self, x, y, w, h, line, align, ws):
        shown = self.current_font.drawable(line)
        if not shown:
            return
        sw = self.get_string_width(line)
        if align == Align.R:
            tx = x + w - self.c_margin - sw
        elif align == Align.C:
            tx = x + (w - sw) / 2
        else:
            tx = x + self.c_margin
        self._out(self._text_op(tx, y + 0.5 * h + 0.3 * self.font_size, shown, ws))

    # ------------------------------------------------------------------ shapes

    def line(self, x1, y1, x2, y2):
        k, hp = self.k, self.h
        self._out("%s %s m %s %s l S" % (_f(x1 * k), _f((hp - y1) * k), _f(x2 * k),
                                         _f((hp - y2) * k)))

    @staticmethod
    def _paint(style, default="S"):
        s = str(getattr(style, "value", style) or "").upper()
        if s in ("F",):
            return "f"
        if s in ("DF", "FD"):
            return "B"
        if s in ("D", ""):
            return default
        return default

    def rect(self, x, y, w, h, style=None, round_corners=False, corner_radius=0):
        op = self._paint(style)
        if not round_corners:
            self._out(self._rect_op(x, y, w, h, op))
            return
        r = min(corner_radius, abs(w) / 2, abs(h) / 2)
        if r <= 0:
            self._out(self._rect_op(x, y, w, h, op))
            return
        k, hp = self.k, self.h
        c = r * KAPPA

        def P(px, py):
            return "%s %s" % (_f(px * k), _f((hp - py) * k))
        path = ["%s m" % P(x + r, y), "%s l" % P(x + w - r, y),
                "%s %s %s c" % (P(x + w - r + c, y), P(x + w, y + r - c), P(x + w, y + r)),
                "%s l" % P(x + w, y + h - r),
                "%s %s %s c" % (P(x + w, y + h - r + c), P(x + w - r + c, y + h),
                                P(x + w - r, y + h)),
                "%s l" % P(x + r, y + h),
                "%s %s %s c" % (P(x + r - c, y + h), P(x, y + h - r + c), P(x, y + h - r)),
                "%s l" % P(x, y + r),
                "%s %s %s c" % (P(x, y + r - c), P(x + r - c, y), P(x + r, y)),
                "h %s" % op]
        self._out(" ".join(path))

    def ellipse(self, x, y, w, h, style=None):
        """An ellipse inside the box whose top-left corner is (x, y)."""
        self._ellipse(x + w / 2.0, y + h / 2.0, w / 2.0, h / 2.0, style)

    def circle(self, x, y, radius, style=None):
        """A circle CENTERED on (x, y)."""
        self._ellipse(x, y, radius, radius, style)

    def _ellipse(self, cx, cy, rx, ry, style):
        k, hp = self.k, self.h
        op = self._paint(style)
        lx, ly = rx * KAPPA, ry * KAPPA

        def P(px, py):
            return "%s %s" % (_f(px * k), _f((hp - py) * k))
        path = ["%s m" % P(cx + rx, cy),
                "%s %s %s c" % (P(cx + rx, cy - ly), P(cx + lx, cy - ry), P(cx, cy - ry)),
                "%s %s %s c" % (P(cx - lx, cy - ry), P(cx - rx, cy - ly), P(cx - rx, cy)),
                "%s %s %s c" % (P(cx - rx, cy + ly), P(cx - lx, cy + ry), P(cx, cy + ry)),
                "%s %s %s c" % (P(cx + lx, cy + ry), P(cx + rx, cy + ly), P(cx + rx, cy)),
                op]
        self._out(" ".join(path))

    def polygon(self, point_list, fill=False, style=None):
        if style is None:
            style = "DF" if fill else "D"
        self._poly(point_list, style, close=True)

    def polyline(self, point_list, fill=False, polygon=False, style=None):
        if style is None:
            style = "DF" if fill else "D"
        self._poly(point_list, style, close=polygon)

    def _poly(self, pts, style, close):
        pts = list(pts)
        if not pts:
            return
        k, hp = self.k, self.h
        ops = ["%s %s m" % (_f(pts[0][0] * k), _f((hp - pts[0][1]) * k))]
        for px, py in pts[1:]:
            ops.append("%s %s l" % (_f(px * k), _f((hp - py) * k)))
        if close:
            ops.append("h")
        ops.append(self._paint(style))
        self._out(" ".join(ops))

    def _gstate(self, fill_alpha=1.0, stroke_alpha=1.0):
        key = (round(fill_alpha, 4), round(stroke_alpha, 4))
        name = self._gstates.get(key)
        if name is None:
            name = self._gstates[key] = "GS%d" % (len(self._gstates) + 1)
        return name

    # ------------------------------------------------------------------ images

    def image(self, name, x=None, y=None, w=0, h=0, type="", link="", title=None,
              alt_text=None, dims=None, keep_aspect_ratio=False, **_ignored):
        from . import images, svg
        is_svg = isinstance(name, (str, os.PathLike)) and str(name).lower().endswith(".svg")
        if isinstance(name, svg.SVGObject):
            obj, is_svg = name, True
        elif is_svg:
            obj = svg.SVGObject.from_file(name)
        else:
            obj = None
        if is_svg:
            nat_w, nat_h = obj.natural_size()           # points
            nat_w, nat_h = nat_w / self.k, nat_h / self.k
        else:
            info = images.load(self, name)
            nat_w, nat_h = info["w"] / self.k, info["h"] / self.k
        if w == 0 and h == 0:
            w, h = nat_w, nat_h
        elif w == 0:
            w = h * nat_w / nat_h
        elif h == 0:
            h = w * nat_h / nat_w
        if y is None:
            self._perform_page_break_if_need_be(h)
            y = self.y
            self.y += h
        if x is None:
            x = self.x
        if is_svg:
            obj.draw_into(self, x, y, w, h)
        else:
            k = self.k
            self._out("q %s 0 0 %s %s %s cm /I%d Do Q" % (
                _f(w * k), _f(h * k), _f(x * k), _f((self.h - (y + h)) * k), info["i"]))
        return {"rendered_width": w, "rendered_height": h}

    # ------------------------------------------------------------------ drawn objects (Form XObjects)

    def svg_form(self, obj, w, h, pad=0.0):
        """Make an SVG (svg.SVGObject) a Form XObject of w by h points, drawn once and placed with
        place_form as often as wanted; returns its number. pad widens the bounding box on every
        side, for art that reaches a little past its box (a Form is clipped to its box)."""
        canvas = _FormCanvas(self, h)
        obj.draw_into(canvas, 0, 0, w, h)
        i = len(self.forms) + 1
        self.forms.append({"i": i, "bbox": (-pad, -pad, w + pad, h + pad), "body": "\n".join(canvas.ops)})
        return i

    def place_form(self, i, x, y):
        """Place Form XObject i with its box's lower-left corner at (x, y), in points from the
        page's lower-left corner, at the size it was made."""
        self._out("q 1 0 0 1 %s %s cm /X%d Do Q" % (_f(x), _f(y), i))

    # ------------------------------------------------------------------ html and tables

    def write_html(self, text, *args, **kwargs):
        from .htmlflow import HTMLFlow
        HTMLFlow(self, *args, **kwargs).feed_all(text)

    def table(self, *args, **kwargs):
        from .table import Table
        return Table(self, *args, **kwargs)

    # ------------------------------------------------------------------ output

    def close(self):
        if self._closed:
            return
        if self.page == 0:
            self.add_page()
        self.in_footer = True
        self.footer()
        self.in_footer = False
        self._closed = True

    def output(self, name="", dest="", **_ignored):
        if self._buffer is None:
            self.close()
            self._buffer = self._write_document()
        if name:
            if hasattr(name, "write"):
                name.write(self._buffer)
            else:
                with open(name, "wb") as fh:
                    fh.write(self._buffer)
            return None
        return bytearray(self._buffer)

    def _write_document(self):
        from .writer import write_document
        return write_document(self)


class _FormCanvas:
    """What svg.SVGObject.draw_into draws on when it draws a Form XObject: points, top-down from a
    box h high, its operators kept apart from every page; graphics states are the document's."""

    k = 1.0

    def __init__(self, doc, h):
        self.doc = doc
        self.h = h
        self.ops = []

    def _out(self, op):
        self.ops.append(op)

    def _gstate(self, fill_alpha=1.0, stroke_alpha=1.0):
        return self.doc._gstate(fill_alpha, stroke_alpha)
