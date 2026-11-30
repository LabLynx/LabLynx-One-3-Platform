# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A write-up's HTML set as flowing text: write_html().

Notebook write-ups are HTML written by an editor: paragraphs, headings, lists, tables, bold
and italic, links, preformatted blocks, sub- and superscripts, images. This sets them in the
document's current font and size, starting at the current position. The layout is the one
LabLynx.One's write-ups have always printed with, measured from those documents and checked
against them by LabLynx's drop-in check, quirks included, so a report does not change look:

  * text flows in lines one font size high between the margins, left-aligned; whitespace in the
    markup collapses to single spaces, except inside <pre>, which keeps every space and breaks
    an over-long line at its last space;
  * a paragraph (<p>, or text after a block has ended) starts one line below the last; a
    heading is set larger in dark red with its own space above and 0.4 of its size below, and
    the paragraph straight after a heading adds no line of its own;
  * list items are indented 5 mm a level (no further once a third of the width is all that is
    left), the bullet or number dark red and set right-aligned just before the text; a list opens 2 mm down and its first item 2 mm below that;
  * a table spans the text width (or the share its width asks for, centered) in equal columns,
    rows 1.3 lines high, cells justified and middle-aligned; a first row holding <th> is the
    heading, in bold and ruled underneath, and <th> cells are centered; cells are painted in the
    document's fill color unless that is still the default; text after a table starts two lines
    further down;
  * <pre> and <code> use Courier; a character Courier has no code for (≤, →, ₂, Greek) is
    drawn from the text's own TrueType face, in one Courier cell (two for a wide East Asian
    character), so a preformatted table keeps its columns; <a> is blue and underlined;
    <blockquote> is dark rose; <hr> is a rule across the text; <img src="file" width="w"> draws
    the image that wide, in points, and an image that cannot be read is named in its place;
  * the face a run of text OPENS with (its first paragraph's first run, or what moved onto a new
    page after a page break, or the text's own after a table or an image) is the face its list
    bullets, its table cells and its underlines take, and two lines below a table are measured
    in its size;
  * a list item's first line goes to the next page unless its bullet's box fits; a word is
    broken at a space, never where its style changes; a table's heading row goes down with the
    row under it rather than stand alone at the foot of a page.

Table cells. A cell of one run of plain text is set as such cells always were. A cell holding
more (sub- and superscripts, a word in bold beside plain text, line breaks, paragraphs, a list,
a nested table, an image) is laid out the same way, line by line: subscripts and superscripts
smaller and off the baseline, <br> and block ends as line breaks, list items with a bullet, a
nested table's cells side by side and its rows as lines, an image scaled to the cell. Emphasis
inside a cell is not shown, as it never was. A caption, and any text set in a table but in no
cell, is set as a paragraph just above the table. A row taller than a page is continued on the
next, with the heading repeated; a table never closed is still printed.

What it refuses. Text a core font has no code for, when the text is set in a core font, raises
FPDFUnicodeEncodingException; a number that is not finite raises FPDFException. Either way the
document is handed back in the font and color it came in with, and a caller that must always
print something prints the text plainly, which is what reportpdf does. Tags it does not know
are read through for their text.
"""
import re
from html.parser import HTMLParser

from .fonts import FPDFUnicodeEncodingException  # noqa: F401  (raised by the core fonts)

HEADING = {"h1": (24, 5 + 834 / 900), "h2": (18, 5 + 453 / 900), "h3": (14, 5 + 199 / 900),
           "h4": (12, 5 + 72 / 900), "h5": (10, 5 - 55 / 900), "h6": (8, 5 - 182 / 900)}
HEADING_COLOR = (150, 0, 0)
LI_COLOR = (190, 0, 0)
LINK_COLOR = (0, 0, 255)
QUOTE_COLOR = (100, 0, 45)
LI_INDENT = 5.0
LIST_TOP = 2.0
PRE_TOP = 4 + 7 / 30
QUOTE_MARGIN = 3.0
TABLE_LINE = 1.3
SUB_SCALE = 0.7
_WS = re.compile(r"[ \t\r\n\f]+")


class _Par:
    def __init__(self, top, indent, kind="p", size=None, color=None, prefix=None):
        self.top = top
        self.indent = indent
        self.kind = kind
        self.size = size
        self.color = color
        self.prefix = prefix
        self.runs = []                  # (text, style dict)

    def text(self):
        return "".join(t for t, _ in self.runs)


def _percent(attrs):
    """A width given as a percentage, in a width attribute or a style, or None."""
    for v in (attrs.get("width"), (re.search(r"(?:^|;)\s*width\s*:\s*([^;]+)",
                                              attrs.get("style") or "") or [None, None])[1]):
        m = re.match(r"\s*([\d.]+)\s*%", str(v or ""))
        if m:
            try:
                pct = float(m.group(1))
            except ValueError:
                continue
            if 0 < pct <= 100:
                return pct
    return None


def _merged(line):
    """Neighboring pieces of one style as one piece: one text operator, one underline."""
    out = []
    for text, st, w in line:
        if out and out[-1][1] == st:
            t0, s0, w0 = out[-1]
            out[-1] = (t0 + text, s0, w0 + w)
        else:
            out.append((text, st, w))
    return out


class HTMLFlow(HTMLParser):
    def __init__(self, pdf, image_map=None, li_tag_indent=None, ul_bullet_char=None,
                 **_ignored):
        super().__init__(convert_charrefs=True)
        self.pdf = pdf
        self.image_map = image_map
        self.family = pdf.font_family
        self.base_style = pdf.font_style
        self.size_pt = pdf.font_size_pt
        self.color = pdf.text_color
        self.lh = pdf.font_size
        self.style = {"b": 0, "i": 0, "u": 0, "code": 0, "sub": 0, "sup": 0, "link": 0,
                      "quote": 0, "heading": None}
        self.par = None
        self.pending = 0.0              # space owed above the next paragraph
        self.after_block = False        # the last thing was a block that ended
        self.follows_heading = False
        self.lists = []                 # ["ul"|"ol", counter]
        self.pre = 0
        self.table = None
        self.started = False
        self.indent = 0.0
        self.first_run = None            # (style, paragraph) the first paragraph opened with

    # ------------------------------------------------------------------ feeding

    def feed_all(self, text):
        pdf = self.pdf
        try:
            self.feed(text or "")
            self.close()
            while self.table is not None:
                self._table_end("table")      # a table never closed is still printed
            self._end_par()
        finally:
            # whatever happened, the document is handed back in the font and color it came in
            # with, so text a caller prints after a failure is measured and drawn alike
            pdf.set_font(self.family, self.base_style, self.size_pt)
            pdf.set_text_color(*self.color)
            pdf.x = pdf.l_margin

    def _run_style(self):
        st = dict(self.style)
        return st

    def _ensure_par(self):
        if self.par is None:
            top = self.pending
            if self.after_block and not self.follows_heading:
                top += self.lh
            self.par = _Par(top, 0.0)            # loose text is never indented
            self.pending = 0.0
            self.after_block = False
            self.follows_heading = False
        return self.par

    def _new_par(self, top, kind="p", **kw):
        self._end_par()
        self.par = _Par(self.pending + top, self.indent, kind, **kw)
        self.pending = 0.0
        self.after_block = False
        self.follows_heading = False
        return self.par

    def _end_par(self):
        par, self.par = self.par, None
        if par is not None:
            self._render(par)

    # ------------------------------------------------------------------ tags

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        attrs = dict(attrs)
        if self.table is not None:
            return self._table_start(tag, attrs)
        st = self.style
        if tag in ("b", "strong"):
            st["b"] += 1
        elif tag in ("i", "em"):
            st["i"] += 1
        elif tag == "u":
            st["u"] += 1
        elif tag == "code":
            st["code"] += 1
        elif tag == "sub":
            st["sub"] += 1
        elif tag == "sup":
            st["sup"] += 1
        elif tag == "a":
            st["link"] += 1
        elif tag == "p":
            self._new_par(0.0 if self.follows_heading else self.lh)
        elif tag in HEADING:
            size, top = HEADING[tag]
            self._new_par(top, kind="h", size=size, color=HEADING_COLOR)
            st["heading"] = tag
        elif tag == "br":
            par = self._ensure_par()
            par.runs.append(("\n", self._run_style()))
        elif tag in ("ul", "ol"):
            nested = bool(self.lists)
            self._end_par()
            if not nested:
                # a list opens with an empty line of no height, carrying one space
                par = _Par(self.pending + LIST_TOP, self.indent, kind="gap")
                par.runs.append((" ", self._run_style()))
                self._render(par)
                self.pending = 0.0
            else:
                self.pending += LIST_TOP
            # each level indents, until the text would be left less than a third of the width
            step = LI_INDENT if self.indent + LI_INDENT <= self.pdf.epw * 2 / 3.0 else 0.0
            self.lists.append([tag, 0, not nested, step])
            self.indent += step
            self.after_block = False
            self.follows_heading = False
        elif tag == "li":
            if self.lists:
                lst = self.lists[-1]
                lst[1] += 1
                prefix = "%d." % lst[1] if lst[0] == "ol" else None
                first = lst[1] == 1 and lst[2]
            else:
                prefix, first = None, False
            # the first item of a list, and an item after a list nested in the one before it,
            # start a little below; an item after an item starts right under it
            top = LIST_TOP if (first or self.after_block) else 0.0
            self._new_par(top, kind="li", prefix=prefix or "bullet")
        elif tag == "pre":
            self._new_par(PRE_TOP, kind="pre")
            self.pre += 1
        elif tag == "blockquote":
            self._new_par(QUOTE_MARGIN, kind="quote")
            st["quote"] += 1
        elif tag == "hr":
            self._end_par()
            pdf = self.pdf
            y = pdf.y + self.pending
            self.pending = 0.0
            pdf.line(pdf.l_margin, y, pdf.w - pdf.r_margin, y)
            pdf.y = y
            self.pending += self.lh          # a line's height below the rule, whatever follows
            self.after_block = False
        elif tag == "img":
            self._image(attrs)
        elif tag == "table":
            self._end_par()
            self.table = _Table(_percent(attrs))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.lower() not in ("br", "img", "hr"):
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if self.table is not None:
            return self._table_end(tag)
        st = self.style
        if tag in ("b", "strong"):
            st["b"] = max(0, st["b"] - 1)
        elif tag in ("i", "em"):
            st["i"] = max(0, st["i"] - 1)
        elif tag == "u":
            st["u"] = max(0, st["u"] - 1)
        elif tag == "code":
            st["code"] = max(0, st["code"] - 1)
        elif tag == "sub":
            st["sub"] = max(0, st["sub"] - 1)
        elif tag == "sup":
            st["sup"] = max(0, st["sup"] - 1)
        elif tag == "a":
            st["link"] = max(0, st["link"] - 1)
        elif tag == "p":
            self._end_par()
            self.after_block = True
        elif tag in HEADING:
            size = HEADING[tag][0]
            self._end_par()
            st["heading"] = None
            self.pdf.y += 0.4 * size / self.pdf.k        # at once, even at the very end
            self.after_block = True
            self.follows_heading = True
        elif tag in ("ul", "ol"):
            self._end_par()
            if self.lists:
                self.indent = max(0.0, self.indent - self.lists.pop()[3])
            self.after_block = True
        elif tag == "li":
            pass                         # the item runs on until the next one or the list's end
        elif tag == "pre":
            self._end_par()
            self.pre = max(0, self.pre - 1)
            self.after_block = True
        elif tag == "blockquote":
            self._end_par()
            st["quote"] = max(0, st["quote"] - 1)
            self.pdf.y += QUOTE_MARGIN
            self.after_block = True

    def handle_data(self, data):
        if self.table is not None:
            return self._table_data(data)
        if not self.pre:
            data = _WS.sub(" ", data)
            if self.par is None or not self.par.runs or self.par.text().endswith(
                    (" ", "\n")):
                data = data.lstrip(" ")
            if not data:
                return
            data = data.replace("\xa0", " ")        # a no-break space prints as a space
        par = self._ensure_par()
        self._check_encodable(data)
        par.runs.append((data, self._run_style()))

    # ------------------------------------------------------------------ styles

    def _font_for(self, st, par):
        family = "courier" if (st.get("code") or (par is not None and par.kind == "pre")) \
            else self.family
        style = ""
        if st.get("b") or (self.base_style and "B" in self.base_style):
            style += "B"
        if st.get("i") or (self.base_style and "I" in self.base_style):
            style += "I"
        size = self.size_pt
        if par is not None and par.kind == "h":
            size = par.size
        if st.get("sub") or st.get("sup"):
            size = size * SUB_SCALE
        return family, style, size

    def _color_for(self, st, par):
        if st.get("link"):
            return LINK_COLOR
        if par is not None and par.kind == "h":
            return HEADING_COLOR
        if st.get("quote"):
            return QUOTE_COLOR
        return self.color

    def _check_encodable(self, data):
        pdf = self.pdf
        family, style, size = self._font_for(self.style, self.par)
        keep = (pdf.font_family, pdf.font_style, pdf.font_size_pt)
        pdf.set_font(family, style, size)
        try:
            font = pdf.current_font
            if font.kind == "core":
                text = data.replace("\n", " ")
                if self._borrow_face(family, style) is not None:
                    return                   # what Courier lacks is drawn from the text's face
                font.encode(text)
        finally:
            pdf.set_font(*keep)

    # -- characters Courier cannot print

    def _borrow_face(self, family, style):
        """The TrueType face a character Courier lacks is drawn from: the text's own, when the
        text is set in one and the run is in Courier (<pre>, <code>). None otherwise."""
        if family != "courier":
            return None
        fonts = self.pdf.fonts
        for key in (self.family + style, self.family):
            f = fonts.get(key)
            if f is not None and f.kind == "ttf":
                return key
        return None

    def _pieces(self, text, family, style):
        """`text` as (piece, borrowed face key or None): runs Courier prints itself, and single
        characters it lacks, each taken from the borrowed face."""
        font = self.pdf.fonts.get(family + style)
        borrow = self._borrow_face(family, style) if font is not None and \
            font.kind == "core" else None
        if borrow is None:
            return [(text, None)]
        out, cur = [], ""
        for ch in text:
            if font.can_encode(ch):
                cur += ch
                continue
            if cur:
                out.append((cur, None))
                cur = ""
            out.append((ch, borrow))
        if cur:
            out.append((cur, None))
        return out

    def _borrowed_width(self, ch, key, size):
        """A borrowed character keeps the block's columns: it takes one of Courier's 0.6 em
        cells (two for a wide East Asian character), centered in it, and is drawn smaller when
        it is wider than that. Answers (advance, drawn width, drawn size)."""
        import unicodedata
        own = self.pdf.fonts[key].char_width(ch)
        cells = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        draw = size if own <= cells * 600 else size * cells * 600.0 / own
        k = self.pdf.k
        return cells * 600 * size / 1000.0 / k, own * draw / 1000.0 / k, draw

    # ------------------------------------------------------------------ layout

    def _render(self, par):
        pdf = self.pdf
        if not par.runs:
            return                       # an empty paragraph takes no room at all
        if self.first_run is None:
            # a run of text opens by setting the page in its first paragraph's font
            self.first_run = (par.runs[0][1], par)
            pdf.set_font(*self._first_font())
            pdf._out(pdf._select_font_op())
        lh = (par.size / pdf.k) if par.kind == "h" else self.lh
        need = self.lh if par.kind == "gap" else lh
        if par.kind == "li":
            # an item's first line carries its bullet or number, in a box as tall as the face
            # the bullet is set in: the line goes to the next page unless that box fits
            need = max(need, self._first_font()[2] / pdf.k)
        if self._breaks(pdf.y + par.top + need):
            # the new page opens in the face of what moved onto it (a heading's, say)
            self._new_page(fresh=par.kind != "li" and (par.runs[0][1], par))
            # a paragraph moved to a new page keeps its space above, except right at the top
            # margin (a page whose header has already moved the text down keeps it)
            if pdf.y > pdf.t_margin + 1e-6:
                pdf.y += par.top
        else:
            pdf.y += par.top
        if par.kind == "gap":
            st = par.runs[0][1]
            self._draw(" ", st, par, pdf.l_margin + pdf.c_margin + par.indent - LI_INDENT
                       if par.indent >= LI_INDENT else pdf.l_margin + pdf.c_margin,
                       pdf.y + 0.3 * self.lh, None)
            return
        runs = par.runs
        x0 = pdf.l_margin + par.indent + pdf.c_margin
        right = pdf.w - pdf.r_margin - pdf.c_margin
        lines = self._lines(runs, par, right - x0)
        for n, line in enumerate(lines):
            if self._breaks(pdf.y + lh):
                self._new_page(fresh=par.kind != "li" and (
                    (line[0][1], par) if line else True))
            base = pdf.y + 0.5 * lh + 0.3 * lh
            if n == 0 and par.kind == "li":
                self._prefix(par, x0, base)
            x = x0
            for text, st, w in _merged(line):
                self._draw(text, st, par, x, base, w)
                x += w
            pdf.y += lh

    def _prefix(self, par, x0, base):
        pdf = self.pdf
        # set in the face and size the write-up's FIRST paragraph opened in, in a box that
        # high: what the writer this replaces did, and what its documents show
        fam, sty, size = self._first_font()
        pdf.set_font(fam, sty, size)
        base = pdf.y + 0.8 * size / pdf.k
        if par.prefix == "bullet":
            text = "•" if pdf.current_font.kind == "ttf" else "\x95"
        else:
            text = par.prefix
        w = pdf.get_string_width(text)
        pdf.set_text_color(*LI_COLOR)
        x = x0 - 2 * pdf.c_margin - w
        shown = pdf.current_font.drawable(text) if pdf.current_font.kind == "ttf" else text
        pdf._out(pdf._text_op(x, base, shown))
        pdf.set_text_color(*self.color)

    def _breaks(self, bottom):
        pdf = self.pdf
        return (bottom > pdf.page_break_trigger and pdf.auto_page_break and not pdf.in_header
                and not pdf.in_footer)

    def _new_page(self, fresh=False):
        """A page break inside the text. The new page starts in the face of what moved onto it
        (`fresh`: a (style, paragraph) pair), or in the text's own font (`fresh` True), and that
        is the face a bullet or a table on it then takes (see _first_font); after a break inside
        a list item (`fresh` False) the face the text had is kept."""
        self.pdf.add_page(same=True)
        if fresh is True:
            self.first_run = (None, None)
        elif fresh:
            self.first_run = fresh

    def _first_font(self):
        if self.first_run is None or self.first_run[0] is None:
            return self.family, self.base_style, self.size_pt
        st, par = self.first_run
        return self._font_for(st, par)

    def _measure(self, text, st, par):
        pdf = self.pdf
        family, style, size = self._font_for(st, par)
        pdf.set_font(family, style, size)
        pieces = self._pieces(text, family, style)
        if len(pieces) == 1 and pieces[0][1] is None:
            return pdf.get_string_width(text)
        total = 0.0
        for piece, key in pieces:
            if key is None:
                total += pdf.get_string_width(piece)
            else:
                total += self._borrowed_width(piece, key, size)[0]
        return total

    def _lines(self, runs, par, avail):
        """Runs broken into lines of (text, style, width) pieces."""
        if par.kind == "pre":
            return self._pre_lines(runs, par, avail)
        lines, line, used = [], [], 0.0
        wrapped = False                  # is the line being filled one a wrap started?
        for text, st in runs:
            parts = re.split(r"(\n)", text)
            for part in parts:
                if part == "\n":
                    lines.append(line)
                    line, used, wrapped = [], 0.0, False
                    continue
                if not part:
                    continue
                for word in re.split(r"( )", part):
                    if not word:
                        continue
                    w = self._measure(word, st, par)
                    if word == " ":
                        if not line and wrapped:
                            continue
                        line.append((word, st, w))
                        used += w
                        continue
                    if used + w > avail and line:
                        # a word is broken at a space, never where its style changes: the
                        # part of it already on the line ("<b>done</b>.") moves down with it
                        carry = []
                        if line[-1][0] != " ":
                            j = len(line)
                            while j > 0 and line[j - 1][0] != " ":
                                j -= 1
                            if j > 0:
                                carry, line = line[j:], line[:j]
                                used -= sum(c[2] for c in carry)
                        # the space the line breaks at goes; in <pre> any others stay
                        while line and line[-1][0] == " ":
                            used -= line[-1][2]
                            line.pop()
                            if par.kind == "pre":
                                break
                        lines.append(line)
                        line, used, wrapped = carry, sum(c[2] for c in carry), True
                    while w > avail and len(word) > 1:
                        cut = len(word)
                        while cut > 1 and self._measure(word[:cut], st, par) > avail - used:
                            cut -= 1
                        line.append((word[:cut], st, self._measure(word[:cut], st, par)))
                        lines.append(line)
                        line, used, wrapped = [], 0.0, True
                        word = word[cut:]
                        w = self._measure(word, st, par)
                    line.append((word, st, w))
                    used += w
        if line or not lines:
            lines.append(line)
        return lines

    def _pre_lines(self, runs, par, avail):
        """Preformatted text keeps every space; a line too long breaks at the last space that
        fits (that one space goes), or between characters when there is none."""
        chars = []
        for text, st in runs:
            for ch in text:
                chars.append((ch, st))
        lines, start, i, used, last_space = [], 0, 0, 0.0, -1
        n = len(chars)

        def piece(a, b):
            out = []
            for ch, st in chars[a:b]:
                if out and out[-1][1] == st:
                    out[-1] = (out[-1][0] + ch, st, 0.0)
                else:
                    out.append((ch, st, 0.0))
            # a no-break space prints as a space (it is still no place to break)
            return [(t.replace("\xa0", " "), st, self._measure(t, st, par))
                    for t, st, _ in out]
        while i < n:
            ch, st = chars[i]
            if ch == "\n":
                lines.append(piece(start, i))
                start = i = i + 1
                used, last_space = 0.0, -1
                continue
            w = self._measure(ch, st, par)
            if ch == " ":
                last_space = i
            if used + w > avail and i > start:
                if last_space != -1:
                    lines.append(piece(start, last_space))
                    start = i = last_space + 1
                else:
                    lines.append(piece(start, i))
                    start = i
                used, last_space = 0.0, -1
                continue
            used += w
            i += 1
        lines.append(piece(start, n))
        return lines

    def _draw(self, text, st, par, x, base, w):
        pdf = self.pdf
        family, style, size = self._font_for(st, par)
        pdf.set_font(family, style, size)
        pieces = self._pieces(text, family, style)
        color = self._color_for(st, par)
        if st.get("sub"):
            base += self.lh * 0.152
        elif st.get("sup"):
            base -= self.lh * 0.4
        if len(pieces) > 1 or pieces[0][1] is not None:
            px = x
            for piece, key in pieces:
                if key is None:
                    pdf.set_font(family, style, size)
                    pdf.set_text_color(*color)
                    pdf._out(pdf._text_op(px, base, piece, inner=True))
                    px += pdf.get_string_width(piece)
                    continue
                adv, own, draw = self._borrowed_width(piece, key, size)
                pdf.set_font(self.family, key[len(self.family):], draw)
                pdf.set_text_color(*color)
                shown = pdf.current_font.drawable(piece)
                if shown:
                    pdf._out(pdf._text_op(px + (adv - own) / 2.0, base, shown, inner=True))
                px += adv
            pdf.set_font(family, style, size)
        else:
            shown = pdf.current_font.drawable(text)
            if not shown:
                return
            pdf.set_text_color(*color)
            pdf._out(pdf._text_op(x, base, shown, inner=True))
        if st.get("link") or st.get("u"):
            # the rule is measured from the face and size the write-up opened in
            sw = pdf.get_string_width(text)
            pdf.set_font(*self._first_font())
            f = pdf.current_font
            yy = base - f.up / 1000.0 * pdf.font_size
            op = "%.2f %.2f %.2f %.2f re f" % (x * pdf.k, (pdf.h - yy) * pdf.k, sw * pdf.k,
                                               -f.ut / 1000.0 * pdf.font_size_pt)
            pdf._out("q %s %s Q" % (pdf._text_color, op) if pdf._text_color != pdf._fill_color
                     else op)
        pdf.set_text_color(*self.color)

    # ------------------------------------------------------------------ images

    def _image(self, attrs):
        pdf = self.pdf
        src = attrs.get("src")
        if not src:
            return
        if self.image_map:
            src = self.image_map(src)
        self._end_par()
        try:
            width = float(attrs.get("width") or 0) / pdf.k
        except ValueError:
            width = 0
        try:
            height = float(attrs.get("height") or 0) / pdf.k
        except ValueError:
            height = 0
        try:
            from . import images, svg
            if str(src).lower().endswith(".svg"):
                svg.SVGObject.from_file(src)
            else:
                images.load(pdf, src)
        except Exception:                                     # noqa: BLE001
            # an image that cannot be read is named in its place; the text goes on
            par = self._new_par(self.lh)
            st = dict(self._run_style(), i=1)
            par.runs.append(("[Image could not be rendered here.]", st))
            self._end_par()
            self.after_block = True
            return
        pdf.y += self.pending
        self.pending = 0.0
        pdf.image(src, x=pdf.l_margin, w=width, h=height)
        self.after_block = True
        self.first_run = None

    # ------------------------------------------------------------------ tables
    #
    # A table is collected whole and drawn when it closes. A cell's content is kept as items:
    # ("t", text, kind, innermost tag) where kind is "", "sub" or "sup"; ("br",), a line break;
    # ("soft",), the start or end of a block (a paragraph, a list item, a nested table's row),
    # which breaks the line only when something is already on it; ("sep",), between the cells
    # of a table nested inside this one; ("bullet",), a list item's mark; and
    # ("img", src, width), an image.

    def _style_tag(self, tag, step):
        """Emphasis, code, sub/superscript and links count the same inside a table as out."""
        key = {"b": "b", "strong": "b", "i": "i", "em": "i", "u": "u", "code": "code",
               "sub": "sub", "sup": "sup", "a": "link"}.get(tag)
        if key is None:
            return False
        self.style[key] = max(0, self.style[key] + step)
        return True

    def _table_start(self, tag, attrs):
        t = self.table
        cell = t.cell
        if tag == "table":
            t.depth += 1
            if cell is not None:
                cell["items"].append(("soft",))
            return
        if t.depth:
            if cell is not None and tag == "tr":
                cell["items"].append(("soft",))
            elif cell is not None and tag in ("td", "th"):
                cell["items"].append(("sep",))
            if tag in _TABLE_PARTS:
                return
        elif tag == "tr":
            t.row = []
            t.rows.append(t.row)
            t.cell = None
            return
        elif tag in ("td", "th"):
            if t.row is None:
                t.row = []
                t.rows.append(t.row)
            t.cell = {"tag": tag, "items": [], "tags": []}
            t.row.append(t.cell)
            return
        elif tag in _TABLE_PARTS:
            return
        elif tag == "caption":
            t.caption += 1
            t.group += 1
            return
        self._style_tag(tag, +1)
        if cell is None:
            return                       # text set loose in a table is moved above it
        if tag not in _VOID:
            cell["tags"].append(tag)
        if tag == "br":
            cell["items"].append(("br",))
        elif tag == "img":
            src = attrs.get("src")
            if src:
                if self.image_map:
                    src = self.image_map(src)
                cell["items"].append(("img", src, attrs.get("width")))
        elif tag == "li":
            cell["items"] += [("soft",), ("bullet",)]
        elif tag in _BLOCKS:
            cell["items"].append(("soft",))

    def _table_end(self, tag):
        t = self.table
        cell = t.cell
        if tag == "table":
            if t.depth:
                t.depth -= 1
                if cell is not None:
                    cell["items"].append(("soft",))
                return
            self.table = None
            self._hoist(t)
            self._render_table(t)
            # two lines below a table, in the size of the first paragraph set (see _first_font)
            self.pending += 2 * self._first_font()[2] / self.pdf.k
            self.after_block = True
            self.first_run = None        # a table ends a run of text: the next one starts afresh
            return
        if t.depth and tag in _TABLE_PARTS:
            return
        if not t.depth:
            if tag in ("td", "th"):
                t.cell = None
                return
            if tag == "tr":
                t.row = None
                t.cell = None
                return
            if tag in _TABLE_PARTS:
                return
            if tag == "caption":
                t.caption = max(0, t.caption - 1)
                t.group += 1
                return
        self._style_tag(tag, -1)
        if cell is None:
            return
        if tag in cell["tags"]:
            del cell["tags"][len(cell["tags"]) - 1 - cell["tags"][::-1].index(tag):]
        if tag in _BLOCKS or tag == "li":
            cell["items"].append(("soft",))

    def _table_data(self, data):
        t = self.table
        cell = t.cell
        if cell is None:
            # text in a table but in no cell (a caption, or stray text) is set above the
            # table, the way a browser shows it
            if data.strip():
                t.outside.append((data, self._run_style(), t.group))
            return
        # a cell keeps the spacing it was typed with, only trimmed at its ends
        data = re.sub(r"[\t\r\n\f]", " ", data).replace("\xa0", " ")
        st = self.style
        kind = "sub" if st["sub"] else ("sup" if st["sup"] else "")
        cell["items"].append(("t", data, kind, cell["tags"][-1] if cell["tags"] else None))

    def _hoist(self, t):
        """A table's caption, and any stray text, each as a paragraph of its own just above
        the table."""
        if not t.outside:
            return
        self._end_par()
        groups = []
        for data, st, group in t.outside:
            if not groups or groups[-1][0] != group:
                groups.append((group, []))
            groups[-1][1].append((data, st))
        for _g, runs in groups:
            par = _Par(self.pending + (0.0 if self.follows_heading else self.lh), 0.0)
            self.pending = 0.0
            self.follows_heading = False
            for data, st in runs:
                data = _WS.sub(" ", data).replace("\xa0", " ")
                if not par.runs or par.text().endswith(" "):
                    data = data.lstrip(" ")
                if data:
                    self._check_encodable(data)
                    par.runs.append((data, st))
            self._render(par)
        self.after_block = True

    # -- a cell's content as lines

    @staticmethod
    def _simple(cell):
        """The cell's text when it is one run of plain text (the cell most tables hold), laid
        out exactly as such cells always were; None when it holds more than that."""
        text = None
        for it in cell["items"]:
            if it[0] != "t":
                return None
            if not it[1].strip():
                continue
            if text is not None or it[2] or it[3] not in _PLAIN_CELL:
                return None
            text = it[1]
        return (text or "").strip()

    def _cell_paragraphs(self, cell, bullet):
        """The cell as paragraphs: lists of (character, kind), or ("img", src, width)."""
        paras, cur = [], []

        def push(force=False):
            nonlocal cur
            if cur or force:
                paras.append(cur)
            cur = []
        for it in cell["items"]:
            kind = it[0]
            if kind == "t":
                cur += [(ch, it[2]) for ch in it[1]]
            elif kind == "br":
                push(force=True)
            elif kind == "soft":
                if any(ch != " " for ch, _ in cur):
                    push()
                else:
                    cur = []
            elif kind == "sep":
                if cur and cur[-1][0] != " ":
                    cur += [(" ", ""), (" ", "")]
            elif kind == "bullet":
                if any(ch != " " for ch, _ in cur):
                    push()
                cur = [(bullet, ""), (" ", "")]
            elif kind == "img":
                if any(ch != " " for ch, _ in cur):
                    push()
                cur = []
                paras.append(("img", it[1], it[2]))
        push()
        out = []
        for p in paras:
            if isinstance(p, tuple):
                out.append(p)
                continue
            while p and p[0][0] == " ":
                p = p[1:]
            while p and p[-1][0] == " ":
                p = p[:-1]
            out.append(p)
        while out and not isinstance(out[-1], tuple) and not out[-1]:
            out.pop()                    # a break at the very end adds no empty line
        return out

    def _cell_lines(self, cell, width, style, lh):
        """The lines a cell takes at `width`, each {"h": height, ...}: text lines carry their
        pieces [(text, kind)], their width and whether they are justified; image lines carry
        the image and its size."""
        pdf = self.pdf
        pdf.set_font(self.family, style, self.size_pt)
        font = pdf.current_font
        maxw = width - 2 * pdf.c_margin
        simple = self._simple(cell)
        if simple is not None:
            if font.kind == "core":
                font.encode(simple)
            got = pdf._wrap(simple, maxw) if simple else [("", True)]
            out = []
            for k, (ln, _last) in enumerate(got):
                out.append({"h": lh, "pieces": [(ln, "")], "w": pdf.get_string_width(ln),
                            "justify": k < len(got) - 1 and " " in ln})
            return out
        bullet = "•" if font.kind == "ttf" else "\x95"
        scale = pdf.font_size / 1000.0
        out = []
        for para in self._cell_paragraphs(cell, bullet):
            if isinstance(para, tuple):
                out.append(self._cell_image(para, maxw, lh))
                continue
            if font.kind == "core":
                font.encode("".join(ch for ch, _ in para))
            units = [font.char_width(ch) * (SUB_SCALE if kind else 1.0) for ch, kind in para]
            lines = []
            n = len(para)
            start = i = 0
            width_u = 0
            last_space = -1
            while i < n:
                cw = units[i]
                if para[i][0] == " ":
                    last_space = i
                if (width_u + cw) * scale > maxw and i > start:
                    if last_space != -1:
                        lines.append((start, last_space))
                        start = last_space + 1
                    else:
                        lines.append((start, i))
                        start = i
                    i = start
                    width_u = 0
                    last_space = -1
                    continue
                width_u += cw
                i += 1
            lines.append((start, n))
            for k, (a, b) in enumerate(lines):
                pieces = []
                for ch, kind in para[a:b]:
                    if pieces and pieces[-1][1] == kind:
                        pieces[-1] = (pieces[-1][0] + ch, kind)
                    else:
                        pieces.append((ch, kind))
                w = sum(units[a:b]) * scale
                text = "".join(p for p, _ in pieces)
                out.append({"h": lh, "pieces": pieces or [("", "")], "w": w,
                            "justify": k < len(lines) - 1 and " " in text})
        return out or [{"h": lh, "pieces": [("", "")], "w": 0.0, "justify": False}]

    def _cell_image(self, para, maxw, lh):
        """An image inside a cell: as wide as it asks (in points), never wider than the cell
        or taller than most of a page. One that cannot be read is named in its place."""
        from . import images, svg
        pdf = self.pdf
        _kind, src, wattr = para
        try:
            if str(src).lower().endswith(".svg"):
                nat_w, nat_h = svg.SVGObject.from_file(src).natural_size()
            else:
                info = images.load(pdf, src)
                nat_w, nat_h = info["w"], info["h"]
            nat_w, nat_h = nat_w / pdf.k, nat_h / pdf.k
            if nat_w <= 0 or nat_h <= 0:
                raise ValueError("an image with no size")
        except Exception:                                     # noqa: BLE001
            text = "[Image could not be rendered here.]"
            return {"h": lh, "pieces": [(text, "")], "w": pdf.get_string_width(text),
                    "justify": False}
        try:
            w = float(wattr) / pdf.k if wattr else nat_w
        except ValueError:
            w = nat_w
        w = max(0.1, min(w, maxw))
        h = w * nat_h / nat_w
        tallest = 0.8 * (pdf.page_break_trigger - pdf.t_margin)
        if h > tallest > 0:
            w, h = w * tallest / h, tallest
        return {"h": h, "img": src, "iw": w}

    # -- drawing

    def _render_table(self, t):
        pdf = self.pdf
        rows = [r for r in t.rows if r]
        if not rows:
            return
        # the space owed after a table is owed to the next TEXT: a table that follows a table
        # sits right under it, and the space adds up for the text after both
        ncols = max(len(r) for r in rows)
        # a table asked to be a share of the width gets it, centered; its columns are equal
        total = pdf.epw * (t.width / 100.0 if t.width else 1.0)
        widths = [total / ncols] * ncols
        lh = TABLE_LINE * self.lh
        heading = any(c["tag"] == "th" for c in rows[0])
        x0 = pdf.l_margin + (pdf.epw - total) / 2.0

        # cells are painted in the document's fill color, unless it is still the default
        painted = pdf.fill_color not in ((0,), (0, 0, 0))
        # body cells are set in the face the run of text before the table opened in
        body_style = self._first_font()[1]
        empty = {"tag": "td", "items": [], "tags": []}

        def layout(row, is_head):
            cells = []
            for i in range(ncols):
                c = row[i] if i < len(row) else empty
                style = "B" if (is_head or c.get("tag") == "th") else body_style
                cells.append((self._cell_lines(c, widths[i], style, lh), style,
                              c.get("tag") == "th"))
            return cells

        def height(cells):
            return max(sum(ln["h"] for ln in lines) for lines, _s, _c in cells)

        fresh = {"at": None}

        def new_page():
            self._new_page(fresh=True)
            fresh["at"] = (pdf.page, pdf.y)

        def at_top():
            return fresh["at"] == (pdf.page, pdf.y)

        def draw_row(row, is_head, cells=None):
            cells = cells or layout(row, is_head)
            h = height(cells)
            # a row taller than a whole page starts where it is; any other that does not fit
            # goes to the next page
            whole = pdf.page_break_trigger - pdf.t_margin
            first = min(ln["h"] for lines, _s, _c in cells for ln in lines[:1])
            if pdf.will_page_break(h) and not at_top() and (
                    h <= whole or pdf.will_page_break(first)):
                new_page()
                if heading and not is_head:
                    draw_row(rows[0], True)
            if not pdf.will_page_break(h):
                draw_cells(cells, h, is_head, middle=True)
                return
            # taller than a whole page: drawn in parts, each starting a page of its own
            left = [list(lines) for lines, _s, _c in cells]
            while any(left):
                room = pdf.page_break_trigger - pdf.y
                part, ph = [], 0.0
                for lines in left:
                    take, used = [], 0.0
                    while lines and (not take or used + lines[0]["h"] <= room):
                        used += lines[0]["h"]
                        take.append(lines.pop(0))
                    part.append(take)
                    ph = max(ph, used)
                draw_cells([(p, s, c) for p, (_l, s, c) in zip(part, cells)], ph, is_head,
                           middle=False)
                if any(left):
                    new_page()
                    if heading and not is_head:
                        draw_row(rows[0], True)

        def draw_cells(cells, h, is_head, middle):
            y = pdf.y
            x = x0
            pdf.set_text_color(*self.color)
            for i, (lines, style, centered) in enumerate(cells):
                if painted:
                    pdf.rect(x, y, widths[i], h, "F")
                if is_head:
                    pdf.line(x, y + h, x + widths[i], y + h)
                ly = y + ((h - sum(ln["h"] for ln in lines)) / 2.0 if middle else 0.0)
                for ln in lines:
                    if "img" in ln:
                        self._cell_draw_image(ln, x + pdf.c_margin, ly)
                    else:
                        self._cell_draw_text(ln, style, centered, x, widths[i], ly, lh)
                    ly += ln["h"]
                x += widths[i]
            pdf.y = y + h

        for n, row in enumerate(rows):
            is_head = heading and n == 0
            if is_head and len(rows) > 1:
                # a heading is never left alone at the foot of a page: it goes down with the
                # first row under it, when the two fit on a page together
                head, first = layout(row, True), layout(rows[1], False)
                both = height(head) + height(first)
                if pdf.will_page_break(both) and not at_top() and \
                        both <= pdf.page_break_trigger - pdf.t_margin:
                    new_page()
                draw_row(row, True, head)
            else:
                draw_row(row, is_head)
        pdf.x = pdf.l_margin

    def _cell_draw_text(self, ln, style, centered, x, width, ly, lh):
        pdf = self.pdf
        sw = ln["w"]
        if not any(p for p, _k in ln["pieces"]):
            return
        tx = x + (width - sw) / 2 if centered else x + pdf.c_margin
        text = "".join(p for p, _k in ln["pieces"])
        ws = 0.0
        if not centered and ln["justify"] and text.count(" "):
            ws = (width - 2 * pdf.c_margin - sw) / text.count(" ")
        base = ly + 0.5 * lh + 0.3 * self.lh
        for piece, kind in ln["pieces"]:
            size = self.size_pt * (SUB_SCALE if kind else 1.0)
            pdf.set_font(self.family, style, size)
            shown = pdf.current_font.drawable(piece)
            yb = base + (self.lh * 0.152 if kind == "sub" else
                         (-self.lh * 0.4 if kind == "sup" else 0.0))
            if shown:
                pdf._out(pdf._text_op(tx, yb, shown, ws))
            tx += pdf.get_string_width(piece) + ws * piece.count(" ")
        pdf.set_font(self.family, style, self.size_pt)

    def _cell_draw_image(self, ln, x, y):
        pdf = self.pdf
        pdf.image(ln["img"], x=x, y=y, w=ln["iw"], h=ln["h"])


class _Table:
    def __init__(self, width):
        self.width = width
        self.rows = []
        self.row = None
        self.cell = None
        self.depth = 0                    # tables nested inside one of this table's cells
        self.caption = 0
        self.group = 0                    # a caption's text and stray text are kept apart
        self.outside = []                 # (text, style, group) in the table but in no cell


_TABLE_PARTS = ("tr", "td", "th", "thead", "tbody", "tfoot", "colgroup", "col")
_BLOCKS = ("p", "div", "pre", "blockquote", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6",
           "hr", "dl", "dt", "dd", "section", "article", "header", "footer", "figure",
           "figcaption", "address", "center")
_VOID = ("br", "img", "hr", "col", "wbr", "input", "meta", "link", "area", "source")
_PLAIN_CELL = (None, "b", "strong", "i", "em", "u", "font", "span", "a")
