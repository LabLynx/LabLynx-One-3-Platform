# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A simple table: rows of wrapped text cells, the heading row repeated on every page.

    with pdf.table(col_widths=(1, 3), line_height=5) as t:
        t.row(["Name", "Value"])
        t.row(["pH", "7.2"])

Rows are collected and drawn when the block ends. Column widths are shares of the table width
(the page between its margins unless `width` says otherwise). Every cell is drawn as a bordered
box painted with the document's current fill color (or `cell_fill_color` on alternate rows,
for cell_fill_mode="ROWS"); its text wraps inside the box and sits in the middle of the row.
A row that would cross the page's break line starts a new page, which begins with the heading.
"""
from .enums import Align
from .fonts import FontFace

_ALIGN = {"LEFT": "L", "CENTER": "C", "RIGHT": "R", "JUSTIFY": "J", "L": "L", "C": "C",
          "R": "R", "J": "J"}


def _align(a):
    return _ALIGN.get(str(getattr(a, "name", a) or "L").upper(), "L")


class Row:
    def __init__(self, table):
        self._table = table
        self.cells = []

    def cell(self, text="", style=None, **_ignored):
        self.cells.append((("" if text is None else str(text)), style))
        return self


class Table:
    def __init__(self, pdf, rows=(), *, align="CENTER", borders_layout="ALL",
                 cell_fill_color=None, cell_fill_mode="NONE", col_widths=None,
                 first_row_as_headings=True, headings_style=None, line_height=None,
                 text_align="JUSTIFY", width=None, num_heading_rows=1, repeat_headings=1,
                 **_ignored):
        self._pdf = pdf
        self._rows = []
        self._col_widths = col_widths
        self._first_row_as_headings = first_row_as_headings
        self._num_heading_rows = num_heading_rows if first_row_as_headings else 0
        self._headings_style = headings_style if headings_style is not None else FontFace(
            emphasis="BOLD")
        self._line_height = line_height
        self._text_align = text_align
        self._width = width
        self._fill_color = cell_fill_color
        self._fill_mode = str(getattr(cell_fill_mode, "name", cell_fill_mode) or "NONE").upper()
        self._align = str(getattr(align, "name", align) or "CENTER").upper()
        self._repeat = repeat_headings
        for r in rows:
            self.row(r)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.render()

    def row(self, cells=(), style=None):
        r = Row(self)
        for c in cells:
            r.cell(c)
        self._rows.append(r)
        return r

    # -- layout

    def _widths(self, ncols):
        pdf = self._pdf
        total = self._width or pdf.epw
        cw = self._col_widths
        if cw is None:
            return [total / ncols] * ncols
        if isinstance(cw, (int, float)):
            return [float(cw)] * ncols
        s = float(sum(cw))
        return [total * c / s for c in cw]

    def _aligns(self, ncols):
        ta = self._text_align
        if isinstance(ta, (list, tuple)):
            return [_align(a) for a in ta] + ["J"] * (ncols - len(ta))
        return [_align(ta)] * ncols

    def render(self):
        pdf = self._pdf
        if not self._rows:
            return
        ncols = max(len(r.cells) for r in self._rows)
        widths = self._widths(ncols)
        aligns = self._aligns(ncols)
        lh = self._line_height or 2 * pdf.font_size
        if self._align == "LEFT":
            x0 = pdf.l_margin
        elif self._align == "RIGHT":
            x0 = pdf.w - pdf.r_margin - sum(widths)
        else:
            x0 = pdf.l_margin + (pdf.epw - sum(widths)) / 2
        heads = self._rows[:self._num_heading_rows]
        body = self._rows[self._num_heading_rows:]
        for r in heads:
            self._draw_row(r, widths, aligns, lh, x0, heading=True)
        for n, r in enumerate(body, 1):
            h = self._row_height(r, widths, lh, heading=False)
            if pdf.will_page_break(h):
                pdf.add_page(same=True)
                if self._repeat:
                    for hr in heads:
                        self._draw_row(hr, widths, aligns, lh, x0, heading=True)
            fill = None
            if self._fill_color is not None and self._fill_mode == "ROWS" and n % 2 == 0:
                fill = self._fill_color
            elif self._fill_color is not None and self._fill_mode == "ALL":
                fill = self._fill_color
            self._draw_row(r, widths, aligns, lh, x0, heading=False, fill=fill)
        pdf.x = pdf.l_margin

    def _with_style(self, heading):
        """Switch to the heading font; returns what to restore."""
        pdf = self._pdf
        saved = (pdf.font_family, pdf.font_style + ("U" if pdf.underline else ""),
                 pdf.font_size_pt)
        if heading:
            st = self._headings_style
            family = st.family or pdf.font_family
            style = st.emphasis if st.emphasis is not None else pdf.font_style
            size = st.size_pt or pdf.font_size_pt
            pdf.set_font(family, style, size)
        return saved

    def _lines(self, text, width):
        pdf = self._pdf
        return [ln for ln, _ in pdf._wrap(text, width - 2 * pdf.c_margin)]

    def _row_height(self, r, widths, lh, heading):
        pdf = self._pdf
        saved = self._with_style(heading)
        n = 1
        for (text, _st), w in zip(r.cells, widths):
            n = max(n, len(self._lines(text, w)))
        pdf.set_font(*saved)
        return n * lh

    def _draw_row(self, r, widths, aligns, lh, x0, heading, fill=None):
        pdf = self._pdf
        h = self._row_height(r, widths, lh, heading)
        saved = self._with_style(heading)
        st = self._headings_style if heading else None
        y = pdf.y
        x = x0
        doc_fill = pdf.fill_color
        tc_saved = (pdf.text_color, pdf._text_color)
        for i, w in enumerate(widths):
            text = r.cells[i][0] if i < len(r.cells) else ""
            box_fill = (st.fill_color if st is not None and st.fill_color is not None
                        else fill)
            if box_fill is not None:
                from .document import _color_op
                op = _color_op(tuple(box_fill), False)
                pdf._out("q %s %s Q" % (op, pdf._rect_op(x, y, w, h, "B")))
                pdf._out(op)
                pdf._fill_color = op
                pdf.fill_color = tuple(box_fill)
            else:
                pdf._out(pdf._rect_op(x, y, w, h, "B"))
            if st is not None and st.color is not None:
                pdf.set_text_color(*st.color)
            lines = self._lines(text, w)
            top = y + (h - len(lines) * lh) / 2.0
            for n, ln in enumerate(lines):
                al = aligns[i]
                ws = 0.0
                if al == "J":
                    al = "L"
                pdf._line_text(x, top + n * lh, w, lh, ln, Align.coerce(al), ws)
            if box_fill is not None:
                pdf.set_fill_color(*doc_fill)
            pdf.text_color, pdf._text_color = tc_saved
            x += w
        pdf.set_font(*saved)
        pdf.y = y + h
        pdf.x = pdf.l_margin
