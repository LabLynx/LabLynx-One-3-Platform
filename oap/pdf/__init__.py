# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The LabLynx PDF writer: a developer's guide.

LabLynx's PDF writer, part of LabLynx OAP and published by it as a library: written
from the PDF specification (ISO 32000-1) on Python's standard library, fontTools (MIT) and Pillow
(MIT-CMU), offered under AGPL-3.0 only (docs/application-guide.md, "Making PDFs"). It
replaced fpdf2 (LGPL-3.0-only) in LabLynx.One 2.x and offers the drawing calls LabLynx.One's PDF
modules use, with the meaning those modules were written against.

ONE WRITER, TWO MODES. One engine draws every page (document.py) and one serializer writes
every file (writer.py); the mode is how that file is written.
  PDF        FPDF(...): PDF 1.4, core fonts or embedded TrueType faces read with fontTools. What
             applications and LabLynx.One's PDF modules draw with.
  Archival   FPDF(..., archival=True): PDF/A-2b. Every font embedded (a core font is refused), faces
             read and subset by the writer's own reader (ttf.py, no package), an sRGB output intent
             (icc.py), XMP metadata agreeing with the document information, a file identifier.
archival.Document is the Platform's record-export layout (headings, fields, paragraphs, a footer),
drawn through FPDF in either mode; the exports use it (oap/exports/render.py) and need neither
fontTools nor Pillow.

WHERE IT IS READ FROM. The Platform imports it as `oap.pdf`. LabLynx.One imports it as
`lablynxpdf`: a LabLynx.One release lays this folder's published copy in under that name. There is
one copy of this source, here.

    from lablynxpdf import FPDF          # LabLynx.One; `from oap.pdf import FPDF` in the Platform
    pdf = FPDF("P", "mm", "A4")
    pdf.add_font("dj", "", "DejaVuSans-subset.ttf")      # any TrueType face, for Unicode text
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Hello", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("dj", "", 9.5)
    pdf.write_html("<p>H<sub>2</sub>O, 4 °C ≤ 8 °C</p>")
    data = bytes(pdf.output())

WHAT IT SUPPORTS
  Pages      "A3", "A4", "A5", "Letter", "Legal" or a (w, h) size, portrait or landscape per page; units
             pt, mm, cm, in; margins; automatic page breaks; header() and footer() overrides,
             page_no() and an alias for the page count. (document.py)
  Text       cell() and multi_cell(): borders (all or any of L/T/R/B), fill, alignment L/C/R/J,
             wrapping at the last space (between letters when a word is wider than the
             column), explicit newlines, every new_x/new_y position, dry runs that answer the
             lines or the height; get_string_width(); underline.
  Fonts      The twelve core fonts (Helvetica, Times, Courier; Arial is Helvetica), never
             embedded, taking WinAnsiEncoding: Latin-1 plus the dashes, curly quotes, bullet,
             ellipsis, euro and trade mark sign. TrueType faces through add_font(), embedded as
             subsets with a ToUnicode map, so any character the face has prints and extracts; a
             family without the style asked for is drawn in the nearest style it has. (fonts.py)
  Drawing    Colors (RGB or gray), line width, dash patterns, line, rect (rounded corners),
             circle, ellipse, polygon, polyline, transparency for images.
  Images     PNG (with alpha), JPEG (passed through), GIF, BMP, TIFF, WEBP through Pillow;
             SVG drawn as vector art: paths, basic shapes, transforms, CSS classes and inline
             styles, opacity, even-odd fill. (images.py, svg.py)
  Tables     table(): column widths as shares, heading rows repeated on each page, fill modes.
             (table.py)
  HTML       write_html(), for notebook write-ups: paragraphs, headings h1-h6, lists (nested),
             tables (with rich cells: sub/superscripts, line breaks, paragraphs, lists, nested
             tables, images), bold, italic, underline, links, pre and code, blockquote, hr, img,
             sub, sup. Its layout, rules and limits are in htmlflow.py's docstring.
  Metadata   title, author, subject, keywords, creator, producer, creation date, language.
  Output     PDF 1.4 bytes from output(), or written to a path or a file object. (writer.py)

WHAT IT DOES NOT DO
  * Text shaping: right-to-left scripts print in stored order, not reordered; combining marks
    are not positioned; ligatures and kerning are not applied. Use a face that has the
    characters; one it lacks is left out of the line (and measured as the face's missing
    glyph), never drawn as a wrong character.
  * Fallback between TrueType faces: a character is printed from the face in use, except in
    write_html's <pre>/<code>, where one Courier lacks is borrowed from the text's own face.
  * Links and outlines (bookmarks), forms (AcroForm: pypdf adds those, see the seeders'
    *_forms.py), encryption, signatures, horizontal stretching, rotation of text. PDF/A is the
    archival mode's (archival.Document), not FPDF's.
  * Emphasis inside write_html table cells (it never showed), colspan and rowspan (cells take
    equal columns), CSS beyond a table's width and an SVG's styles.

WHAT IT REFUSES. FPDFException (and FPDFUnicodeEncodingException, a core font given a
character WinAnsiEncoding lacks) for a call it cannot honor: an unknown font, a number that is
not finite. Nothing else is meant to escape: LabLynx's drop-in check fuzzes it with random calls, text and markup from a fixed seed and holds it to that, to finishing
in time, and to a file pypdf reads in strict mode.

CHANGING IT. LabLynx's drop-in check is the proof. It compares every kind of PDF LabLynx.One
makes against saved fpdf2 renders (fpdf2 itself is needed only to make those again), checks the write-ups fpdf2 could not lay
out against stated properties and their approved renders (approved again only after a change
was looked at and meant), proves four planted faults are caught, and fuzzes. Run it
before and after any change here; a difference it names is a change to a document laboratories
and auditors read.
"""
from .document import FPDF
from .enums import Align, MethodReturnValue, TableCellFillMode, XPos, YPos
from .fonts import FontFace, FPDFException, FPDFUnicodeEncodingException

__all__ = ["FPDF", "Align", "XPos", "YPos", "MethodReturnValue", "TableCellFillMode",
           "FontFace", "FPDFException", "FPDFUnicodeEncodingException"]
__version__ = "1.0.0"
