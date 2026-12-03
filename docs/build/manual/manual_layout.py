# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Lays one guide volume out in the pinned Manual template, offline and from this repository alone.

    build(cover, content, ident=..., template=TEXT, date=YYYY-MM-DD) -> {"html": ..., "chapters": [...]}

The content is a fragment in the Manual template's form: every chapter an <h2>, every section an <h3>. The cover and the
foot take their dates from `date`, never from the clock, so the same sources make the same file byte for byte. The file
it writes needs nothing from outside: the logo, the six icons and any picture are inside it. The page carries no PDF;
printing one needs a browser and is not part of this build.
"""
import base64
import html as _html
import json
import os
import re
import struct

import notice

HERE = os.path.dirname(os.path.abspath(__file__))
ICONS = os.path.join(HERE, "assets", "icons.json")
LOGO = os.path.join(HERE, "assets", "logo.png")

COVER_FIELDS = ("series", "title", "highlight", "doctype", "summary", "badges",
                "version", "date", "author", "status", "audience")
STATUSES = ("Draft", "Final")
META = (("version", "Version"), ("date", "Date"), ("author", "Author"),
        ("status", "Status"), ("audience", "Audience"))
# Ids the template itself uses; a heading never takes one.
RESERVED = {"cover", "main", "sidebar", "logo-banner", "contents-page", "doc-foot", "findWidget",
            "doc-pictures", "doc-pdf", "pdfCta", "downloadPdf", "menuToggle", "logoHomeLink",
            "bannerSearch", "sidebarSearch", "bannerResults", "sidebarResults", "fwPrev", "fwNext",
            "fwClose", "findWidgetCount"}


class DocumentError(ValueError):
    """Something about the document that a person has to change. The message says what."""


def esc(t):
    return _html.escape(str(t if t is not None else ""), quote=True)


def text_of(fragment):
    return re.sub(r"\s+", " ", _html.unescape(re.sub(r"<[^>]+>", "", fragment or ""))).strip()


def slug(t):
    s = re.sub(r"[^a-z0-9]+", "-", text_of(t).lower()).strip("-")
    return s[:48].strip("-") or "part"


def blank(v):
    if v is None:
        return True
    if isinstance(v, (list, tuple)):
        return not [x for x in v if str(x).strip()]
    return not str(v).strip()


def _words(v):
    if blank(v):
        return []
    if isinstance(v, (list, tuple)):
        return [str(x).strip() for x in v if str(x).strip()]
    return [w.strip() for w in str(v).split(",") if w.strip()]


def _year(date):
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", str(date or "")):
        raise DocumentError("A source date must be written YYYY-MM-DD, not %r." % (date,))
    return str(date)[:4]


def _icons():
    with open(ICONS, encoding="utf-8") as fh:
        raw = json.load(fh)
    return {n: ('<svg class="fa" viewBox="%s" aria-hidden="true" focusable="false">%s</svg>' % (g["vb"], g["svg"]))
            for n, g in raw.items() if not n.startswith("_")}


# ------------------------------------------------------------------------------------ the cover
def cover_html(cover, kind=None, year=None):
    c = cover or {}
    unknown = sorted(k for k in c if k not in COVER_FIELDS and not k.startswith("_"))
    if unknown:
        raise DocumentError("The cover has fields the Manual template does not know: %s" % ", ".join(unknown))
    status = str(c.get("status") or "").strip()
    if status and status not in STATUSES:
        raise DocumentError("Status must be Draft or Final, not %r." % status)
    out = ['<section id="cover">']
    if not blank(c.get("series")):
        out.append('  <div class="cover-eyebrow">%s</div>' % esc(c["series"]))
    if not blank(c.get("title")):
        title = esc(c["title"])
        for w in _words(c.get("highlight")):
            title = re.sub(r"(?<![\w>])(%s)(?!\w)" % re.escape(esc(w)), r"<em>\1</em>", title, count=1)
        out.append('  <h1 class="cover-title">%s</h1>' % title)
    if not blank(c.get("doctype")):
        out.append('  <div class="cover-vendor">%s</div>' % esc(c["doctype"]))
    if not blank(c.get("summary")):
        out.append('  <p class="cover-subtitle">%s</p>' % esc(c["summary"]))
    badges = _words(c.get("badges"))
    if badges:
        out.append('  <div class="cover-badges">%s</div>'
                   % "".join('<span class="cover-badge">%s</span>' % esc(b) for b in badges))
    meta = [(k, label) for k, label in META if not blank(c.get(k))]
    if meta:
        out.append('  <div class="cover-meta">')
        for k, label in meta:
            cls = " status-draft" if k == "status" and status == "Draft" else ""
            out.append('    <div class="cover-meta-item" data-field="%s"><span class="label">%s</span>'
                       '<span class="value%s">%s</span></div>' % (k, label, cls, esc(c.get(k))))
        out.append('  </div>')
    if kind:
        out.append('  <p class="cover-notice" style="margin:36px 0 0;max-width:700px;font-size:11.5px;line-height:1.5;'
                   'color:#8aa0c8">%s</p>' % notice.html(kind, year))
    out.append('</section>')
    return "\n".join(out)


def brand_html(cover):
    c = cover or {}
    out = []
    for k, cls in (("series", "brand-tag"), ("title", "brand-title"), ("doctype", "brand-sub")):
        if not blank(c.get(k)):
            out.append('    <div class="%s">%s</div>' % (cls, esc(c[k])))
    return "\n".join(out)


# ---------------------------------------------------------------------------------- the content
_H2 = re.compile(r"<h2\b([^>]*)>(.*?)</h2>", re.S | re.I)
# A chapter heading may name its own anchor (<h2 id="user-sign-offs">): a help link then opens it by a name that does
# not change when the chapter's title is reworded. Without one, the chapter takes ch-<its title>.
_OWN_ID = re.compile(r'\bid="([a-z][a-z0-9-]{0,63})"')
_H3 = re.compile(r"<h3\b[^>]*>(.*?)</h3>", re.S | re.I)

# What content may not carry: it could show a picture that is not a catalogued screen, run code or fetch anything.
_FORBIDDEN = (
    ("img", "A picture is placed with <figure data-shot=\"NAME\"></figure>; an <img> is not allowed."),
    ("svg", "Drawings are not allowed: every picture is a catalogued screen."),
    ("canvas", "Drawings are not allowed: every picture is a catalogued screen."),
    ("picture", "Use <figure data-shot=\"NAME\"></figure> for a picture."),
    ("video", "Video and sound are not part of a manual."),
    ("audio", "Video and sound are not part of a manual."),
    ("script", "The content may not run code; the template carries everything that runs."),
    ("iframe", "The content may not embed another page."),
    ("object", "The content may not embed another file."),
    ("embed", "The content may not embed another file."),
    ("link", "The content may not load a stylesheet or anything else; the template styles it."),
    ("style", "The content may not carry its own styles; the template styles it."),
    ("base", "The content may not change where its links point."),
    ("form", "A manual has no forms."),
    ("meta", "The content may not carry page settings."),
)


def check_content(content):
    content = content or ""
    for tag, why in _FORBIDDEN:
        if re.search(r"<\s*%s\b" % tag, content, re.I):
            raise DocumentError("The content has a <%s>. %s" % (tag, why))
    tags = " ".join(re.findall(r"<[a-zA-Z][^>]*>", content))
    if re.search(r"\son[a-z]+\s*=", tags, re.I):
        raise DocumentError("The content has an event handler (an on...= attribute). The content may not run code.")
    if re.search(r"url\s*\(", tags, re.I):
        raise DocumentError("The content has a url(...) in a style. The content may not load anything.")
    if re.search(r"\s(?:src|srcset|data|background|poster)\s*=", tags, re.I):
        raise DocumentError("The content has an attribute that loads a file. Pictures are placed with <figure data-shot>.")
    if re.search(r"href\s*=\s*[\"']?\s*(?:javascript|data|vbscript):", tags, re.I):
        raise DocumentError("The content has a link that runs code or carries a file.")
    if re.search(r"data-(?:demo|diagram)\s*=", content, re.I):
        raise DocumentError("The content has a demo or diagram figure; a guide carries no demo figures.")


def parse(content):
    """[{title, html_title, intro, lead, sections: [{title, html_title, body}]}], read from the headings alone."""
    content = content or ""
    check_content(content)
    if re.search(r"<h1\b", content, re.I):
        raise DocumentError("The content may not have an <h1>: the cover holds the title. Start each chapter with <h2>.")
    parts = _H2.split(content)
    if text_of(parts[0]):
        raise DocumentError("There is text before the first chapter heading: %r." % text_of(parts[0])[:80])
    chapters = []
    for i in range(1, len(parts), 3):
        own, h, body = _OWN_ID.search(parts[i] or ""), parts[i + 1], parts[i + 2]
        bits = _H3.split(body)
        intro, lead = bits[0], ""
        m = re.match(r'\s*<p class="lead">(.*?)</p>', intro, re.S)
        if m:
            lead, intro = m.group(1).strip(), intro[m.end():]
        sections = [{"title": text_of(bits[j]), "html_title": bits[j].strip(), "body": bits[j + 1]}
                    for j in range(1, len(bits), 2)]
        chapters.append({"title": text_of(h), "html_title": h.strip(), "lead": lead, "intro": intro, "sections": sections,
                         "own_id": own.group(1) if own else None})
    if not chapters:
        raise DocumentError("The content has no chapters. Each chapter starts with <h2>.")
    for ch in chapters:
        if not ch["title"]:
            raise DocumentError("A chapter heading is empty.")
        for s in ch["sections"]:
            if not s["title"]:
                raise DocumentError("A section heading in chapter %r is empty." % ch["title"])
    return chapters


def assign_ids(chapters):
    used = set(RESERVED)

    def take(base):
        n, out = 2, base
        while out in used:
            out = "%s-%d" % (base, n)
            n += 1
        used.add(out)
        return out
    for ch in chapters:
        own = ch.get("own_id")
        if own and own in used:
            raise DocumentError("Two chapters, or a chapter and the template, both name the anchor %r." % own)
        ch["id"] = take(own or ("ch-" + slug(ch["title"])))
        for s in ch["sections"]:
            # under a chapter that names its own anchor, a section's id starts with it: unique in the book without a
            # number, and unchanged when another chapter is added before it
            s["id"] = take((own + "--" if own else "s-") + slug(s["title"]))
    return chapters


# --------------------------------------------------------------------------------- the pictures
_FIG = re.compile(r'<figure\b([^>]*)\bdata-shot="([^"]+)"([^>]*)>(.*?)</figure>', re.S | re.I)


def _png_size(data):
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise DocumentError("A picture is a PNG file.")
    return struct.unpack(">II", data[16:24])


def _place_pictures(body, table, resolve):
    """Each <figure data-shot> becomes a picture that names its entry in the one table."""
    def one(m):
        name, inner = m.group(2), m.group(4)
        if name not in table:
            data, alt, caption = resolve(name)
            w, h = _png_size(data)
            table[name] = {"uri": "data:image/png;base64," + base64.b64encode(data).decode("ascii"),
                           "alt": alt, "caption": caption, "width": w, "height": h, "uses": 0}
        entry = table[name]
        entry["uses"] += 1
        cap = re.search(r"<figcaption>(.*?)</figcaption>", inner, re.S)
        caption = cap.group(1).strip() if cap else esc(entry["caption"])
        return ('<figure class="shot"><img data-pic="%s" alt="%s" width="%d" height="%d">%s</figure>'
                % (esc(name), esc(entry["alt"]), entry["width"], entry["height"],
                   ("<figcaption>%s</figcaption>" % caption) if caption else ""))
    return _FIG.sub(one, body)


def _wrap_tables(body):
    if 'class="table-wrap"' in body:
        return body
    return re.sub(r"(<table\b.*?</table>)", r'<div class="table-wrap">\1</div>', body, flags=re.S | re.I)


# ------------------------------------------------------------------------------ assembling it
def nav_html(chapters):
    out = ['    <div class="toc-section-label">Contents</div>']
    for n, ch in enumerate(chapters, 1):
        label = "%d. %s" % (n, esc(ch["title"]))
        if ch["sections"]:
            out.append('    <div class="chapter-row"><a href="#%s" class="chapter">%s</a>'
                       '<button type="button" class="chapter-chevron" data-toggle="%s" '
                       'aria-expanded="false" aria-label="Show the sections of chapter %d">{{ICON_DOWN}}</button></div>'
                       % (ch["id"], label, ch["id"], n))
            out.append('    <div class="subchapter-group collapsed" id="subgroup-%s">' % ch["id"])
            for s in ch["sections"]:
                out.append('      <a href="#%s" class="subchapter">%s</a>' % (s["id"], esc(s["title"])))
            out.append('    </div>')
        else:
            out.append('    <a href="#%s" class="chapter">%s</a>' % (ch["id"], label))
    return "\n".join(out)


def contents_html(chapters):
    """The print contents page (shown only in print; no page numbers are known without a PDF)."""
    rows = []
    for n, ch in enumerate(chapters, 1):
        rows.append('<li><div class="ct-row ct-chapter" data-target="%s"><span>%d. %s</span>'
                    '<span class="ct-dots"></span><span class="ct-page"></span></div></li>' % (ch["id"], n, esc(ch["title"])))
        for s in ch["sections"]:
            rows.append('<li><div class="ct-row ct-section" data-target="%s"><span>%s</span>'
                        '<span class="ct-dots"></span><span class="ct-page"></span></div></li>' % (s["id"], esc(s["title"])))
    return ('<section id="contents-page" class="print-only" aria-hidden="true">'
            '<div class="contents-sub">Contents</div><div class="contents-title">In this manual</div>'
            '<ol>%s</ol></section>' % "".join(rows))


def chapter_eyebrow(template):
    m = re.search(r'<meta\s+name="chapter-eyebrow"\s+content="([^"]*)"', template or "")
    return _html.unescape(m.group(1)) if m else None


def chapters_html(chapters, table, resolve, eyebrow=None):
    out = []
    for n, ch in enumerate(chapters, 1):
        head = ['<div class="chapter-header">',
                '<div class="chapter-number">%s</div>' % (esc(eyebrow) if eyebrow else "Chapter %d" % n),
                '<h2 class="chapter-title">%s</h2>' % ch["html_title"]]
        if ch["lead"]:
            head.append('<p class="chapter-intro">%s</p>' % ch["lead"])
        head.append('</div>')
        body = [_wrap_tables(_place_pictures(ch["intro"], table, resolve)).strip()]
        for s in ch["sections"]:
            body.append('<section class="sect" id="%s">\n<h3>%s</h3>\n%s\n</section>'
                        % (s["id"], s["html_title"], _wrap_tables(_place_pictures(s["body"], table, resolve)).strip()))
        out.append('<section class="chapter" id="%s">\n%s\n%s\n</section>'
                   % (ch["id"], "\n".join(head), "\n".join(b for b in body if b)))
    return "\n\n".join(out)


def pdf_filename(cover):
    base = re.sub(r"[^A-Za-z0-9]+", "-", str((cover or {}).get("title") or "manual")).strip("-")[:80]
    ver = re.sub(r"[^A-Za-z0-9.]+", "-", str((cover or {}).get("version") or "")).strip("-")
    return "%s%s.pdf" % (base or "manual", ("_" + ver) if ver else "")


def strip_guidance(shell):
    return re.sub(r"<!--\s*TEMPLATE-GUIDANCE.*?-->\s*", "", shell, flags=re.S)


def _page(cover, chapters, main, table, pdf_name, ident, template, date, kind):
    shell = strip_guidance(template)
    c = cover or {}
    icons = _icons()
    title = str(c.get("title") or "").strip() or "Manual"
    description = str(c.get("summary") or "").strip() or title
    foot = []
    if str(ident or "").strip():
        foot.append(esc(ident))
    if not blank(c.get("title")):
        foot.append(esc(c["title"]))
    for k in ("version", "date", "status"):
        if not blank(c.get(k)):
            foot.append(("Version " if k == "version" else "") + esc(c[k]))
    foot.append(notice.html(kind, _year(date)))
    pictures = {name: e["uri"] for name, e in table.items()}
    with open(LOGO, "rb") as fh:
        logo = base64.b64encode(fh.read()).decode("ascii")
    subs = {
        "{{TITLE}}": esc(title), "{{DESCRIPTION}}": esc(description), "{{BRAND}}": brand_html(c),
        "{{NAV}}": nav_html(chapters), "{{COVER}}": cover_html(c, kind=kind, year=_year(date)),
        "{{CONTENTS}}": contents_html(chapters), "{{MAIN}}": main, "{{FOOT}}": " &middot; ".join(foot),
        "{{PICTURES}}": json.dumps(pictures).replace("</", "<\\/"), "{{PDF}}": "",
        "{{PDF_NAME}}": esc(pdf_name), "{{PDF_CTA_HIDDEN}}": " hidden", "{{LOGO_BASE64}}": logo,
        "{{ICON_SEARCH}}": icons["magnifying-glass"], "{{ICON_XMARK}}": icons["xmark"],
        "{{ICON_UP}}": icons["chevron-up"], "{{ICON_DOWN}}": icons["chevron-down"],
        "{{ICON_PDF}}": icons["file-pdf"], "{{ICON_BARS}}": icons["bars"],
        "{{IDENT}}": esc(ident), "{{YEAR}}": _year(date),
    }
    for k in COVER_FIELDS:
        v = c.get(k)
        subs["{{FIELD_%s}}" % k.upper()] = esc(", ".join(_words(v)) if isinstance(v, (list, tuple)) else (v or ""))
    order = ["{{NAV}}", "{{MAIN}}", "{{COVER}}", "{{CONTENTS}}", "{{BRAND}}", "{{FOOT}}"]
    page = shell
    for key in order + [k for k in subs if k not in order and k not in ("{{PICTURES}}", "{{PDF}}")]:
        page = page.replace(key, subs[key])
    page = page.replace("{{PICTURES}}", subs["{{PICTURES}}"], 1).replace("{{PDF}}", subs["{{PDF}}"], 1)
    left = sorted(set(re.findall(r"\{\{[A-Z_]+\}\}", page)))
    if left:
        raise DocumentError("The template has placeholders the builder does not fill: %s" % ", ".join(left))
    return page


def build(cover, content, ident, template, date, resolve=None, kind=notice.KIND_CC_BY):
    """{html, pdf_name, chapters} for one manual. Raises DocumentError with a sentence a person can act on."""
    def none(name):
        raise DocumentError("There is no picture called %r." % name)
    resolve = resolve or none
    table = {}
    chapters = assign_ids(parse(content))
    main = chapters_html(chapters, table, resolve, chapter_eyebrow(template))
    name = pdf_filename(cover)
    page = _page(cover, chapters, main, table, name, ident, template, date, kind)
    return {"html": page, "pdf_name": name,
            "chapters": [{"id": c["id"], "title": c["title"],
                          "sections": [{"id": s["id"], "title": s["title"]} for s in c["sections"]]} for c in chapters]}
