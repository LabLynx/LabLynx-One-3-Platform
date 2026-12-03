#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Build the Platform's guides as Manual-format volumes, offline, from the Markdown in docs/.

    python3 docs/build/manual/build_guides.py                 build into dist/guides/
    python3 docs/build/manual/build_guides.py --out DIR       build into DIR
    python3 docs/build/manual/build_guides.py --check         build in memory; write nothing

The Markdown stays the source: edit docs/*.md and docs/release-notes/*.md, then build again. Each file becomes one
self-contained HTML volume (cover with version, date, status and audience, contents on the left, search, every
"##" heading a chapter, every "###" heading a section), laid out by manual_layout.py in the pinned template. An index.html
lists the volumes. The cover and foot carry the documentation license, CC BY 4.0. Dates come from release.json and the
version from oap/__init__.py, never the clock. Uses no network and no browser.

THE BUILD REFUSES (exit 2) when a Markdown file in docs/ is not registered below, so no guide is left out; when the
template differs from the one pinned in manual.json; and when manual_layout refuses a document.
"""
import argparse
import hashlib
import html
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import manual_layout  # noqa: E402
import notice  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
DOCS = os.path.join(REPO, "docs")
DEFAULT_OUT = os.path.join(REPO, "dist", "guides")

SERIES = "LabLynx OAP"
# file (under docs/) -> cover facts. "intro" names the chapter that holds any text before the first "##" heading.
VOLUMES = {
    "install-guide.md": {"doctype": "Install Guide", "audience": "Server administrators installing the Platform",
                         "summary": "Install the Platform, set it up, keep its records and open LabLynx OAP Admin.",
                         "intro": "About this guide"},
    "admin-guide.md": {"doctype": "Admin Guide", "audience": "Site administrators",
                       "summary": "Run an installation from LabLynx OAP Admin: sign-in rules, people, providers, storage and jobs.",
                       "intro": "About this guide"},
    "application-guide.md": {"doctype": "Application Guide", "audience": "Application builders and site administrators",
                             "summary": "Build, seal and run applications on the Platform.",
                             "intro": "About this guide"},
    "host-guide.md": {"doctype": "Host Guide", "audience": "Server administrators and application builders",
                      "summary": "How LabLynx OAP Host runs applications.", "intro": "About this guide"},
    "glossary.md": {"doctype": "Glossary", "audience": "Everyone",
                    "summary": "The terms the Platform's guides use.", "intro": "Terms"},
    "outside-connections.md": {"doctype": "Outside Connections", "audience": "Server administrators and security reviewers",
                               "summary": "Every outside connection the Platform makes and the rule it meets.",
                               "intro": "Connections"},
}
RELEASE_NOTES_DIR = "release-notes"
RELEASE_NOTES = {"doctype": "Release Notes", "audience": "Everyone who installs or upgrades the Platform",
                 "intro": "About this release"}
GUIDE_FILE = re.compile(r"`((?:[a-z0-9-]+)\.md)`")


# ------------------------------------------------------------------------------- Markdown to HTML
def esc(t):
    return html.escape(t, quote=False)


def gh_slug(t):
    s = re.sub(r"[^a-z0-9]+", "-", re.sub(r"<[^>]+>", "", t).lower()).strip("-")
    s = s[:60].strip("-") or "part"
    return s if s[0].isalpha() else "n-" + s


def inline(text, links):
    """Code spans, **bold**, *italic*; everything else is text. A `file.md` naming a guide becomes a link to it."""
    spans = []

    def keep(m):
        code = m.group(1)
        piece = "<code>%s</code>" % esc(code)
        if code in links:
            piece = '<a href="%s">%s</a>' % (links[code], piece)
        spans.append(piece)
        return "\x00%d\x00" % (len(spans) - 1)
    text = _emph(re.sub(r"`([^`]+)`", keep, text))
    return re.sub(r"\x00(\d+)\x00", lambda m: spans[int(m.group(1))], text)


def _emph(t):
    t = esc(t)
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"<em>\1</em>", t)
    return t


_LI = re.compile(r"^(\s*)([-*]|\d+\.)\s+(.*)$")
_FENCE = re.compile(r"^\s*```")


def _table_cells(line):
    line = line.strip().strip("|")
    cells, cur, tick = [], "", False
    for i, ch in enumerate(line):
        if ch == "`":
            tick = not tick
        if ch == "|" and not tick and not cur.endswith("\\"):
            cells.append(cur.strip())
            cur = ""
        else:
            cur += ch
    cells.append(cur.strip())
    return [c.replace("\\|", "|") for c in cells]


def blocks(lines, links, level=0):
    """HTML for a list of Markdown lines. Headings are left as <h2>/<h3>/<h4> for the layout to read."""
    out, i, n = [], 0, len(lines)
    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
        elif re.match(r"^\s*<!--.*-->\s*$", line):
            i += 1
        elif _FENCE.match(line):
            indent = len(line) - len(line.lstrip())
            body, i = [], i + 1
            while i < n and not _FENCE.match(lines[i]):
                body.append(lines[i][indent:] if lines[i][:indent].strip() == "" else lines[i])
                i += 1
            i += 1
            out.append("<pre><code>%s</code></pre>" % esc("\n".join(body)))
        elif re.match(r"^#{1,6}\s", line):
            m = re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", line)
            out.append("<h%d>%s</h%d>" % (len(m.group(1)), inline(m.group(2), links), len(m.group(1))))
            i += 1
        elif re.match(r"^(-{3,}|\*{3,})\s*$", line):
            out.append("<hr>")
            i += 1
        elif line.lstrip().startswith("|") and i + 1 < n and re.match(r"^\s*\|?[\s:|-]+\|?\s*$", lines[i + 1]) and "-" in lines[i + 1]:
            head, i = _table_cells(line), i + 2
            rows = []
            while i < n and lines[i].lstrip().startswith("|"):
                rows.append(_table_cells(lines[i]))
                i += 1
            t = ["<table><thead><tr>%s</tr></thead><tbody>" % "".join("<th>%s</th>" % inline(c, links) for c in head)]
            for r in rows:
                t.append("<tr>%s</tr>" % "".join("<td>%s</td>" % inline(c, links) for c in r))
            out.append("".join(t) + "</tbody></table>")
        elif line.startswith(">"):
            q = []
            while i < n and lines[i].startswith(">"):
                q.append(re.sub(r"^>\s?", "", lines[i]))
                i += 1
            out.append("<blockquote>%s</blockquote>" % blocks(q, links))
        elif _LI.match(line):
            m = _LI.match(line)
            base = len(m.group(1))
            ordered = m.group(2)[0].isdigit()
            items = []
            while i < n:
                m = _LI.match(lines[i])
                if not m or len(m.group(1)) != base:
                    break
                width = len(m.group(1)) + len(m.group(2)) + 1
                item = [m.group(3)]
                i += 1
                while i < n:
                    nxt = lines[i]
                    if not nxt.strip():
                        j = i
                        while j < n and not lines[j].strip():
                            j += 1
                        if j < n and (len(lines[j]) - len(lines[j].lstrip())) > base and not _LI.match(lines[j]) or \
                                (j < n and _LI.match(lines[j]) and len(_LI.match(lines[j]).group(1)) > base):
                            item.extend([""] * (j - i))
                            i = j
                            continue
                        break
                    ind = len(nxt) - len(nxt.lstrip())
                    if _LI.match(nxt) and ind <= base:
                        break
                    if re.match(r"^#{1,6}\s", nxt) or (ind <= base and (_FENCE.match(nxt) or nxt.lstrip().startswith("|"))):
                        break
                    item.append(nxt[min(width, ind):] if ind else nxt)
                    i += 1
                items.append(item)
            tag = "ol" if ordered else "ul"
            lis = []
            for item in items:
                inner = blocks(item, links)
                if inner.startswith("<p>") and inner.count("<p>") == 1 and inner.endswith("</p>"):
                    inner = inner[3:-4]
                lis.append("<li>%s</li>" % inner)
            out.append("<%s>%s</%s>" % (tag, "".join(lis), tag))
        else:
            para = [line.strip()]
            i += 1
            while i < n and lines[i].strip() and not (_FENCE.match(lines[i]) or re.match(r"^#{1,6}\s", lines[i])
                                                       or _LI.match(lines[i]) or lines[i].startswith(">")
                                                       or lines[i].lstrip().startswith("|")):
                para.append(lines[i].strip())
                i += 1
            out.append("<p>%s</p>" % inline(" ".join(para), links))
    return "\n".join(out)


def to_html(md, intro_title, links):
    """(title, content) where the content is the fragment manual_layout reads: <h2> chapters, <h3> sections."""
    lines = md.replace("\r\n", "\n").split("\n")
    while lines and (not lines[0].strip() or lines[0].startswith("<!--")):
        lines.pop(0)
    title = ""
    if lines and lines[0].startswith("# "):
        title = lines.pop(0)[2:].strip()
    body = blocks(lines, links)
    # the licence line (and the rule above it) is dropped: the cover and foot carry the license
    body = re.sub(r"(?:<hr>\s*)?<p>Copyright \u00a9 \d{4} LabLynx, Inc\. Licensed under[^<]*</p>", "", body)
    body = re.sub(r"\s*<hr>\s*$", "", body)
    first = re.search(r"<h2>", body)
    pre = body[:first.start()] if first else body
    if re.sub(r"\s+", "", re.sub(r"<[^>]+>", "", pre)) or "<table" in pre or "<pre" in pre:
        body = "<h2>%s</h2>\n%s" % (esc(intro_title), pre.strip()) + ("\n" + body[first.start():] if first else "")
    elif first:
        body = body[first.start():]
    # a chapter names its own anchor, the Markdown heading's own slug, so a link by name keeps working
    seen = set()

    def own(m):
        base = gh_slug(m.group(1))
        s, k = base, 2
        while s in seen or s in manual_layout.RESERVED:
            s, k = "%s-%d" % (base, k), k + 1
        seen.add(s)
        return '<h2 id="%s">%s</h2>' % (s, m.group(1))
    body = re.sub(r"<h2>(.*?)</h2>", own, body, flags=re.S)
    return title, body


# --------------------------------------------------------------------------------------- the set
def platform_version():
    with open(os.path.join(REPO, "oap", "__init__.py"), encoding="utf-8") as fh:
        return re.search(r'__version__\s*=\s*"([^"]+)"', fh.read()).group(1)


def load_template():
    with open(os.path.join(HERE, "manual.json"), encoding="utf-8") as fh:
        pin = json.load(fh)
    with open(os.path.join(HERE, pin["file"]), encoding="utf-8") as fh:
        text = fh.read()
    if hashlib.sha256(text.encode("utf-8")).hexdigest() != pin["sha256"]:
        raise manual_layout.DocumentError("The template %s differs from the SHA-256 recorded in manual.json." % pin["file"])
    return text


def sources():
    """[(source path under docs/, output file name, facts)], and the unregistered Markdown files."""
    found, missing = [], []
    for name in sorted(os.listdir(DOCS)):
        if name.endswith(".md"):
            if name in VOLUMES:
                found.append((name, name[:-3] + ".html", VOLUMES[name]))
            else:
                missing.append(name)
    rn = os.path.join(DOCS, RELEASE_NOTES_DIR)
    if os.path.isdir(rn):
        for name in sorted(os.listdir(rn)):
            if name.endswith(".md"):
                v = name[:-3]
                found.append((RELEASE_NOTES_DIR + "/" + name, "release-notes-%s.html" % v, dict(RELEASE_NOTES, version=v)))
    return found, missing


def build_all():
    """{file name: html}, plus the list of volumes: [{file, title, doctype, summary, audience, status, version}]."""
    found, missing = sources()
    if missing:
        raise manual_layout.DocumentError("These Markdown files in docs/ are not registered as guides in build_guides.py: %s"
                                          % ", ".join(missing))
    template = load_template()
    with open(os.path.join(HERE, "release.json"), encoding="utf-8") as fh:
        rel = json.load(fh)
    version = platform_version()
    links = {src: out for src, out, _ in found}
    links.update({os.path.basename(src): out for src, out, _ in found if "/" not in src})
    files, volumes = {}, []
    for src, out, facts in found:
        with open(os.path.join(DOCS, src), encoding="utf-8") as fh:
            md = fh.read()
        title, content = to_html(md, facts["intro"], {k: v for k, v in links.items() if "/" not in k})
        status = rel["status"]
        if "release-notes" in src:
            m = re.search(r"\*\*Status:\s*(DRAFT|FINAL)", md, re.I)
            status = "Draft" if (not m or m.group(1).upper() == "DRAFT") else "Final"
        cover = {"series": SERIES, "title": title or facts["doctype"], "doctype": facts["doctype"],
                 "summary": facts.get("summary") or "Release notes for version %s." % facts.get("version"),
                 "version": facts.get("version") or version, "date": rel["date"], "author": notice.COMPANY,
                 "status": status, "audience": facts["audience"]}
        res = manual_layout.build(cover, content, ident="LabLynx OAP %s" % facts["doctype"], template=template,
                                  date=rel["date"], kind=notice.KIND_CC_BY)
        files[out] = res["html"]
        volumes.append(dict(cover, file=out, chapters=len(res["chapters"])))
    files["index.html"] = index_html(volumes, rel["date"])
    return files, volumes


def index_html(volumes, date):
    rows = "".join('<li><a href="%s"><strong>%s</strong></a> <span>%s. Version %s, %s.</span></li>'
                   % (v["file"], html.escape(v["title"]), html.escape(v["summary"]), html.escape(v["version"]),
                      html.escape(v["status"])) for v in volumes)
    return ('<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>LabLynx OAP guides</title><style>body{font-family:system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 16px;'
            'line-height:1.6;color:#1e2330}li{margin:10px 0}span{color:#6b7280}a{color:#1F3864}</style></head><body>'
            '<h1>LabLynx OAP guides</h1><ul>%s</ul><p><small>%s</small></p></body></html>\n'
            % (rows, notice.html(notice.KIND_CC_BY, notice.year_of(date))))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--check", action="store_true", help="build in memory and write nothing")
    a = ap.parse_args()
    try:
        files, volumes = build_all()
    except manual_layout.DocumentError as e:
        print("The guides were not built: %s" % e, file=sys.stderr)
        return 2
    if not a.check:
        os.makedirs(a.out, exist_ok=True)
        for name, text in files.items():
            with open(os.path.join(a.out, name), "w", encoding="utf-8") as fh:
                fh.write(text)
    print("%d volumes%s" % (len(volumes), "" if a.check else " written to %s" % a.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
