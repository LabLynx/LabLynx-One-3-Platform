# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Platform's guides build as Manual-format volumes: every guide is in, and each file passes the layout's own rules."""
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MANUAL = os.path.join(ROOT, "docs", "build", "manual")
sys.path.insert(0, MANUAL)
import build_guides as B  # noqa: E402
import manual_layout as L  # noqa: E402
import notice  # noqa: E402


@pytest.fixture(scope="module")
def built():
    return B.build_all()


def _sources():
    out = [n for n in os.listdir(os.path.join(ROOT, "docs")) if n.endswith(".md")]
    rn = os.path.join(ROOT, "docs", "release-notes")
    return out, [n for n in os.listdir(rn) if n.endswith(".md")]


def test_every_guide_is_in_the_build(built):
    files, volumes = built
    top, notes = _sources()
    for n in top:
        assert n[:-3] + ".html" in files, n
    for n in notes:
        assert "release-notes-%s.html" % n[:-3] in files, n
    assert "index.html" in files and len(volumes) == len(top) + len(notes)
    for v in volumes:
        assert v["file"] in files and v["file"] in files["index.html"]


def test_an_unregistered_guide_is_refused(monkeypatch, tmp_path):
    (tmp_path / "new-guide.md").write_text("# New\n\n## One\n\ntext\n")
    monkeypatch.setattr(B, "DOCS", str(tmp_path))
    with pytest.raises(L.DocumentError):
        B.build_all()


def test_each_volume_has_the_cover_the_manual_format_asks_for(built):
    files, volumes = built
    for v in volumes:
        page = files[v["file"]]
        for field in ("version", "date", "status", "audience"):
            assert 'data-field="%s"' % field in page, (v["file"], field)
        assert v["status"] in ("Draft", "Final") and re.match(r"^\d{4}-\d{2}-\d{2}$", v["date"])
        assert 'id="cover"' in page and 'id="sidebar"' in page and "bannerSearch" in page and "sidebarSearch" in page
        assert v["chapters"] >= 1


def test_the_documentation_license_is_on_every_cover_and_foot(built):
    files, _ = built
    for name, page in files.items():
        assert notice.CC_BY_STATEMENT in re.sub(r"&amp;", "&", page.replace("&#x27;", "'")), name
        assert "Copyright &copy; 2026 LabLynx, Inc." in page, name
        assert "Confidential" not in page, name
    assert page.count("data-notice=\"cc-by\"") >= 1


def test_output_passes_the_templates_own_checks(built):
    files, _ = built
    for name, page in files.items():
        assert not re.findall(r"\{\{[A-Z_]+\}\}", page), name                       # no placeholder left unfilled
        assert "TEMPLATE-GUIDANCE" not in page, name
        assert all(re.match(r'<link rel="icon" href="data:', x) for x in re.findall(r"<link\b[^>]*>", page, re.I)), name
        assert not re.search(r"<script[^>]+\ssrc=", page, re.I), name
        assert not re.search(r"""(?:src|href)\s*=\s*["']?(?:https?:)?//""", page, re.I) or name == "index.html" or \
            not re.search(r"""(?:src)\s*=\s*["']?(?:https?:)?//""", page, re.I), name
        assert not re.search(r"@import|url\(\s*[\"']?https?:", page), name
        ids = re.findall(r'\sid="([^"]+)"', page)
        assert len(ids) == len(set(ids)), (name, sorted({i for i in ids if ids.count(i) > 1}))
        for target in re.findall(r'href="#([^"]+)"', page):
            assert target in ids, (name, target)
        assert name == "index.html" or re.findall(r'class="chapter"', page)


def test_every_markdown_heading_reaches_its_volume(built):
    files, _ = built
    for n in _sources()[0]:
        if n not in B.VOLUMES:
            continue
        page = open(os.path.join(ROOT, "docs", n), encoding="utf-8").read()
        out = files[n[:-3] + ".html"]
        for h in re.findall(r"^#{2,3} (.+)$", re.sub(r"```.*?```", "", page, flags=re.S | re.M), re.M):
            plain = re.sub(r"[`*]", "", h)
            assert re.sub(r"\s+", " ", plain.replace("&", "&amp;")) in re.sub(r"<[^>]+>", "", out).replace("\n", " ") or plain in out, (n, h)


def test_the_build_is_repeatable_and_names_no_other_product(built):
    files, _ = built
    again, _ = B.build_all()
    assert files == again
    for name, page in files.items():
        assert ("Note" + "book") not in page and "Font Awesome" not in page, name


def test_markdown_pieces_convert():
    links = {"admin-guide.md": "admin-guide.html"}
    assert B.inline("**bold `a*b` end** and `admin-guide.md`", links) == \
        '<strong>bold <code>a*b</code> end</strong> and <a href="admin-guide.html"><code>admin-guide.md</code></a>'
    h = B.blocks(["1. one", "   ```", "   code <x>", "   ```", "2. two", "", "| a | b |", "|---|---|", "| 1 | `x|y` |"], {})
    assert "<ol>" in h and "<pre><code>code &lt;x&gt;</code></pre>" in h and "<td><code>x|y</code></td>" in h


def test_the_template_pin_is_enforced(monkeypatch, tmp_path):
    (tmp_path / "manual.json").write_text('{"file": "t.html", "sha256": "0"}')
    (tmp_path / "t.html").write_text("x")
    monkeypatch.setattr(B, "HERE", str(tmp_path))
    with pytest.raises(L.DocumentError):
        B.load_template()


def test_the_layout_refuses_what_it_should():
    tpl = B.load_template()
    cover = {"title": "T", "version": "1", "date": "2026-12-03", "status": "Draft", "audience": "a"}
    for bad in ("<h2>A</h2><script>x</script>", "<h2>A</h2><img src=x>", "text<h2>A</h2>", "<h1>A</h1>"):
        with pytest.raises(L.DocumentError):
            L.build(cover, bad, ident="x", template=tpl, date="2026-12-03", kind=notice.KIND_CC_BY)


def test_the_layout_files_carry_the_agpl_header():
    for n in ("manual_layout.py", "notice.py", "build_guides.py", "manual-v7.html"):
        head = open(os.path.join(MANUAL, n), encoding="utf-8").read(400)
        assert "SPDX-License-Identifier: AGPL-3.0-only" in head and "Copyright (c) 2026 LabLynx, Inc." in head, n
    assert "manual layout" in open(os.path.join(ROOT, "NOTICE"), encoding="utf-8").read()
