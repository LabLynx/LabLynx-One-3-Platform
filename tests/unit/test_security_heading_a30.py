# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Work list D.5211 and D.5213, #110 A30 (R17, R21): the Security screen's heading for the two inventory settings reads 'LabLynx OAP
API', and neither the Admin program's screen text nor the admin guide calls LabLynx OAP's API a compatibility API or a
mirror. Code names, API paths and comments are not screen text and are not counted. A planted 'Compatibility API'
heading on the Security screen and a planted 'mirror' sentence in the guide each fail the search."""
import os
import re

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = os.path.join(HERE, "admin", "js")
DOCS = os.path.join(HERE, "docs")
GUIDE = os.path.join(DOCS, "admin-guide.md")
WORDS = re.compile(r"compatibility api|\bmirror(ed|s)?\b|compatible with", re.I)


def _screen_text(src):
    """The string literals of a screen script, comments left out."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = "\n".join(line for line in src.splitlines() if not line.strip().startswith("//"))
    return re.findall(r"'((?:[^'\\]|\\.)*)'|`((?:[^`\\]|\\.)*)`", src)


def screen_findings(sources):
    out = []
    for name, src in sources.items():
        for parts in _screen_text(src):
            text = "".join(parts)
            if WORDS.search(text):
                out.append((name, text))
    return out


def guide_findings(text):
    return [line for line in text.splitlines() if WORDS.search(line)]


def _manuals():
    """Every manual in docs/ (D.5213: the glossary and the application guide are manuals too, not only the admin guide)."""
    return {f: open(os.path.join(DOCS, f), encoding="utf-8").read() for f in sorted(os.listdir(DOCS)) if f.endswith(".md")}


def _sources():
    return {f: open(os.path.join(JS, f), encoding="utf-8").read() for f in os.listdir(JS) if f.endswith(".js")}


def test_the_security_heading_reads_lablynx_oap_api():
    src = _sources()["settings.js"]
    assert "['LabLynx OAP API', [" in src
    assert "{ name: 'inventory_require_edit_rights'" in src.split("['LabLynx OAP API', [")[1].split("]],")[0]


def test_no_screen_text_and_no_guide_sentence_calls_the_api_a_compatibility_api_or_a_mirror():
    assert screen_findings(_sources()) == []
    assert guide_findings(open(GUIDE, encoding="utf-8").read()) == []


def test_no_manual_in_docs_calls_the_api_a_compatibility_api_or_says_it_is_compatible():
    manuals = _manuals()
    assert {"admin-guide.md", "glossary.md", "application-guide.md"} <= set(manuals)
    found = [(name, line) for name, text in manuals.items() for line in guide_findings(text)]
    assert found == []


def test_planted_a_compatibility_api_entry_in_the_glossary_fails():
    text = _manuals()["glossary.md"] + "\n**Compatibility API.** LabLynx.One is compatible with ELN data sources.\n"
    assert guide_findings(text)


def test_planted_a_compatibility_api_heading_on_security_fails():
    planted = _sources()
    planted["settings.js"] = planted["settings.js"].replace("['LabLynx OAP API', [", "['Compatibility API', [")
    assert screen_findings(planted)


def test_planted_a_mirror_sentence_in_the_guide_fails():
    text = open(GUIDE, encoding="utf-8").read() + "\nThe API mirrors another product's API.\n"
    assert guide_findings(text)
