# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""TeX in a record's main text, drawn as math in the record PDF, as 2.x draws it.

A record's main text may hold TeX between the delimiters New's view mode reads: $...$ and \\(...\\) inline,
$$...$$ and \\[...\\] as a block, and a bare \\begin{env}...\\end{env} as a block; \\$ is a dollar sign. In the PDF each
expression is drawn as math, as 2.x's PDF draws it: MathJax 3.2.2 (the release 2.x and New use) turns it into
SVG under Node.js (mathjax/tex2svg.js), and the PDF writer draws that SVG once as a Form XObject and places it.

    paras = paragraphs(html)                 # None when the text holds no TeX
    svgs = render([formulas(paras), ...])    # one Node.js run for every record of an export
    box = MathBox(svg, size)                 # its width, height and depth in points

WHAT IT NEEDS. Node.js (OAP_NODE names it, else `node` on PATH) and the MathJax files in mathjax/mathjax-3.2.2, each
checked against mathjax/vendor.json before Node.js is started. Without either, or when Node.js fails, an expression
prints as the text it was typed as (the export never fails for it) and one warning is logged.
"""
import hashlib
import html as _html
import json
import logging
import os
import re
import shutil
import subprocess
import threading

from . import svg as _svg

HERE = os.path.dirname(os.path.abspath(__file__))
MJ_DIR = os.path.join(HERE, "mathjax")
SCRIPT = os.path.join(MJ_DIR, "tex2svg.js")
VENDOR = os.path.join(MJ_DIR, "vendor.json")
TIMEOUT = 60
EM_PX, EX_PX = 16.0, 8.0          # what tex2svg.js lays out with (CSS pixels): 1 em is the text's size in points
_log = logging.getLogger("oap.pdf.math")

_START = re.compile(r"\\\$|\$\$|\$|\\\(|\\\[|\\begin\{([^{}]*)\}")
_CLOSE = {"$$": "$$", "$": "$", "\\(": "\\)", "\\[": "\\]"}
_DISPLAY = ("$$", "\\[")


def _end(text, pos, close):
    """Where the expression that started before pos ends (just past its close), or None. Braces must balance and an
    escaped character never closes it, as MathJax reads it."""
    pat = re.compile(re.escape(close) + r"|\\.|[{}]", re.S)
    braces = 0
    for m in pat.finditer(text, pos):
        tok = m.group(0)
        if tok == "{":
            braces += 1
        elif tok == "}":
            braces = max(0, braces - 1)
        elif tok == close and braces == 0:
            return m.end()
    return None


def find(text):
    """The text as runs: ("text", s) and ("math", tex, display, source), source being what was typed."""
    runs, buf, i = [], [], 0
    while True:
        m = _START.search(text, i)
        if not m:
            buf.append(text[i:])
            break
        buf.append(text[i:m.start()])
        tok = m.group(0)
        if tok == "\\$":
            buf.append("$")
            i = m.end()
            continue
        if tok.startswith("\\begin"):
            end = _end(text, m.end(), "\\end{%s}" % m.group(1))
            tex, display = (text[m.start():end] if end else None), True
        else:
            end = _end(text, m.end(), _CLOSE[tok])
            tex, display = (text[m.end():end - len(_CLOSE[tok])] if end else None), tok in _DISPLAY
        if end is None or not tex.strip():
            buf.append(tok)
            i = m.end()
            continue
        if "".join(buf):
            runs.append(("text", "".join(buf)))
        buf = []
        runs.append(("math", tex, display, text[m.start():end]))
        i = end
    if "".join(buf):
        runs.append(("text", "".join(buf)))
    return runs


def paragraphs(body):
    """The main text (HTML) as paragraphs of runs, or None when it holds no TeX. A paragraph is a block of the HTML
    (p, div, li, a heading, a table row); a <br> inside one is a line break ("\\n" in a text run), as MathJax reads it."""
    if not body or not _START.search(body):
        return None
    t = re.sub(r"<br\b[^>]*>", "\n", body, flags=re.I)
    t = re.sub(r"<(/p|/div|/li|/h\d|/tr)\b[^>]*>", "\x00", t, flags=re.I)
    t = _html.unescape(re.sub(r"<[^>]+>", " ", t)).replace("\xa0", " ")
    t = re.sub(r"[ \t]+", " ", t)
    paras = []
    for block in t.split("\x00"):
        block = "\n".join(ln.strip() for ln in block.strip().split("\n")).strip()
        if block:
            paras.append(find(block))
    if not any(r[0] == "math" for p in paras for r in p):
        return None
    return paras


def formulas(paras):
    return [{"tex": r[1], "display": r[2]} for p in (paras or []) for r in p if r[0] == "math"]


# ---------------------------------------------------------------------------------------------------- running MathJax

_checked = {}
_lock = threading.Lock()
_cache = {}
_CACHE_MAX = 256


def vendored_ok():
    """True when every MathJax file is the one vendor.json pins (checked once per process)."""
    with _lock:
        if "ok" not in _checked:
            try:
                pins = json.load(open(VENDOR, encoding="utf-8"))
                base = os.path.join(MJ_DIR, "mathjax-%s" % pins["version"])
                bad = [rel for rel, want in pins["files"].items()
                       if hashlib.sha256(open(os.path.join(base, rel), "rb").read()).hexdigest() != want]
                _checked["ok"] = not bad
                if bad:
                    _log.warning("MathJax files differ from mathjax/vendor.json: %s; math prints as text", ", ".join(bad))
            except (OSError, ValueError, KeyError) as exc:
                _checked["ok"] = False
                _log.warning("MathJax files cannot be checked (%s); math prints as text", type(exc).__name__)
        return _checked["ok"]


def node_path():
    return os.environ.get("OAP_NODE") or shutil.which("node")


def render(groups, width_px):
    """SVG text (or None) for every formula of every group: [[{"tex", "display"}, ...], ...] -> [[svg|None, ...], ...].
    A group is one record (equation numbers start at 1 in each). One Node.js run for every group not cached."""
    out = [None] * len(groups)
    todo = []
    for n, g in enumerate(groups):
        key = (round(width_px), json.dumps(g, sort_keys=True))
        if not g:
            out[n] = []
        elif key in _cache:
            out[n] = _cache[key]
        else:
            todo.append((n, key, g))
    if not todo:
        return out
    got = _ask_node([g for _n, _k, g in todo], width_px)
    for (n, key, g), svgs in zip(todo, got or [[None] * len(g) for _n, _k, g in todo]):
        out[n] = list(svgs) if svgs and len(svgs) == len(g) else [None] * len(g)
        if got is not None:
            if len(_cache) >= _CACHE_MAX:
                _cache.pop(next(iter(_cache)))
            _cache[key] = out[n]
    return out


def _ask_node(groups, width_px):
    node = node_path()
    if not node:
        _log.warning("Node.js is not installed (OAP_NODE or node on PATH); math in a PDF prints as text")
        return None
    if not vendored_ok():
        return None
    try:
        r = subprocess.run([node, SCRIPT], input=json.dumps({"records": groups, "width": width_px}).encode("utf-8"),
                           capture_output=True, timeout=TIMEOUT, cwd=MJ_DIR,
                           env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "NODE_ENV": "production"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        _log.warning("MathJax under Node.js did not answer (%s); math prints as text", type(exc).__name__)
        return None
    if r.returncode != 0:
        _log.warning("MathJax under Node.js failed (exit %d); math prints as text", r.returncode)
        return None
    try:
        ans = json.loads(r.stdout.decode("utf-8"))
        recs = ans["records"]
    except (ValueError, KeyError, UnicodeDecodeError):
        _log.warning("MathJax under Node.js answered something unreadable; math prints as text")
        return None
    return recs if len(recs) == len(groups) else None


# ---------------------------------------------------------------------------------------------------- one formula

_EX = re.compile(r"^\s*([-+]?\d*\.?\d+)ex\s*$")


def _ex(v):
    m = _EX.match(v or "")
    return float(m.group(1)) if m else None


class MathBox:
    """One drawn formula: the parsed SVG and its size in points for text of `size` points. h is the whole height,
    depth how far it reaches below the text's baseline. A block formula numbered by MathJax (an AMS environment) is
    laid out across the whole line, width_px wide, as MathJax lays it out in a page."""

    def __init__(self, svg_text, size, width_px):
        root = _svg.ET.fromstring(svg_text.encode("utf-8"))
        style = _svg._declarations(root.get("style"))
        h_ex = _ex(root.get("height")) or 0.0
        depth_ex = -(_ex(style.get("vertical-align")) or 0.0)
        if root.get("width") == "100%":
            w_px = max(float(width_px), (_ex(style.get("min-width")) or 0.0) * EX_PX)
        else:
            w_px = (_ex(root.get("width")) or 0.0) * EX_PX
        h_px = h_ex * EX_PX
        if w_px <= 0 or h_px <= 0:
            raise ValueError("a formula with no size")
        self.obj = _svg.SVGObject(svg_text)
        self.obj.width, self.obj.height = w_px, h_px          # in its own units (px): the viewBox, if any, fills it
        scale = size / EM_PX
        self.w, self.h, self.depth = w_px * scale, h_px * scale, max(0.0, depth_ex * EX_PX * scale)
        self.full_width = root.get("data-full-width") == "true"

    def scaled(self, f):
        """The same formula drawn f times its size (a formula wider than the line is shrunk to fit)."""
        self.w, self.h, self.depth = self.w * f, self.h * f, self.depth * f
        return self
