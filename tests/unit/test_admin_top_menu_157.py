# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The administration program's menu runs across the top, not down the left (#157 D.5792, R5: no app shows its own left menu).

The static checks always run. The browser check draws the real admin/ program against a stand-in platform at a wide, a medium, a
narrow and a phone width (tests/admin_menu_probe.mjs) and needs LABLYNX_PLAYWRIGHT (an index.mjs of the browser library) and,
if the default browser is not installed, LABLYNX_BROWSER. Pictures are kept in LABLYNX_SHOTS when it is set."""
import json
import os
import re
import shutil
import subprocess
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ADMIN = os.path.join(ROOT, "admin")
PROBE = os.path.join(ROOT, "tests", "admin_menu_probe.mjs")


def _pw():
    """The browser library: LABLYNX_PLAYWRIGHT names an index.mjs, or the playwright-core folder the Products run_all.py names."""
    p = os.environ["LABLYNX_PLAYWRIGHT"]
    return os.path.join(p, "index.mjs") if os.path.isdir(p) else p


def _read(*p):
    with open(os.path.join(ADMIN, *p), encoding="utf-8") as fh:
        return fh.read()


def test_the_menu_is_a_top_menu_in_the_script_and_the_style():
    js, css = _read("js", "main.js"), _read("app.css")
    assert "class: 'topnav'" in js and "class: 'side'" not in js and "'side'" not in js
    assert re.search(r"\.topnav \{[^}]*display: flex", css)
    assert not re.search(r"grid-template-columns:\s*228px", css), "the frame is no longer a left column and a page"
    assert not re.search(r"^\.side[ ,.{]", css, re.M), "no rule is left for a left menu"
    assert ".more" in css and "More" in js                  # what does not fit one row goes under More


@pytest.mark.skipif(not (os.environ.get("LABLYNX_PLAYWRIGHT") and shutil.which("node")), reason="LABLYNX_PLAYWRIGHT (the browser library) and node are needed")
def test_the_real_program_shows_a_top_menu_at_every_width():
    shots = os.environ.get("LABLYNX_SHOTS") or tempfile.mkdtemp(prefix="admin157-")
    r = subprocess.run(["node", PROBE, _pw(), ADMIN, shots], capture_output=True, text=True, timeout=300)
    d = json.loads(r.stdout.strip().splitlines()[-1])
    assert d["errors"] == []
    v = d["views"]
    for name in ("wide", "medium", "narrow"):
        o = v[name]["open"]
        assert o["navShown"] and o["leftMenus"] == 0
        assert o["nav"]["y"] < o["main"]["y"] and o["nav"]["w"] >= o["top"]["w"] - 4, (name, o["nav"], o["main"])     # a bar across the top
        assert o["main"]["x"] < 40, (name, o["main"])                                                               # the page starts at the left: no left column
        assert not o["scrollX"] and o["current"].strip() == "Teams"
        assert len(o["rowItems"]) + len(o["overflowItems"]) == o["total"] == 13                                      # every screen is reachable
    assert v["wide"]["open"]["moreShown"] is False and len(v["wide"]["open"]["rowItems"]) == 13
    mid = v["medium"]
    assert mid["open"]["moreShown"] and mid["open"]["overflowItems"] and mid["moreOpen"] == len(mid["open"]["overflowItems"])
    assert mid["afterMore"]["openDetails"] is False and mid["afterMore"]["hash"] != "#teams"                       # a More item opens its screen and closes
    ph = v["phone"]
    assert ph["open"]["menuButton"] and not ph["open"]["navShown"] and ph["menuOpen"]["navShown"] and ph["menuOpen"]["nav"]["h"] > 300
    assert not ph["open"]["scrollX"]
    print("pictures: " + shots)
