# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Loads pages in a real browser and reports what happened (#103 R101). Run by tests/unit/test_r101_browser_pages.py
with the Python that has playwright (OAP_BROWSER_PYTHON) and the browser's file (OAP_BROWSER).

Reads one JSON object on standard input: {"pages": [{"name", "url", "wait_for"?, "frame_from"?}]}.
Writes a JSON list, one entry per page: {"name", "violations": [...], "console": [...], "ran": {...}}.
"violations" holds every securitypolicyviolation event the page raised (directive and blocked address).
"ran" is the page's window.__ran flags (a planted script sets one when it runs) and "framed" is whether
a page that frames it was able to show it."""
import json
import os
import sys

from playwright.sync_api import sync_playwright

HOOK = """
window.__viol = [];
document.addEventListener('securitypolicyviolation', function (e) {
  window.__viol.push({directive: e.violatedDirective, blocked: e.blockedURI});
});
"""


def main():
    spec = json.load(sys.stdin)
    out = []
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ["OAP_BROWSER"])
        for page_spec in spec["pages"]:
            ctx = b.new_context()
            pg = ctx.new_page()
            pg.add_init_script(HOOK)
            console = []
            pg.on("console", lambda m, c=console: c.append(m.text))
            try:
                pg.goto(page_spec["url"], wait_until="load", timeout=20000)
                pg.wait_for_timeout(page_spec.get("settle_ms", 700))
            except Exception as exc:       # a form posted away from the page is a navigation; the answer is in the log
                console.append("navigation: %s" % exc)
            entry = {"name": page_spec["name"], "console": console, "url": pg.url,
                     "frame_urls": [f.url for f in pg.frames[1:]]}
            try:
                entry["violations"] = pg.evaluate("window.__viol")
                entry["ran"] = pg.evaluate("window.__ran || {}")
                entry["text"] = pg.evaluate("document.body ? document.body.innerText.slice(0, 200) : ''")
            except Exception:
                entry["violations"] = None
                entry["ran"] = None
            out.append(entry)
            ctx.close()
        b.close()
    print(json.dumps(out))


if __name__ == "__main__":
    main()
