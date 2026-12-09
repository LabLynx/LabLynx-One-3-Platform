# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads the Admin program's own files and the published catalog; no database, no network)
"""#110 R28: the first release has no access grants screen; grants are read through the API (#103 R114 (5)).

(1) The Admin program's screen list (admin/js/main.js, SCREENS) has no screen for access grants, and no script of the
    Admin program calls an access-grants route, so no screen can offer what R28 says a later, approved change owns.
(2) The grants are there to read through the API: the published catalog lists GET /api/v2/oap/access-grants.
(3) Each check bites: a planted grants screen, and a planted call to the grants route, are each found."""
import json
import os
import re

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = os.path.join(HERE, "admin", "js")
CATALOG = os.path.join(HERE, "oap", "apidocs", "operations.json")
GRANT = re.compile(r"grant", re.I)


def screens(main_js):
    m = re.search(r"const SCREENS = \[(.*?)\n\];", main_js, re.S)
    assert m, "admin/js/main.js has no SCREENS list"
    return re.findall(r"\[\s*'([^']+)',\s*'([^']+)'", m.group(1))


def grant_screens(main_js):
    return [s for s in screens(main_js) if GRANT.search(s[0]) or GRANT.search(s[1])]


def grant_calls(sources):
    """sources: {file name: text}. Every Admin script line that reaches an access-grants route."""
    return ["%s: %s" % (name, line.strip()) for name, text in sorted(sources.items())
            for line in text.splitlines() if re.search(r"access[-_]grants", line)]


def _sources():
    out = {}
    for name in sorted(os.listdir(JS)):
        if name.endswith((".js", ".mjs")):
            with open(os.path.join(JS, name), encoding="utf-8") as fh:
                out[name] = fh.read()
    with open(os.path.join(HERE, "admin", "index.html"), encoding="utf-8") as fh:
        out["index.html"] = fh.read()
    return out


def test_the_admin_program_has_no_access_grants_screen():
    src = _sources()
    listed = screens(src["main.js"])
    assert len(listed) >= 10 and ("audit", "Audit log") in listed, listed
    assert grant_screens(src["main.js"]) == []
    assert grant_calls(src) == []


def test_grants_are_read_through_the_api():
    with open(CATALOG, encoding="utf-8") as fh:
        ops = json.load(fh)
    got = {(o["method"], o["path"]) for o in ops}
    assert ("GET", "/api/v2/oap/access-grants") in got


def test_a_planted_grants_screen_or_call_is_found():
    src = _sources()
    planted = src["main.js"].replace("  ['audit', 'Audit log', audit],",
                                     "  ['audit', 'Audit log', audit],\n  ['grants', 'Access grants', grants],", 1)
    assert planted != src["main.js"]
    assert grant_screens(planted) == [("grants", "Access grants")]
    calls = grant_calls(dict(src, **{"grants.js": "export const list = () => api.get('/api/v2/oap/access-grants');\n"}))
    assert calls and calls[0].startswith("grants.js")
