# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""[#110 R28] (#110 A28, #103 R114 (5)) The first release has no access grants screen: grants are read through the
API. So the Admin program is searched and offers none: no screen in its list names a grant, and no script or page
calls the access-grants routes. A later screen is owned by #110 R28 and needs its own approved change, which will
change this test with it (work list D.4437)."""
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
ADMIN = os.path.join(ROOT, "admin")
GRANTS_ROUTE = "/api/v2/oap/access-grants"


def _admin_files():
    out = []
    for base, _dirs, files in os.walk(ADMIN):
        if os.path.relpath(base, ADMIN).split(os.sep)[0] == "vendor":
            continue
        out += [os.path.join(base, f) for f in files if f.endswith((".js", ".html"))]
    return sorted(out)


def screens(main_js):
    m = re.search(r"const SCREENS = \[(.*?)\n\];", main_js, re.S)
    assert m, "admin/js/main.js has no SCREENS list"
    return re.findall(r"\['([a-z-]+)', '([^']+)'", m.group(1))


def offending(files):
    bad = []
    for path in files:
        text = open(path, encoding="utf-8").read()
        rel = os.path.relpath(path, ROOT)
        if "access-grants" in text or GRANTS_ROUTE in text:
            bad.append("%s calls the access-grants routes" % rel)
        if rel.endswith("main.js"):
            for sid, label in screens(text):
                if "grant" in sid.lower() or "grant" in label.lower():
                    bad.append("%s lists a screen %r (%s)" % (rel, sid, label))
    return bad


def test_the_api_that_a_later_screen_would_use_exists():
    with open(os.path.join(ROOT, "oap", "api", "v2", "grants.py"), encoding="utf-8") as fh:
        assert 'BASE = "%s"' % GRANTS_ROUTE in fh.read()


def test_admin_offers_no_access_grants_screen():
    files = _admin_files()
    assert any(f.endswith("main.js") for f in files)
    assert offending(files) == []


def test_a_planted_screen_or_call_is_found(tmp_path):
    main = open(os.path.join(ADMIN, "js", "main.js"), encoding="utf-8").read()
    planted = main.replace("  ['audit', 'Audit log', audit],", "  ['audit', 'Audit log', audit],\n  ['grants', 'Access grants', audit],")
    assert planted != main
    p1 = tmp_path / "main.js"
    p1.write_text(planted)
    p2 = tmp_path / "x.js"
    p2.write_text("api.get('%s');\n" % GRANTS_ROUTE)
    assert len(offending([str(p1)])) == 1 and len(offending([str(p2)])) == 1
