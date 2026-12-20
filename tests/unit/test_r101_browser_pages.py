# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - reads the platform's pages, not its API routes
"""#103 R101, A108: every page the platform serves meets the content policy in a real browser.

Pages tested: the sign-in page that posts to an identity provider, the page that hands a sign-in over to the site, the
refused hand-over page, the file those posting pages load (served by the running application), LabLynx OAP Admin as the
front's nginx file sends it, and the sample application's page under the policy the web step gives application pages.
For each: the policy it carries meets the rule (pagepolicy.violations), the browser raises no violation, and the page
works (a posting page posts; Admin runs its script). A page with a planted inline script is blocked, a page that frames
another site's page is refused, and a policy a page would need loosened to work is a failure, not a pass.

The browser: OAP_BROWSER (the browser's file) and OAP_BROWSER_PYTHON (a Python with playwright), else the first browser
under ~/.cache/ms-playwright and ~/split-free paths below. Without both the test is skipped and says why."""
import glob
import http.server
import json
import os
import re
import subprocess
import threading

import pytest

from oap import pagepolicy
from oap.auth import handoff, saml

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _browser():
    exe = os.environ.get("OAP_BROWSER")
    if not exe:
        found = sorted(glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium-*/chrome-linux64/chrome")))
        exe = found[-1] if found else None
    py = os.environ.get("OAP_BROWSER_PYTHON")
    return (exe, py) if exe and os.path.exists(exe) and py and os.path.exists(py) else None


needs_browser = pytest.mark.skipif(_browser() is None, reason="no headless browser (set OAP_BROWSER and OAP_BROWSER_PYTHON)")


class Site:
    """A local web server that answers each path with the body and headers it was given; its own POSTs are kept."""
    def __init__(self):
        self.pages = {}
        self.posts = []
        site = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body, headers):
                self.send_response(code)
                for k, v in headers.items():
                    self.send_header(k, v)
                data = body if isinstance(body, bytes) else body.encode("utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                path = self.path.split("?")[0]
                if path in site.pages:
                    body, headers = site.pages[path]
                    self._send(200, body, headers)
                else:
                    self._send(404, "", {})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                site.posts.append((self.path, self.rfile.read(n).decode("utf-8")))
                self._send(200, "<p>received</p>", {"Content-Type": "text/html"})

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.base = "http://127.0.0.1:%d" % self.port
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def add(self, path, body, headers):
        self.pages[path] = (body, headers)

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _header(text):
    return {"Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": text}


def _run(pages):
    exe, py = _browser()
    probe = os.path.join(HERE, "tests", "browser_probe.py")
    r = subprocess.run([py, probe], input=json.dumps({"pages": pages}), capture_output=True, text=True, timeout=240,
                       env=dict(os.environ, OAP_BROWSER=exe))
    assert r.returncode == 0, r.stderr[-2000:]
    return {e["name"]: e for e in json.loads(r.stdout.strip().splitlines()[-1])}


def _conf_policy(path, directive_start="add_header Content-Security-Policy"):
    with open(os.path.join(HERE, path), encoding="utf-8") as fh:
        m = re.search(directive_start + r' "([^"]+)"', fh.read())
    assert m, path
    return m.group(1)


@needs_browser
def test_r101_every_page_type_meets_the_policy_in_a_real_browser(client):
    idp, site, other = Site(), Site(), Site()      # the identity provider, the pages' own site, and a site that frames
    try:
        js = client.get("/auth/saml/submit.js")
        assert js.status_code == 200 and js.headers["content-type"].startswith("text/javascript")
        assert pagepolicy.violations(js.headers["content-security-policy"]) == []
        site.add("/auth/saml/submit.js", js.text, {"Content-Type": "text/javascript"})

        class SP:       # an unsigned message needs no key
            key = cert = None
        sso = saml.post_page(SP, idp.base + "/sso", "SAMLRequest", "<x/>", "relay-1")
        site.add("/auth/saml/login", sso, _header(saml.post_csp(idp.base + "/sso")))
        site.add("/handover", handoff.page_form(idp.base + "/handoff", "a-code"), _header(saml.post_csp(idp.base + "/handoff")))
        from oap.api import sso as sso_routes
        site.add("/refused", sso_routes.HANDOFF_REFUSED % "the code was used", _header(pagepolicy.page_policy()))

        admin = os.path.join(HERE, "admin")
        admin_policy = _conf_policy("build/admin/admin.conf")
        # D.4212: every file Admin ships, read from its folder, never a typed list (a list left out firstsignin.js,
        # setupstatus.js and teampick.js, so main.js's imports failed and the page stayed on "Loading.")
        kinds = {"html": "text/html", "css": "text/css", "js": "text/javascript", "svg": "image/svg+xml"}
        shipped = sorted(os.path.relpath(os.path.join(d, f), admin) for d, _s, fs in os.walk(admin) for f in fs
                         if f.rsplit(".", 1)[-1] in kinds)
        assert "js/main.js" in shipped and "index.html" in shipped, shipped
        for rel in shipped:
            kind = kinds[rel.rsplit(".", 1)[1]]
            with open(os.path.join(admin, rel), encoding="utf-8") as fh:
                site.add("/admin/" + rel if rel != "index.html" else "/admin/", fh.read(), {"Content-Type": kind, "Content-Security-Policy": admin_policy})
        sample = os.path.join(HERE, "host", "sample", "browser")
        app_policy = _conf_policy("deploy/oap-web-apply.py").replace("\\", "")
        for rel, kind in (("index.html", "text/html"), ("count.js", "text/javascript")):
            with open(os.path.join(sample, rel), encoding="utf-8") as fh:
                site.add("/sample/" + (rel if rel != "index.html" else ""), fh.read(), {"Content-Type": kind, "Content-Security-Policy": app_policy})
        for name, pol in (("admin", admin_policy), ("application", app_policy)):
            assert pagepolicy.violations(pol) == [], (name, pagepolicy.violations(pol))
        for name, hdr in (("sso post", saml.post_csp(idp.base + "/sso")), ("hand-over", saml.post_csp(idp.base + "/handoff")),
                          ("refused", pagepolicy.page_policy())):
            assert pagepolicy.violations(hdr) == [], (name, pagepolicy.violations(hdr))

        # the planted inline script, and a page that frames each page type
        planted = "<!doctype html><title>p</title><script>window.__ran={planted:true}</script><p onclick=\"window.__ran={x:1}\">x</p>"
        site.add("/planted", planted, _header(pagepolicy.page_policy()))
        other.add("/frame", '<!doctype html><iframe src="%s/refused"></iframe><iframe src="%s/admin/"></iframe>' % (site.base, site.base),
                  {"Content-Type": "text/html"})

        got = _run([{"name": n, "url": site.base + u} for n, u in (
            ("sso post", "/auth/saml/login"), ("hand-over", "/handover"), ("refused", "/refused"),
            ("admin", "/admin/"), ("application", "/sample/"), ("planted", "/planted"))]
                   + [{"name": "framed", "url": other.base + "/frame"}])
        for name in ("sso post", "hand-over", "refused", "admin", "application"):
            assert got[name]["violations"] == [], (name, got[name])
            assert not [c for c in got[name]["console"] if "Content Security Policy" in c], (name, got[name]["console"])
        posts = [pth for pth, _ in idp.posts]
        assert posts.count("/sso") == 1 and posts.count("/handoff") == 1, (posts, got["sso post"], got["hand-over"])
        assert any("SAMLRequest=" in b and "RelayState=relay-1" in b for pth, b in idp.posts if pth == "/sso")
        assert any(b == "code=a-code" for pth, b in idp.posts if pth == "/handoff")
        # normal use still works: Admin's own script ran and drew its screen
        assert got["admin"]["text"].strip() and "Loading." not in got["admin"]["text"], got["admin"]["text"]
        assert not [c for c in got["admin"]["console"] if "Refused to" in c], got["admin"]["console"]
        # the planted inline script is blocked and reported
        assert got["planted"]["ran"] == {}, got["planted"]
        assert {v["directive"].split()[0] for v in got["planted"]["violations"]} >= {"script-src-elem", "script-src-attr"} \
            or any(v["directive"].startswith("script-src") for v in got["planted"]["violations"]), got["planted"]
        # no other site frames a page
        assert not [u for u in got["framed"]["frame_urls"] if u.startswith(site.base)], got["framed"]
    finally:
        idp.close(); site.close(); other.close()
