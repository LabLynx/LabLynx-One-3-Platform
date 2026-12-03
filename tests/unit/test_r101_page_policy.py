# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R101: styling a record's text may keep, and the policy every page carries (A108).

The allow list is the product side's (LabLynx.One's recorddoc.py STYLE_OK); PRODUCT_STYLE_OK below is a copy of its
text (Products repository, step 5.3, commit ae4e780) and this test holds the Platform's list to it."""
from oap import pagepolicy
from oap.records import service

PRODUCT_STYLE_OK = frozenset("color background-color font font-family font-size font-style font-weight font-variant text-align text-decoration text-decoration-line text-decoration-color text-decoration-style text-indent text-transform vertical-align line-height letter-spacing word-spacing white-space word-break overflow-wrap word-wrap direction list-style-type list-style-position padding padding-top padding-right padding-bottom padding-left margin margin-top margin-right margin-bottom margin-left border border-top border-right border-bottom border-left border-width border-style border-color border-collapse border-spacing border-radius width height min-width max-width min-height float clear caption-side table-layout empty-cells".split())

CASES = [
    ("color: red; font-weight: bold", "color:red;font-weight:bold;"),
    ("position: fixed; top: 0; left: 0; z-index: 9999; color: blue", "color:blue;"),
    ("position: relative; top: -300px; transform: translateY(-50px)", None),
    ("margin-top: -400px; margin-left: 10px", "margin-left:10px;"),
    ("margin: 0 -400px", None),
    ("text-indent: -9999px", None),
    ("background: url(https://x.example/a.png); background-color: #ff0", "background-color:#ff0;"),
    ("width: expression(alert(1)); width: 50%", "width:50%;"),
    ("color: var(--x); font-size: 12pt", "font-size:12pt;"),
    ("display: none; visibility: hidden; opacity: 0", None),
    ("font-family: \\41 rial", None),
    ("border: 1px solid #000; padding: 4px; text-align: center", "border:1px solid #000;padding:4px;text-align:center;"),
    ("background: u\x00rl(x); background-image: url(x)", None),
]


def _style(css):
    out = service.sanitize_body('<p style="%s">x</p>' % css)
    return out


def test_r101_a_records_style_keeps_only_allowed_safe_declarations():
    bad = []
    for css, want in CASES:
        got = _style(css)
        expect = '<p style="%s">x</p>' % want if want else "<p>x</p>"
        if got != expect:
            bad.append((css, got, expect))
    assert not bad, bad


def test_r101_the_allow_list_is_the_products_exactly():
    assert pagepolicy.STYLE_OK == PRODUCT_STYLE_OK, sorted(pagepolicy.STYLE_OK ^ PRODUCT_STYLE_OK)


def test_r101_the_policy_a_page_builds_meets_the_rule_and_the_planted_ones_do_not():
    assert pagepolicy.violations(pagepolicy.page_policy()) == []
    assert pagepolicy.violations(pagepolicy.page_policy("https://idp.example/sso")) == []
    assert "form-action https://idp.example" in pagepolicy.page_policy("https://idp.example/sso")
    for planted in ("default-src 'none'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
                    "default-src 'none'; script-src 'nonce-abc'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
                    "default-src 'none'; script-src 'self' https://cdn.example; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
                    "default-src 'self'; frame-ancestors 'none'",
                    "frame-ancestors 'none'",
                    "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'"):
        assert pagepolicy.violations(planted), planted


def test_r101_every_answer_carries_the_policy_and_no_page_has_inline_script_or_style(client):
    import re
    from oap.api import sso as sso_routes
    from oap.auth import handoff, saml
    for path in ("/healthz", "/api/v2/openapi.json", "/no-such-page", "/auth/saml/submit.js", "/auth/saml/metadata"):
        r = client.get(path)
        assert pagepolicy.violations(r.headers.get("content-security-policy")) == [], (path, r.headers.get("content-security-policy"))

    class SP:
        key = cert = None
    pages = [saml.post_page(SP, "https://idp.example/sso", "SAMLRequest", "<x/>", "r"),
             handoff.page_form("https://site.example/handoff", "c"), sso_routes.HANDOFF_REFUSED % "why"]
    for page in pages:
        assert not re.search(r"<script(?![^>]*\ssrc=)", page), page          # every script is a file
        assert not re.search(r"\sstyle=|<style|\son[a-z]+=|nonce", page), page
