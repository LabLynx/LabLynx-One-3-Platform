# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R101: styling a record's text may keep, and the policy every page carries (A108).

The allow list is the product side's (LabLynx.One's recorddoc.py STYLE_OK); a copy of its text is held in
tests/fixtures/product_style_ok.txt and this test holds the Platform's list to it."""
import os

from oap import pagepolicy
from oap.records import service

HERE = os.path.dirname(os.path.abspath(__file__))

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
    with open(os.path.join(HERE, "..", "fixtures", "product_style_ok.txt"), encoding="utf-8") as fh:
        product = frozenset(fh.read().split())
    assert pagepolicy.STYLE_OK == product, sorted(pagepolicy.STYLE_OK ^ product)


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
