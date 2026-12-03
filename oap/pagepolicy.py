# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What a page the platform serves may load, and what styling a record's text may keep (#103 R101).

THE PAGE POLICY. Every page carries a full content policy, not a framing rule alone: scripts only from the
product's own approved files ('self'), no inline script, no unsafe exception, no plug-in objects, no foreign base
address, and no other site may frame the page. Where a page posts a form, the policy names the one place it posts to.

THE STYLE ALLOW LIST. A style attribute in a record's text keeps only the declarations on STYLE_OK, and only a safe
value. The list is the same one the product side keeps for the record document and the browser's text filter
(LabLynx.One's recorddoc.py STYLE_OK and one-editor.js STYLE_OK), so a text saved through either place is kept the
same. Nothing on it can move text out of its place on the page, and a value that loads something, reads a variable,
escapes characters or is negative is dropped. tests/unit/test_r101_page_policy.py holds the list to the product's.
"""
import html
import re
from urllib.parse import urlparse

STYLE_OK = frozenset("color background-color font font-family font-size font-style font-weight font-variant text-align text-decoration text-decoration-line text-decoration-color text-decoration-style text-indent text-transform vertical-align line-height letter-spacing word-spacing white-space word-break overflow-wrap word-wrap direction list-style-type list-style-position padding padding-top padding-right padding-bottom padding-left margin margin-top margin-right margin-bottom margin-left border border-top border-right border-bottom border-left border-width border-style border-color border-collapse border-spacing border-radius width height min-width max-width min-height float clear caption-side table-layout empty-cells".split())
STYLE_BAD = re.compile(r"(?i)url\s*\(|expression\s*\(|image-set\s*\(|var\s*\(|attr\s*\(|@import|javascript:|\\|(^|[\s(,])-\s*[\d.]")
STYLE_VALUE_MAX = 200


def style_declaration_ok(name, value):
    """One declaration: on the allow list, with a value that is present, short and safe."""
    return (name in STYLE_OK and bool(value) and len(value) <= STYLE_VALUE_MAX
            and not STYLE_BAD.search(html.unescape(value)))


# THE PAGE POLICY
BASE = ("default-src 'none'", "script-src 'self'", "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'")


def page_policy(form_action=None):
    """The policy a page the platform builds sends. form_action is the one address a form on the page posts to (a
    scheme and host, or an address); a page with no form may post nowhere."""
    parts = list(BASE)
    if form_action:
        p = urlparse(form_action)
        parts.append("form-action %s://%s" % (p.scheme, p.netloc) if p.scheme and p.netloc else "form-action 'self'")
    else:
        parts.append("form-action 'none'")
    return "; ".join(parts)


# What every other answer carries when its route set none (a JSON answer, a file): nothing it holds may load or be framed.
DEFAULT_POLICY = page_policy()


def violations(policy):
    """What is wrong with a policy, in words; an empty list means it meets R101."""
    d = {}
    for part in (policy or "").split(";"):
        bits = part.split()
        if bits:
            d[bits[0].lower()] = bits[1:]
    bad = []
    script = d.get("script-src", d.get("default-src"))
    if script is None:
        bad.append("no script rule")
    else:
        for tok in script:
            low = tok.lower()
            if low in ("'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:", "https:", "blob:", "'strict-dynamic'") \
                    or low.startswith("'nonce-") or low.startswith("'sha"):
                bad.append("script-src allows %s" % tok)
            elif low != "'self'" and low != "'none'":
                bad.append("script-src names %s, not the product's own files" % tok)
    if d.get("frame-ancestors") not in (["'none'"], ["'self'"]):
        bad.append("frames are not limited to none or the site itself")
    if d.get("object-src") != ["'none'"]:
        bad.append("plug-in objects are not forbidden")
    if "base-uri" not in d:
        bad.append("no base address rule")
    for k in ("default-src", "style-src"):
        if "'unsafe-inline'" in [t.lower() for t in d.get(k, [])]:
            bad.append("%s allows 'unsafe-inline'" % k)
    return bad
