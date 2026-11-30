# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""A record's main text is filtered when it is stored, whatever writes it.

On 3.x the Platform is the server, so nothing else filters the HTML New draws as a record's main text. Every write of
a main text (create, change, a template's copy, the importer) goes through sanitize_body, an allow-list: no script, no
event-handler attribute, no frame or form, and a link only to http, https, mailto or a relative address. A data:
address is kept only as a picture's source."""
import pytest

from oap.records.service import sanitize_body

HOSTILE = [
    '<script>alert(1)</script>',
    '<img src="x" onerror="alert(1)">',
    '<a href="javascript:alert(1)">a</a>',
    '<a href="java&#9;script:alert(1)">a</a>',
    '<a href="&#0;javascript:alert(1)">a</a>',
    '<a href=" JaVaScRiPt:alert(1)">a</a>',
    '<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">a</a>',
    '<a href=" da&#9;ta:text/html,x">a</a>',
    '<form><button formaction="javascript:alert(1)">b</button></form>',
    '<svg><animate attributeName="href" values="javascript:alert(1)"/><a><text>t</text></a></svg>',
    '<math><mi xlink:href="javascript:alert(1)">m</mi></math>',
    '<details open ontoggle="alert(1)">d</details>',
    '<iframe srcdoc="&lt;script&gt;alert(1)&lt;/script&gt;"></iframe>',
    '<object data="javascript:alert(1)"></object><embed src="javascript:alert(1)">',
    '<base href="https://example.invalid/"><meta http-equiv="refresh" content="0;url=javascript:alert(1)">',
    '<style>body{display:none}</style><link rel="stylesheet" href="https://example.invalid/x.css">',
]
BAD = ("<script", "onerror", "onload", "ontoggle", "javascript:", "formaction", "<svg", "<animate", "<iframe",
       "srcdoc", "<object", "<embed", "<base", "<meta", "<style", "<link", "<form", "<button", "data:text")


def _clean(html):
    low = html.lower()
    return [b for b in BAD if b in low]


@pytest.mark.parametrize("html", HOSTILE)
def test_a_hostile_main_text_keeps_nothing_that_runs(html):
    assert _clean(sanitize_body(html)) == [], sanitize_body(html)


def test_a_link_may_not_carry_a_data_document_but_a_picture_may():
    """The one gap the review found: a data: address was kept on a link. It is dropped there and kept on a picture."""
    assert sanitize_body('<a href="data:text/html,x">a</a>') == "<a>a</a>"
    assert sanitize_body('<a href="  DATA:text/html,x">a</a>') == "<a>a</a>"
    pic = '<p><img src="data:image/png;base64,AA==" alt="p"></p>'
    assert sanitize_body(pic) == pic
    ok = '<p><a href="https://example.com/a?b=1&amp;c=2">x</a> <a href="experiments.php?mode=view&amp;id=1">y</a> <a href="mailto:a@b.c">z</a></p>'
    assert sanitize_body(ok) == ok


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def test_every_way_a_main_text_is_written_through_the_api_stores_it_filtered(client, world):
    h = world.h("admin")
    hostile = "".join(HOSTILE) + "<p>kept</p>"
    for kind in ("experiments", "items", "experiments_templates", "items_types"):
        made = _id(client.post("/api/v2/%s" % kind, json={"title": "hostile on create", "body": hostile}, headers=h))
        got = client.get("/api/v2/%s/%d" % (kind, made), headers=h).json()
        assert _clean(got["body"]) == [] and "<p>kept</p>" in got["body"], (kind, got["body"])
        changed = _id(client.post("/api/v2/%s" % kind, json={"title": "hostile on change"}, headers=h))
        assert client.patch("/api/v2/%s/%d" % (kind, changed), json={"body": hostile}, headers=h).status_code == 200
        got = client.get("/api/v2/%s/%d" % (kind, changed), headers=h).json()
        assert _clean(got["body"]) == [] and _clean(got.get("body_html") or "") == [], (kind, got["body"])
