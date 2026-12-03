# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""A main text is stored as 2.x's own filter stores it, so a text carried from 2.x comes back unchanged and
the same text saved from either editor is stored the same, character for character.

Three differences were found by check_one_experiments_ui.py's roundtrip part on the Platform (2026-11-12):
  * a table is stored with a tbody (the parser adds one, and both editors write one); 2.x's filter keeps none;
  * an editor writes a picture's alt before its size; 2.x's filter writes it last;
  * an editor writes a style as 'line-height: 1;'; 2.x's filter stores 'line-height:1;' (each declaration
    'name:value;', the name in lower case)."""
from oap.records.service import sanitize_body

# the text Classic's own editor stored on 2.x for check_one_experiments_ui.py's roundtrip part (a record on the demonstration server)
CLASSIC = ('<h2 style="line-height:1;">Results x</h2>\n<p>Text with <strong>bold</strong> and a '
           '<a href="experiments.php?mode=view&amp;id=1">link</a>.</p>\n<table style="width:100%;" data-table-sort="true">\n\n'
           '<tr>\n<th>Sample</th>\n<th>Value</th>\n</tr>\n<tr>\n<td>B</td>\n<td>2</td>\n</tr>\n\n</table>\n<p>End</p>')


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def test_a_text_as_2x_stores_it_is_stored_unchanged(client, world):
    h = world.h("admin")
    for kind in ("experiments", "items", "experiments_templates", "items_types"):
        rid = _id(client.post("/api/v2/%s" % kind, json={"title": "stored %s" % kind}, headers=h))
        assert client.patch("/api/v2/%s/%d" % (kind, rid), json={"body": CLASSIC}, headers=h).status_code == 200
        assert client.get("/api/v2/%s/%d" % (kind, rid), headers=h).json()["body"] == CLASSIC, kind


def test_an_editors_spaced_style_is_stored_as_2x_stores_it(client, world):
    h = world.h("admin")
    rid = _id(client.post("/api/v2/experiments", json={"title": "stored style"}, headers=h))
    spaced = CLASSIC.replace('style="line-height:1;"', 'style="line-height: 1;"').replace('style="width:100%;"', 'style="width: 100%"')
    client.patch("/api/v2/experiments/%d" % rid, json={"body": spaced}, headers=h)
    assert client.get("/api/v2/experiments/%d" % rid, headers=h).json()["body"] == CLASSIC


def test_a_tbody_is_taken_out_as_2x_takes_it_out():
    """New's editor and Classic's both write a tbody into every table; 2.x stores the table without it (record 17496)."""
    assert sanitize_body('<table>\n<tbody>\n<tr><td>a</td></tr>\n</tbody>\n</table>') == '<table>\n\n<tr><td>a</td></tr>\n\n</table>'


def test_a_semicolon_inside_a_url_or_quotes_is_part_of_its_declaration():
    # #103 R101: no declaration that loads anything stays, an inline picture included (the product's allow list says the same)
    got = sanitize_body('<p style="Background: url(data:image/png;base64,AA==) ; font-family: \'a;b\', serif">z</p>')
    assert got == '<p style="font-family:\'a;b\', serif;">z</p>'


def test_an_empty_style_is_dropped():
    assert sanitize_body('<p style=" ; ">z</p>') == '<p>z</p>'


def test_a_pictures_alt_is_written_last_as_2x_writes_it():
    """An editor writes src, alt, width, height; 2.x's filter stores src, width, height, alt."""
    got = sanitize_body('<p><img src="assets/a.svg" alt="logo" width="120" height="40"></p>')
    assert got == '<p><img src="assets/a.svg" width="120" height="40" alt="logo"></p>'
    assert sanitize_body(got) == got
