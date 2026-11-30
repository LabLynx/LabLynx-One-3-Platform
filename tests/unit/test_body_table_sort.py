# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""A sortable table keeps its mark when its record is saved.

2.x's body filter keeps data-table-sort on a table, true or false only, so a table made sortable in the editor
is stored with it and view mode draws the sort control. The Platform's sanitizer dropped it."""


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


SORTABLE = ('<table style="width:100%;" data-table-sort="true"><tbody><tr><th>Sample</th></tr>'
            '<tr><td>B</td></tr></tbody></table>')


def test_a_sortable_tables_mark_is_kept_on_save(client, world):
    h = world.h("admin")
    for kind in ("experiments", "items", "experiments_templates", "items_types"):
        rid = _id(client.post("/api/v2/%s" % kind, json={"title": "sortable %s" % kind}, headers=h))
        r = client.patch("/api/v2/%s/%d" % (kind, rid), json={"body": SORTABLE}, headers=h)
        assert r.status_code == 200, r.text
        body = client.get("/api/v2/%s/%d" % (kind, rid), headers=h).json()["body"]
        assert 'data-table-sort="true"' in body, (kind, body)


def test_only_true_or_false_and_only_on_a_table(client, world):
    h = world.h("admin")
    rid = _id(client.post("/api/v2/experiments", json={"title": "sortable values"}, headers=h))
    odd = ('<table data-table-sort="yes" onclick="x()"><tbody><tr><td>a</td></tr></tbody></table>'
           '<table data-table-sort="false"><tbody><tr><td>b</td></tr></tbody></table>'
           '<p data-table-sort="true">c</p>')
    client.patch("/api/v2/experiments/%d" % rid, json={"body": odd}, headers=h)
    body = client.get("/api/v2/experiments/%d" % rid, headers=h).json()["body"]
    assert 'data-table-sort="yes"' not in body and "onclick" not in body
    assert body.count('data-table-sort="false"') == 1 and "<p>c</p>" in body
