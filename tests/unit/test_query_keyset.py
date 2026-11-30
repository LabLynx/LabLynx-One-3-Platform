# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - makes its records through the Compatibility API (Charter Article 8), whose paths keep the 2.x notebook's names
"""The record walk route walks a record kind by id with a keyset cursor.

The Notebook reads whole teams through POST /oap/query in pages of 10,000, ordered by id. The cursor was a row count
(OFFSET), so page k read and threw away k x 10,000 rows: 100,000 rows touched about 550,000. A walk by id alone now
continues after the page's last id ("k<id>"): the same rows, in the same order, in the same pages, each page reading
only its own rows. Every other order keeps the row-count cursor."""

Q = "/api/v2/oap/query"


def _walk(client, world, **body):
    body.setdefault("from", "entries")
    pages, cursor = [], None
    while True:
        r = client.post(Q, json=dict(body, cursor=cursor), headers=world.h("sys_site"))
        assert r.status_code == 200, r.text
        d = r.json()
        pages.append((d["rows"], d["next"]))
        cursor = d["next"]
        if cursor is None:
            return pages


def test_a_walk_by_id_pages_by_the_last_id_and_reads_every_row_once(client, world):
    made = []
    for i in range(7):
        r = client.post("/api/v2/experiments", json={"title": "K%02d" % i}, headers=world.h("alice"))
        assert r.status_code == 201, r.text
        made.append(int(r.headers["location"].rsplit("/", 1)[-1]))
    where = [{"field": "title", "op": "like", "value": "K%"}]
    for desc in (False, True):
        pages = _walk(client, world, select=["id", "title"], where=where, order_by=["-id" if desc else "id"], limit=3)
        ids = [row[0] for rows, _n in pages for row in rows]
        assert ids == sorted(made, reverse=desc), (desc, ids)
        assert [len(rows) for rows, _n in pages] == [3, 3, 1]
        for rows, nxt in pages[:-1]:
            assert nxt == "k%d" % rows[-1][0], nxt                  # after this page's last id, not a row count


def test_other_orders_keep_the_row_count_cursor(client, world):
    for i in range(3):
        client.post("/api/v2/experiments", json={"title": "T%d" % i}, headers=world.h("alice"))
    pages = _walk(client, world, select=["title"], where=[{"field": "title", "op": "like", "value": "T_"}],
                  order_by=["title"], limit=2)
    assert pages[0][1] == "2"


def test_a_keyset_cursor_on_another_order_is_refused(client, world):
    r = client.post(Q, json={"from": "entries", "select": ["title"], "order_by": ["title"], "cursor": "k5"},
                    headers=world.h("sys_site"))
    assert r.status_code == 400, r.text
