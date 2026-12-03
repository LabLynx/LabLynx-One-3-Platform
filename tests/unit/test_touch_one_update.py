# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - makes and changes its record through the Compatibility API (Charter Article 8), whose paths keep the earlier product's names
"""A change writes the record's row once, not twice.

touch() set modified_at and modified_by, then refresh_search() updated the same row again for its search text. Every
row version adds an entry to each index of oap.records (19, two of them full text), and before the audit rows moved last the work was done
under the audit chain's site-wide lock. Now touch() is one UPDATE that sets all three; the search text it leaves is the
one refresh_search() works out, and a change through the API still finds its new words."""
from oap.records import service as S


class _Spy:
    def __init__(self):
        self.sql = []

    def run(self, sql, **params):
        self.sql.append(sql)
        return 1


class _P:
    user_id = 7


def test_touch_is_one_update_that_also_sets_the_search_text():
    spy = _Spy()
    S.touch(spy, _P(), 42)
    updates = [s for s in spy.sql if s.lstrip().lower().startswith("update oap.records")]
    assert len(updates) == 1, "touch() wrote the row %d times" % len(updates)
    assert "modified_at" in updates[0] and "search_text" in updates[0], updates[0]


def test_a_change_leaves_the_search_text_refresh_works_out(client, world, pool):
    h = world.h("alice")
    r = client.post("/api/v2/experiments", json={"title": "plain start"}, headers=h)
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    r = client.patch("/api/v2/experiments/%d" % eid, json={"title": "Touched title zz9"}, headers=h)
    assert r.status_code == 200, r.text
    with pool.tx() as tx:
        row = tx.one("SELECT rid, search_text, modified_by FROM oap.records WHERE kind_id = 1 AND id = :i", i=eid)
        assert "Touched title zz9" in row["search_text"], row
        assert row["modified_by"] == world.users["alice"], row
        S.refresh_search(tx, row["rid"])
        assert tx.val("SELECT search_text FROM oap.records WHERE rid = :r", r=row["rid"]) == row["search_text"]
