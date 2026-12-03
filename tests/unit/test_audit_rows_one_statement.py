# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives records and their parts through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names
"""A write's audit rows are appended in one statement.

The chain's site-wide lock is taken by the first audit row a transaction appends and held to COMMIT (an earlier fix moved the
rows to the end). They were appended one statement each, so a write with several rows held every other write on the site
waiting through as many round trips. Now one statement appends them all (oap.audit_append_many, migration 0022), and the
rows, their order and the chain are what one statement a row gave."""
from oap import db


def _spy(monkeypatch):
    seen = []
    real = db.Tx._exec

    def wrap(self, sql, **params):
        seen.append((sql, params))
        return real(self, sql, **params)
    monkeypatch.setattr(db.Tx, "_exec", wrap)
    return seen


def test_a_write_with_several_audit_rows_appends_them_in_one_statement(client, world, pool, monkeypatch):
    seen = _spy(monkeypatch)
    r = client.post("/api/v2/experiments", json={"title": "audited", "tags": ["one", "two"],
                                                 "body": "<p>text</p>"}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    rid = int(r.headers["location"].rsplit("/", 1)[-1])
    singles = [s for s, _p in seen if s == db.AUDIT_APPEND]
    many = [p for s, p in seen if s == db.AUDIT_APPEND_MANY]
    assert not singles, "%d audit rows appended one statement each" % len(singles)
    assert len(many) == 1, "the write's audit rows took %d statements" % len(many)
    with pool.tx(readonly=True) as tx:
        rows = tx.all("SELECT category, target FROM oap.audit_events WHERE kind_id = 1 AND record_id = :r ORDER BY id",
                      r=rid)
    assert len(rows) >= 2 and rows[0]["category"] == "record.create", rows
    assert client.get("/api/v2/oap/audit/verify", headers=world.h("sys")).json()["ok"] is True


def test_the_rows_keep_their_order_and_the_chain_holds(pool):
    with pool.tx() as tx:
        before = tx.val("SELECT coalesce(max(id), 0) FROM oap.audit_events")
        for n in range(5):
            assert tx.queue_audit(db.jsonb({"actor_kind": "system", "category": "test.order", "target": "row %d" % n}))
        last = tx.flush_audit()
        rows = tx.all("SELECT id, target FROM oap.audit_events WHERE id > :b ORDER BY id", b=before)
    assert [r["target"] for r in rows] == ["row %d" % n for n in range(5)]
    assert last == rows[-1]["id"]
    with pool.tx(readonly=True) as tx:
        # each row's prev_hash is the hash of the row before it
        chain = tx.all("SELECT id, prev_hash, hash FROM oap.audit_events WHERE id >= :b ORDER BY id", b=before)
    for a, b in zip(chain, chain[1:]):
        assert b["prev_hash"] == a["hash"]


def test_one_row_still_takes_the_single_append(pool, monkeypatch):
    seen = _spy(monkeypatch)
    with pool.tx() as tx:
        tx.queue_audit(db.jsonb({"actor_kind": "system", "category": "test.one"}))
    assert [s for s, _p in seen if s == db.AUDIT_APPEND] and not [s for s, _p in seen if s == db.AUDIT_APPEND_MANY]
