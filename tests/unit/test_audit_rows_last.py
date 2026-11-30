# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Audit rows are appended last, just before COMMIT.

oap.audit_append chains every audit row under one site-wide transaction lock (pg_advisory_xact_lock 7031001). Written
where the change was made, that lock was held through everything a write did afterwards, so the whole site made one
write at a time: the Platform answered 20 to 35 requests a second whatever the load, and every route slowed as the
records table grew. A transaction of Pool.tx now queues its audit rows and appends them just before COMMIT.

What must not change, and is proved here: the rows are the same, in the order they were written, in the same
transaction (a rolled-back change leaves none), the chain verifies; the transaction reads its own rows; a SAVEPOINT
rolled back drops exactly the rows written after it; a caller that needs the row's id gets it (at_once).
What changes: the lock is not held while the transaction goes on working after audit.write."""
from oap.audit import verify as V
from oap.audit import writer as audit

ACTOR = audit.Actor(kind="system")
HELD = ("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = 7031001 AND classid = 0 "
        "AND pid = pg_backend_pid() AND granted")


def _rows(pool, category):
    with pool.tx(readonly=True) as tx:
        return [r["target"] for r in tx.all("SELECT target FROM oap.audit_events WHERE category = :c ORDER BY id",
                                            c=category)]


def test_the_chain_lock_is_not_held_while_the_write_goes_on(pool):
    with pool.tx() as tx:
        audit.write(tx, ACTOR, "test.last.lock", target="one")
        assert tx.val(HELD) == 0, "the audit chain's site-wide lock is held from audit.write to COMMIT"
    assert _rows(pool, "test.last.lock") == ["one"]


def test_rows_keep_their_order_and_the_chain_verifies(pool):
    with pool.tx() as tx:
        for t in ("a", "b", "c"):
            audit.write(tx, ACTOR, "test.last.order", target=t)
        tx.val("SELECT 1")
    assert _rows(pool, "test.last.order") == ["a", "b", "c"]
    with pool.tx(readonly=True) as tx:
        assert V.verify(tx)["ok"], V.verify(tx)


def test_a_transaction_reads_its_own_rows(pool):
    with pool.tx() as tx:
        audit.write(tx, ACTOR, "test.last.read", target="x")
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'test.last.read'") == 1


def test_a_rolled_back_change_leaves_no_row(pool):
    try:
        with pool.tx() as tx:
            audit.write(tx, ACTOR, "test.last.rollback", target="gone")
            raise RuntimeError("the change failed")
    except RuntimeError:
        pass
    assert _rows(pool, "test.last.rollback") == []


def test_a_savepoint_rolled_back_drops_only_the_rows_after_it(pool):
    with pool.tx() as tx:
        audit.write(tx, ACTOR, "test.last.savepoint", target="before")
        tx.run("SAVEPOINT s1")
        audit.write(tx, ACTOR, "test.last.savepoint", target="undone")
        tx.run("ROLLBACK TO SAVEPOINT s1")
        audit.write(tx, ACTOR, "test.last.savepoint", target="after")
        tx.run("RELEASE SAVEPOINT s1")
    assert _rows(pool, "test.last.savepoint") == ["before", "after"]


def test_at_once_gives_the_id_and_keeps_the_order(pool):
    with pool.tx() as tx:
        audit.write(tx, ACTOR, "test.last.atonce", target="queued first")
        eid = audit.write(tx, ACTOR, "test.last.atonce", target="needs its id", at_once=True)
        assert isinstance(eid, int)
        assert tx.val("SELECT target FROM oap.audit_events WHERE id = :i", i=eid) == "needs its id"
    assert _rows(pool, "test.last.atonce") == ["queued first", "needs its id"]
