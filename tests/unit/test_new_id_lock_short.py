# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - names the record kinds by the Compatibility API's names (Charter Article 8), as its kind table does
"""Creating a record holds the kind's id lock for the allocation only.

_new_id took pg_advisory_xact_lock per kind, held until the creating transaction ended, so every create of a kind on the
site waited for the whole of the one before it. It is now held around the allocation only. Proved here: a second
creator gets its id while the first transaction is still open; the ids differ and are above every id drawn before;
the concurrent-create test (test_concurrent_create.py) keeps proving that many creates at once all succeed."""
from oap import db
from oap.records import kinds as K
from oap.records import service as S


def test_a_second_creator_does_not_wait_for_the_first_transaction(cfg, pool, world):
    kind = K.get("experiments")
    second = db.Pool(cfg.db_params(), size=1)
    try:
        with pool.tx() as tx:
            first = S._new_id(tx, kind)
            with second.tx() as tx2:
                tx2.run("SELECT set_config('lock_timeout', '2s', true)")
                other = S._new_id(tx2, kind)            # waited until the first transaction ended: lock_timeout fails it
            assert other > first
        assert not tx.out_of_step
    finally:
        second.close()


def test_a_failure_while_the_lock_is_held_retires_the_connection(pool, monkeypatch):
    kind = K.get("experiments")
    real = db.Tx.val

    def failing(self, sql, **params):
        if "nextval" in sql:
            raise RuntimeError("the database went away")
        return real(self, sql, **params)
    monkeypatch.setattr(db.Tx, "val", failing)
    try:
        with pool.tx() as tx:
            S._new_id(tx, kind)
    except RuntimeError:
        pass
    monkeypatch.setattr(db.Tx, "val", real)
    assert tx.out_of_step, "a connection still holding the session lock went back to the pool"
    with pool.tx() as tx:
        tx.run("SELECT set_config('lock_timeout', '2s', true)")
        assert S._new_id(tx, kind) > 0                  # nobody is left holding the lock
