# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A statement with values is prepared once per connection and run by name after that.

The unnamed way was three round trips a statement (parse, describe, bind and run) and a parse and a plan every time; the
record's row statement took 2.4 ms a call against 0.24 ms prepared. Proved here: the second run of the same text on the
same connection prepares nothing; the answers (rows, columns, the number of rows a change touched) are what they were; a
statement the database refuses is not kept, and the connection goes on; the cache keeps at most PREPARED_MOST."""
import pytest

from oap import db


def _prepares(monkeypatch):
    made = []
    real = db.pgn.Connection.prepare

    def wrap(self, sql):
        made.append(sql)
        return real(self, sql)
    monkeypatch.setattr(db.pgn.Connection, "prepare", wrap)
    return made


def test_the_same_text_is_prepared_once_and_answers_the_same(pool, world, monkeypatch):
    made = _prepares(monkeypatch)
    sql = "SELECT id, firstname FROM oap.users WHERE id = :id"
    with pool.tx(readonly=True) as tx:
        a = tx.one(sql, id=world.users["alice"])
        b = tx.one(sql, id=world.users["bob"])
        assert tx.val("SELECT count(*) FROM oap.users WHERE id = ANY(CAST(:ids AS int[]))",
                      ids=[world.users["alice"], world.users["bob"]]) == 2
    assert made.count(sql) <= 1                       # prepared before this test on this connection, or once here
    assert a["id"] == world.users["alice"] and b["id"] == world.users["bob"] and set(a) == {"id", "firstname"}
    with pool.tx(readonly=True) as tx:
        tx.one(sql, id=world.users["alice"])
        made.clear()
        for _ in range(3):
            tx.one(sql, id=world.users["bob"])
    assert sql not in made, "a known statement was prepared again on the same connection"


def test_a_change_still_says_how_many_rows_it_touched(pool, world):
    with pool.tx() as tx:
        n = tx.run("UPDATE oap.users SET firstname = firstname WHERE id = ANY(CAST(:ids AS int[]))",
                   ids=[world.users["alice"], world.users["bob"]])
        assert n == 2
        assert tx.run("UPDATE oap.users SET firstname = firstname WHERE id = :id", id=-1) == 0
        assert tx.run("SELECT 1") == 1                  # no values: the simple protocol, as before


def test_a_refused_statement_is_not_kept_and_the_connection_goes_on(pool):
    bad = "SELECT 1 / :z"
    with pytest.raises(db.DatabaseError):
        with pool.tx(readonly=True) as tx:
            tx.val(bad, z=0)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT :a + 1", a=1) == 2
        assert bad not in getattr(tx.con, "_oap_prepared", {})


def test_the_cache_is_bounded(pool, monkeypatch):
    monkeypatch.setattr(db, "PREPARED_MOST", 5)
    with pool.tx(readonly=True) as tx:
        for i in range(12):
            assert tx.val("SELECT :a + %d" % i, a=1) == 1 + i
        assert len(tx.con._oap_prepared) <= 5
