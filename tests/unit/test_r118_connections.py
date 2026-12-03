# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Database connections and current data (#103 R118).

(1) The small questions of one request share one connection. (2) A lost connection is replaced without an error when nothing
would be repeated: a read, or a transaction that has only read. A write that might be repeated is never run again, and the
request says it isn't known whether it finished. (3) Each read that is not part of a transaction ends where it began, so a
later request never uses an older view; a read inside a transaction keeps that transaction's own view. (4) What a person's
teams cost the platform is the same however many teams and labs they have (the one answer in this repository that gives
a person's teams, which Core reads to decide on the Dashboard tab, #18 R67). Core opens no connection to the database
(oap/ holds the only one: tools/check_oap_api_boundary.py).

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import pytest

from oap import db, errors


def _pid(tx):
    return tx.val("SELECT pg_backend_pid()")


def _kill(pool, pid):
    other = db.connect(pool.params)
    try:
        other.run("SELECT pg_terminate_backend(:p)", p=pid)
    finally:
        other.close()


def _probe(pool, name):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=name)


# ------------------------------------------------------------------------------------------- (1) one connection
def test_the_transactions_of_one_request_share_one_connection(pool):
    with pool.request() as sc:
        pids = []
        for _ in range(4):
            with pool.tx(readonly=True) as tx:
                pids.append(_pid(tx))
        assert len(set(pids)) == 1 and sc.checkouts == 1


def test_a_transaction_inside_another_takes_its_own_connection_and_both_work(pool):
    with pool.request() as sc:
        with pool.tx(readonly=True) as outer:
            inner_pid = None
            with pool.tx(readonly=True) as inner:
                inner_pid = _pid(inner)
            assert inner_pid != _pid(outer)
            assert outer.val("SELECT 1") == 1


def test_a_request_through_the_app_takes_one_connection_for_all_its_questions(client, world):
    pool = client.app.state.pool
    taken = []
    real = pool._get
    pool._get = lambda: (taken.append(1), real())[1]
    try:
        # more than one transaction is made for this answer (who is asking; the answer; the refused-try and warning checks)
        assert client.get("/api/v2/oap/session", headers=world.h("alice")).status_code == 200
    finally:
        pool._get = real
    assert len(taken) == 1


def test_a_connection_a_request_used_goes_back_to_the_pool_when_it_ends(pool):
    before = pool._idle.qsize()
    with pool.request():
        with pool.tx(readonly=True) as tx:
            tx.val("SELECT 1")
        assert pool._idle.qsize() == max(before - 1, 0) or before == 0
    assert pool._idle.qsize() >= 1


# ------------------------------------------------------------------------------------------- (2) a lost connection
def test_a_read_whose_connection_is_lost_is_run_again_on_a_new_one_with_no_error(pool):
    before = pool.reconnects
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT 1") == 1
        _kill(pool, _pid(tx))
        assert tx.val("SELECT 2") == 2                      # the statement the loss stopped, run again
        assert tx.val("SELECT 3") == 3
    assert pool.reconnects == before + 1


def test_a_lost_connection_at_the_end_of_a_read_is_no_error(pool):
    with pool.tx(readonly=True) as tx:
        tx.val("SELECT 1")
        _kill(pool, _pid(tx))
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT 4") == 4


def test_a_writing_transaction_that_has_only_read_so_far_gets_a_new_connection(pool):
    with pool.tx() as tx:
        tx.val("SELECT 1")
        _kill(pool, _pid(tx))
        assert tx.val("SELECT 2") == 2
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('r118_plain', 'x')")
    assert _probe(pool, "r118_plain") == "x"


def test_a_write_lost_with_the_connection_is_never_repeated_and_the_request_says_it_isnt_known(pool):
    with pytest.raises(errors.OAPError) as e:
        with pool.tx() as tx:
            tx.run("INSERT INTO oap.site_config (name, value) VALUES ('r118_a', '1')")
            _kill(pool, _pid(tx))
            tx.run("INSERT INTO oap.site_config (name, value) VALUES ('r118_b', '1')")
    assert e.value.status == 503 and e.value.message == errors.WRITE_NOT_KNOWN
    assert _probe(pool, "r118_a") is None and _probe(pool, "r118_b") is None       # nothing was saved, nothing repeated


def test_a_connection_lost_before_the_commit_of_a_write_says_it_isnt_known_and_saves_nothing_twice(pool):
    with pytest.raises(errors.OAPError) as e:
        with pool.tx() as tx:
            tx.run("INSERT INTO oap.site_config (name, value) VALUES ('r118_c', '1')")
            _kill(pool, _pid(tx))
    assert e.value.message == errors.WRITE_NOT_KNOWN
    assert _probe(pool, "r118_c") is None


def test_a_write_as_the_first_statement_is_not_run_again_either(pool):
    calls = []
    real = db.Tx._exec_once
    with pytest.raises(errors.OAPError) as e:
        with pool.tx() as tx:
            _kill(pool, _pid(tx))
            db.Tx._exec_once = lambda self, sql, params: (calls.append(sql), real(self, sql, params))[1]
            tx.run("INSERT INTO oap.site_config (name, value) VALUES ('r118_d', '1')")
    db.Tx._exec_once = real
    assert e.value.message == errors.WRITE_NOT_KNOWN and len(calls) == 1 and _probe(pool, "r118_d") is None


def test_a_lock_held_is_not_silently_given_up_by_a_new_connection(pool):
    with pytest.raises(errors.OAPError) as e:
        with pool.tx() as tx:
            tx.val("SELECT 1 FROM oap.site_config WHERE name = 'read_only' FOR UPDATE")
            _kill(pool, _pid(tx))
            tx.val("SELECT 2")
    assert e.value.status == 503 and e.value.message != errors.WRITE_NOT_KNOWN        # nothing was written


def test_the_not_known_answer_reaches_the_person_as_a_503_with_its_own_words(client, world):
    from oap.api.platform import additions
    pool = client.app.state.pool
    real = pool.tx

    def broken(readonly=False, repeatable=False):
        raise errors.write_not_known()
    pool.tx = broken
    try:
        r = client.post("/api/v2/oap/notices/seen", headers=world.h("alice"), json={"ids": [1]})
    finally:
        pool.tx = real
    assert r.status_code == 503 and r.json()["message"] == errors.WRITE_NOT_KNOWN


# ------------------------------------------------------------------------------------------- (3) current data
def test_a_read_outside_a_transaction_leaves_no_open_transaction_and_a_later_request_sees_new_data(pool):
    other = db.connect(pool.params)
    try:
        with pool.request():
            with pool.tx(readonly=True) as tx:
                pid = _pid(tx)
                assert tx.val("SELECT value FROM oap.site_config WHERE name = 'r118_fresh'") is None
            other.run("INSERT INTO oap.site_config (name, value) VALUES ('r118_fresh', 'new')")
            state = other.run("SELECT state FROM pg_stat_activity WHERE pid = :p", p=pid)[0][0]
            assert state == "idle"                                   # not 'idle in transaction': no old view is held
            with pool.tx(readonly=True) as tx:
                assert _pid(tx) == pid and tx.val("SELECT value FROM oap.site_config WHERE name = 'r118_fresh'") == "new"
    finally:
        other.close()


def test_a_read_inside_a_transaction_keeps_that_transactions_own_view(pool):
    other = db.connect(pool.params)
    try:
        with pool.tx(readonly=True, repeatable=True) as tx:
            assert tx.val("SELECT value FROM oap.site_config WHERE name = 'r118_view'") is None
            other.run("INSERT INTO oap.site_config (name, value) VALUES ('r118_view', 'later')")
            assert tx.val("SELECT value FROM oap.site_config WHERE name = 'r118_view'") is None    # its own view
        assert _probe(pool, "r118_view") == "later"
    finally:
        other.close()


def test_a_repeatable_read_that_lost_its_connection_after_a_statement_does_not_pretend_to_keep_its_view(pool):
    with pytest.raises(errors.OAPError) as e:
        with pool.tx(readonly=True, repeatable=True) as tx:
            tx.val("SELECT 1")
            _kill(pool, _pid(tx))
            tx.val("SELECT 2")
    assert e.value.status == 503


# ------------------------------------------------------------------------------------------- (4) the Dashboard decision
def _statements(client, headers, url):
    counted = []
    real = db.Tx._exec_once
    db.Tx._exec_once = lambda self, sql, params: (counted.append(sql), real(self, sql, params))[1]
    try:
        r = client.get(url, headers=headers)
    finally:
        db.Tx._exec_once = real
    assert r.status_code == 200, r.text
    return len(counted), r.json()


def test_what_a_persons_teams_cost_is_the_same_however_many_teams_they_have(client, pool, world):
    from oap.auth import apikeys
    pepper = apikeys.read_pepper(client.app.state.settings.api_key_pepper_file)
    keys = {}
    with pool.tx() as tx:
        for n in (1, 12):
            uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, 'T', 'T', true) RETURNING id",
                         e="teams%d@example.com" % n)
            teams = [tx.val("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n="R118 %d-%d" % (n, i))
                     for i in range(n)]
            for t in teams:
                tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=t)
            _kid, keys[n] = apikeys.create(tx, pepper, uid, teams[0], "r118", can_write=False)
    for url in ("/api/v2/oap/session", "/api/v2/users/me"):
        counts = {}
        for n, key in keys.items():
            counts[n], _answer = _statements(client, {"Authorization": key}, url)
        assert counts[1] == counts[12], (url, counts)


def test_a_connection_killed_in_the_middle_of_a_request_does_not_show_in_its_answer(client, world):
    pool = client.app.state.pool
    real, seen, before = db.Tx._exec_once, [], pool.reconnects

    def killing(self, sql, params):
        seen.append(sql)
        if len(seen) == 2:                                   # the second statement of the request
            _kill(pool, _pid(self))
        return real(self, sql, params)
    db.Tx._exec_once = killing
    try:
        r = client.get("/api/v2/oap/session", headers=world.h("alice"))
    finally:
        db.Tx._exec_once = real
    assert r.status_code == 200 and r.json()["userid"] == world.users["alice"], r.text
    assert pool.reconnects == before + 1
