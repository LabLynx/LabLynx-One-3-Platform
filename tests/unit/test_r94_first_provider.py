# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R94, THE PROVIDER FOR FIRST SIGN-INS. While two or more identity providers are enabled, one of them is always
named. Turning off or removing the named one is refused unless the same request names another enabled one, or only one
would be left (that one is then named, in the same transaction). Changes made at the same time follow the same rule.
First start names the provider; a restore or a later start names the only enabled provider, and with two or more and no
valid choice stops before changing anything. Every change records its old and new value and who made it."""
import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import start  # noqa: E402
from oap.auth import binding as B  # noqa: E402

H = "/api/v2/idps/%d"


def _reset(pool, n, named=0):
    """Exactly n enabled providers (ids returned); the one at index `named` is named, or none when named is None."""
    with pool.tx() as tx:
        tx.run("UPDATE oap.idps SET enabled = false")
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=B.FIRST)
        ids = [tx.val("INSERT INTO oap.idps (name, entityid, enabled) VALUES (:n, :e, true) RETURNING id",
                      n="R94-%d" % i, e="https://r94-%d-%d.invalid/m" % (i, time.time_ns())) for i in range(n)]
        if named is not None and ids:
            tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=B.FIRST, v=str(ids[named]))
    return ids


def _state(pool):
    with pool.tx(readonly=True) as tx:
        return B.first_provider(tx), B.enabled_ids(tx)


def _events(pool):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT actor_user_id, old_value, new_value FROM oap.audit_events WHERE category = 'auth.binding' "
                      "AND target = 'first-provider' ORDER BY id")


def test_first_start_names_the_provider_it_enables(pool):
    """Runs on this module's own empty database, so it is first in the file: the step only acts while no provider exists."""
    from test_review_testcopy_findings import CERT, _doc, _entity
    with pool.tx(readonly=True) as tx:
        if tx.val("SELECT 1 FROM oap.idps"):
            pytest.skip("start's first step only runs on a platform with no provider at all")
    one = _doc(_entity("https://r94-first.test/idp", CERT, "https://r94-first.test/sso"))
    ids = start.sign_in_provider(pool, "https://r94-first.test/md", fetcher=lambda _u, allow_http=False: one)
    assert len(ids) == 1 and _state(pool) == (ids[0], ids[0:1])


def test_turning_off_the_named_one_with_two_others_enabled_is_refused_unless_another_is_named(client, world, pool):
    a, b, c = _reset(pool, 3)
    h = world.h("sys")
    r = client.patch(H % a, json={"enabled": 0}, headers=h)
    assert r.status_code == 400, r.text
    assert _state(pool) == (a, [a, b, c])                           # nothing changed
    r = client.patch(H % a, json={"enabled": 0, "first_sign_in_to": b}, headers=h)
    assert r.status_code == 200, r.text
    assert _state(pool) == (b, [b, c])
    ev = _events(pool)[-1]
    assert ev["actor_user_id"] == world.users["sys"] and (ev["old_value"], ev["new_value"]) == (str(a), str(b))
    # naming one that is not enabled is refused, and so is naming it on the one being turned off
    assert client.patch(H % b, json={"enabled": 0, "first_sign_in_to": a}, headers=h).status_code == 400
    assert client.patch(H % b, json={"enabled": 0, "first_sign_in": 1}, headers=h).status_code == 400
    assert _state(pool) == (b, [b, c])


def test_only_one_left_is_named_in_the_same_transaction(client, world, pool):
    a, b = _reset(pool, 2)
    h = world.h("sys")
    assert client.patch(H % a, json={"enabled": 0}, headers=h).status_code == 200      # one would be left: no name needed
    assert _state(pool) == (b, [b])
    with pool.tx(readonly=True) as tx:
        assert B.status(tx)["first_provider"] == b
    # the existing refusal to turn off or remove the only enabled one is unchanged
    assert client.patch(H % b, json={"enabled": 0}, headers=h).status_code == 400
    assert client.delete(H % b, headers=h).status_code == 400
    assert _state(pool) == (b, [b])


def test_removing_the_named_one(client, world, pool):
    a, b, c = _reset(pool, 3)
    h = world.h("sys")
    assert client.delete(H % a, headers=h).status_code == 400
    assert _state(pool) == (a, [a, b, c]) and client.get(H % a, headers=h).status_code == 200
    assert client.delete((H % a) + "?first_sign_in_to=%d" % c, headers=h).status_code == 204
    assert _state(pool) == (c, [b, c])
    assert client.delete(H % c + "?first_sign_in_to=%d" % b, headers=h).status_code == 204      # one left
    assert _state(pool) == (b, [b])


def test_a_named_one_is_never_cleared_and_enabling_a_second_leaves_it(client, world, pool):
    (a,) = _reset(pool, 1)
    h = world.h("sys")
    assert client.patch(H % a, json={"first_sign_in": 0}, headers=h).status_code == 400
    r = client.post("/api/v2/idps", json={"name": "R94-new", "entityid": "https://r94-new-%d.invalid/m" % time.time_ns(),
                                          "enabled": 1}, headers=h)
    assert r.status_code == 201, r.text
    assert _state(pool)[0] == a and len(_state(pool)[1]) == 2      # adding another does not change it


def test_one_enabled_with_none_named_is_named_by_any_change(client, world, pool):
    (a,) = _reset(pool, 1, named=None)
    assert _state(pool) == (None, [a])
    assert client.patch(H % a, json={"name": "renamed"}, headers=world.h("sys")).status_code == 200
    assert _state(pool) == (None, [a])                    # a change that touches neither the set nor the name is left alone
    r = client.post("/api/v2/idps", json={"name": "R94-new", "entityid": "https://r94-n2-%d.invalid/m" % time.time_ns(),
                                          "enabled": 1}, headers=world.h("sys"))
    assert r.status_code == 400                          # two enabled and no valid choice: name one first
    assert client.patch(H % a, json={"first_sign_in": 1}, headers=world.h("sys")).status_code == 200
    assert _state(pool) == (a, [a])


def test_the_command_cannot_clear_it_or_name_one_that_is_off(world, pool):
    a, b = _reset(pool, 2)
    with pool.tx() as tx:
        off = tx.val("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('off', :e, false) RETURNING id",
                     e="https://r94-off-%d.invalid/m" % time.time_ns())
    for target in (None, off):
        with pool.tx() as tx:
            with pytest.raises(B.BindingError):
                B.set_first_provider(tx, target, world.users["sys"])
    assert _state(pool)[0] == a
    with pool.tx() as tx:
        B.set_first_provider(tx, b, world.users["sys"])
    assert _state(pool)[0] == b


def test_two_changes_at_the_same_time_follow_the_rule(client, world, pool):
    """Each change takes the one lock before it reads: a request waits while another change holds it, and then judges
    the state that change left. Two requests that each turn off one of the two enabled providers cannot both pass."""
    a, b = _reset(pool, 2)
    h = world.h("sys")
    results = {}

    def go(key, pid, body):
        results[key] = client.patch(H % pid, json=body, headers=h).status_code

    holder = pool.tx()
    tx = holder.__enter__()
    B.lock(tx)                                            # another change is in progress
    t1 = threading.Thread(target=go, args=("first", a, {"enabled": 0, "first_sign_in_to": b}))
    t1.start()
    time.sleep(0.8)
    assert t1.is_alive() and not results                  # waiting for the lock, not deciding on the old state
    holder.__exit__(None, None, None)
    t1.join(10)
    assert results == {"first": 200}
    # and the second, made at the same time as a first would have been, is judged on what the first left
    assert client.patch(H % b, json={"enabled": 0}, headers=h).status_code == 400
    assert _state(pool) == (b, [b])


def test_concurrent_requests_leave_one_enabled_and_named(client, world, pool):
    h = world.h("sys")
    for _ in range(3):
        a, b = _reset(pool, 2)
        out = []
        ts = [threading.Thread(target=lambda p=p, bd=bd: out.append(client.patch(H % p, json=bd, headers=h).status_code))
              for p, bd in ((a, {"enabled": 0, "first_sign_in_to": b}), (b, {"enabled": 0}))]
        [t.start() for t in ts]
        [t.join(15) for t in ts]
        named, enabled = _state(pool)
        assert len(enabled) == 1 and named == enabled[0] and sorted(out) in ([200, 400], [200, 200])


def test_every_change_records_old_and_new_and_who(client, world, pool):
    a, b = _reset(pool, 2)
    n = len(_events(pool))
    assert client.patch(H % b, json={"first_sign_in": 1}, headers=world.h("sys")).status_code == 200
    assert client.patch(H % a, json={"enabled": 0}, headers=world.h("sys")).status_code == 200      # b stays named, no row
    ev = _events(pool)[n:]
    assert len(ev) == 1 and ev[0]["actor_user_id"] == world.users["sys"] and (ev[0]["old_value"], ev[0]["new_value"]) == (str(a), str(b))
    c, d = _reset(pool, 2)
    n = len(_events(pool))
    assert client.patch(H % c, json={"enabled": 0}, headers=world.h("sys")).status_code == 200      # d named automatically
    ev = _events(pool)[n:]
    assert len(ev) == 1 and ev[0]["actor_user_id"] == world.users["sys"] and (ev[0]["old_value"], ev[0]["new_value"]) == (str(c), str(d))


def test_a_metadata_refresh_changes_neither_the_enabled_set_nor_the_name(pool):
    from oap.people import idp_refresh
    a, b = _reset(pool, 2)
    with pool.tx() as tx:
        sid = tx.val("INSERT INTO oap.idp_sources (url) VALUES ('https://r94-src.invalid/md') RETURNING id")
        tx.run("UPDATE oap.idps SET source_id = :s WHERE id = :a", s=sid, a=a)
    import inspect
    src = inspect.getsource(idp_refresh)
    assert "enabled = true" not in src and "SET enabled" not in src          # a refresh never turns a provider on or off
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.idp_sources WHERE id = :s", s=sid)           # the source goes: its providers stay
    assert _state(pool) == (a, [a, b])


# ------------------------------------------------------------------------------- first start, restore, update
def test_start_names_the_only_enabled_provider_and_changes_nothing_when_valid(pool):
    (a,) = _reset(pool, 1, named=None)
    assert start.first_provider_check(pool) == a and _state(pool) == (a, [a])
    n = len(_events(pool))
    assert start.first_provider_check(pool) == a and len(_events(pool)) == n      # on every start; nothing new
    ids = _reset(pool, 3, named=1)
    assert start.first_provider_check(pool) == ids[1]


def test_start_stops_with_two_and_no_valid_choice_before_changing_anything(pool, world):
    a, b = _reset(pool, 2, named=None)
    with pytest.raises(start.ChoiceNeeded):
        start.first_provider_check(pool)
    from oap import settings as settings_mod
    before = len(_events(pool))
    with pytest.raises(start.ChoiceNeeded):
        start.run(settings_mod.Settings(), pool, lambda: b"x" * 32)                   # no later step runs
    assert _state(pool) == (None, [a, b]) and len(_events(pool)) == before
    # a named provider that is not enabled is no valid choice either
    with pool.tx() as tx:
        gone = tx.val("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('g', :e, false) RETURNING id",
                      e="https://r94-g-%d.invalid/m" % time.time_ns())
        tx.run("UPDATE oap.site_config SET value = :v WHERE name = :n", v=str(gone), n=B.FIRST) if tx.val(
            "SELECT 1 FROM oap.site_config WHERE name = :n", n=B.FIRST) else tx.run(
            "INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=B.FIRST, v=str(gone))
    with pytest.raises(start.ChoiceNeeded):
        start.first_provider_check(pool)
    with pool.tx() as tx:                                                             # the administrator chooses
        B.set_first_provider(tx, a, world.users["sys"])
    assert start.first_provider_check(pool) == a


def test_an_update_with_two_enabled_and_no_valid_choice_stops_before_changing_anything(base_params, tmp_path):
    """The update is `oap migrate`: a database that already has two enabled providers and no named one is not touched
    until a site administrator names one; with a valid name (or one provider) it updates."""
    import shutil
    from oap.db import connect, migrate, scratch
    earlier = tmp_path / "earlier"
    earlier.mkdir()
    for f in migrate.files():
        if f["version"] <= 27:
            shutil.copy(f["path"], str(earlier))
    with scratch.scratch(base_params, suffix="r94_%d" % os.getpid(), migrated=False) as name:
        params = scratch.params_for(base_params, name)
        migrate.migrate(params, directory=str(earlier), log=lambda *_: None)
        con = connect(params)
        try:
            ids = [con.run("INSERT INTO oap.idps (name, entityid, enabled) VALUES (:n, :e, true) RETURNING id",
                           n="u%d" % i, e="https://r94-up-%d.invalid/m" % i)[0][0] for i in range(2)]
            top = lambda: con.run("SELECT max(version) FROM oap.schema_migrations")[0][0]  # noqa: E731
            before = top()
            with pytest.raises(migrate.MigrationError, match="names? one|named|name one"):
                migrate.migrate(params, log=lambda *_: None)
            assert top() == before                                          # nothing was changed
            con.run("INSERT INTO oap.site_config (name, value) VALUES ('signin_first_provider', :v)", v=str(ids[1]))
            assert migrate.migrate(params, log=lambda *_: None)             # a valid choice: it updates
            assert top() > before
        finally:
            con.close()
