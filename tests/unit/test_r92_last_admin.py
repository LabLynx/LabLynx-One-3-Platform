# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R92 (2): the last-administrator rule. The platform refuses any change that would leave no active site
administrator without an end date, by every route that can make one, in the same transaction; two such changes at once
can't both pass. Runs against this file's own scratch database; touches no live system."""
import datetime as dt
import itertools
import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import errors, timefmt  # noqa: E402
from oap.audit import writer as audit  # noqa: E402
from oap.auth.principal import Principal  # noqa: E402
from oap.people import admin as A, lastadmin  # noqa: E402

_n = itertools.count(1)
FUTURE = dt.date(2999, 1, 1)


@pytest.fixture(autouse=True)
def only_mine(pool, world):
    """The scratch site's own administrator ('sys') holds an end date; each test starts with no other administrator."""
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET is_sysadmin = false WHERE is_sysadmin AND id <> :u", u=world.users["sys"])
        tx.run("UPDATE oap.users SET valid_until = :d, archived_at = NULL, deleted_at = NULL, validated = true WHERE id = :u",
               d=FUTURE, u=world.users["sys"])
        tx.run("UPDATE oap.memberships SET is_archived = false WHERE user_id = :u", u=world.users["sys"])
    yield


def admin(pool, world, until=None, teams=("A",)):
    """A new site administrator in the teams named; returns (id, headers)."""
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin, valid_until) "
                     "VALUES (:e, 'Last', 'Admin', true, true, :u) RETURNING id", e="la%d@example.com" % next(_n), u=until)
        for t in teams:
            tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=world.teams[t])
    return uid


def sysadmin_h(world):
    return world.h("sys")


def patch(client, world, uid, body):
    return client.patch("/api/v2/users/%d" % uid, json=body, headers=sysadmin_h(world))


def still_admin(pool, uid):
    with pool.tx(readonly=True) as tx:
        return bool(tx.val("SELECT is_sysadmin AND deleted_at IS NULL AND archived_at IS NULL AND validated "
                           "AND valid_until IS NULL FROM oap.users WHERE id = :u", u=uid))


def test_the_counts_say_active_and_without_end_date(pool, world):
    one = admin(pool, world)
    admin(pool, world, until=FUTURE)
    with pool.tx(readonly=True) as tx:
        # the scratch site's own administrator ('sys') holds an end date too
        assert lastadmin.counts(tx) == (3, 1)
        assert lastadmin.state(tx)["ok"] is True
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET is_sysadmin = false WHERE id = :u", u=one)
    with pool.tx(readonly=True) as tx:
        st = lastadmin.state(tx)
    assert st["ok"] is False and st["without_end_date"] == 0 and st["words"]


def test_an_end_dated_or_waiting_or_archived_administrator_is_not_the_one_that_remains(pool, world):
    past = admin(pool, world, until=dt.date(2000, 1, 1))
    waiting = admin(pool, world)
    archived = admin(pool, world)
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET validated = false WHERE id = :u", u=waiting)
        tx.run("UPDATE oap.users SET archived_at = now() WHERE id = :u", u=archived)
    with pool.tx(readonly=True) as tx:
        assert lastadmin.counts(tx) == (1, 0)         # only 'sys' is active, and it has an end date
    assert past


@pytest.mark.parametrize("body", [{"is_sysadmin": 0}, {"valid_until": "2999-02-02"}, {"validated": 0},
                                  {"action": "archive"}, {"action": "patchuser2team", "team": "{A}",
                                                          "target": "is_archived", "content": 1}])
def test_a_change_that_would_leave_no_permanent_administrator_is_refused_and_changes_nothing(client, pool, world, body):
    only = admin(pool, world)
    body = {k: (str(world.teams["A"]) if v == "{A}" else v) for k, v in body.items()}
    r = patch(client, world, only, body)
    assert r.status_code == 403, r.text
    assert "no active site administrator" in r.json()["message"]
    assert still_admin(pool, only)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.memberships WHERE user_id = :u AND is_archived", u=only) == 0


def test_the_same_changes_pass_when_another_permanent_administrator_remains(client, pool, world):
    admin(pool, world)
    second = admin(pool, world)
    assert patch(client, world, second, {"valid_until": "2999-02-02"}).status_code == 200
    assert patch(client, world, second, {"validated": 0}).status_code == 200
    assert patch(client, world, second, {"is_sysadmin": 0}).status_code == 200


def test_deleting_the_last_permanent_administrator_is_refused(client, pool, world):
    only = admin(pool, world)
    r = client.delete("/api/v2/users/%d" % only, headers=sysadmin_h(world))
    assert r.status_code == 403
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT deleted_at FROM oap.users WHERE id = :u", u=only) is None
        assert tx.val("SELECT count(*) FROM oap.memberships WHERE user_id = :u", u=only) == 1   # the delete rolled back whole


def test_archiving_the_team_of_the_last_permanent_administrator_is_refused(client, pool, world):
    only = admin(pool, world, teams=("B",))
    r = client.post("/api/v2/oap/teams/%d/archive" % world.teams["B"], json={"action": "archive", "confirm": "Team B"},
                    headers=sysadmin_h(world))
    assert r.status_code == 403, r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT is_archived FROM oap.memberships WHERE user_id = :u", u=only) is False
    other = admin(pool, world, teams=("B",))             # a second one, in another team, remains: it goes through
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=other, t=world.teams["A"])
    assert still_admin(pool, other)


def test_a_change_to_something_other_than_an_administrator_is_not_held_up(client, pool, world):
    # no administrator without an end date at all (a site as it was before this rule): changes elsewhere still pass
    r = client.patch("/api/v2/users/%d" % world.users["alice"], json={"validated": 1}, headers=sysadmin_h(world))
    assert r.status_code == 200


def _principal(world, uid):
    return Principal(user_id=uid, team_id=world.teams["A"], is_sysadmin=True)


def test_two_changes_at_once_cannot_both_pass(pool, world):
    x, y = admin(pool, world), admin(pool, world)
    actor_a = audit.Actor(kind="user", user_id=world.users["sys"])
    results = {}

    def second():
        try:
            with pool.tx() as tx:
                A.patch_user(tx, _principal(world, world.users["sys"]), actor_a, y, {"is_sysadmin": 0})
            results["second"] = "passed"
        except errors.OAPError as ex:
            results["second"] = ex.status if hasattr(ex, "status") else 403

    with pool.tx() as tx1:
        A.patch_user(tx1, _principal(world, world.users["sys"]), actor_a, x, {"is_sysadmin": 0})   # leaves y alone
        t = threading.Thread(target=second)
        t.start()
        time.sleep(0.8)
        assert t.is_alive()                  # the second waits at the rule's lock until the first has finished
    t.join(10)
    assert results["second"] != "passed"     # it then saw the first change and was refused
    assert still_admin(pool, y) and not still_admin(pool, x)


def test_overview_says_so_when_fewer_than_two_administrators_are_active(client, pool, world):
    r = client.get("/api/v2/oap/health", headers=sysadmin_h(world))
    st = r.json()["administrators"]
    assert r.status_code == 200 and st["ok"] is False and st["active"] == 1 and st["words"]
    admin(pool, world)
    st = client.get("/api/v2/oap/health", headers=sysadmin_h(world)).json()
    assert st["administrators"]["ok"] is True and st["ok"] is not None    # never part of the health answer's own ok


# ----------------------------------------------------------------------- install and update stop with no administrator
def _one_person(con, **cols):
    uid = con.run("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin, valid_until) "
                  "VALUES (:e, 'A', 'B', :v, :s, :u) RETURNING id", e="r92x%d@example.com" % next(_n),
                  v=cols.get("validated", True), s=cols.get("sysadmin", False), u=cols.get("until"))[0][0]
    t = con.run("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n="r92 team %d" % next(_n))[0][0]
    con.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=t)
    return uid


def test_an_update_of_an_installation_in_use_with_no_administrator_stops_before_changing_anything(base_params, tmp_path):
    import shutil
    from oap.db import connect, migrate, scratch
    earlier = tmp_path / "earlier"
    earlier.mkdir()
    for f in migrate.files():
        if f["version"] <= 27:
            shutil.copy(f["path"], str(earlier))
    with scratch.scratch(base_params, suffix="r92_%d" % os.getpid(), migrated=False) as name:
        params = scratch.params_for(base_params, name)
        assert migrate.migrate(params, directory=str(earlier), log=lambda *_: None) is not None
        con = connect(params)
        try:
            top = lambda: con.run("SELECT max(version) FROM oap.schema_migrations")[0][0]  # noqa: E731
            before = top()
            assert not migrate.no_active_administrator(con)                 # nobody yet: a first start, let through
            admin_id = _one_person(con, sysadmin=True)
            other = _one_person(con)
            assert not migrate.no_active_administrator(con)
            con.run("UPDATE oap.users SET is_sysadmin = false WHERE id = :u", u=admin_id)
            with pytest.raises(migrate.MigrationError, match="no active site administrator"):
                migrate.migrate(params, log=lambda *_: None)
            assert top() == before                                          # nothing was changed
            con.run("UPDATE oap.users SET is_sysadmin = true WHERE id = :u", u=other)
            assert migrate.migrate(params, log=lambda *_: None)             # an administrator: it updates
            assert top() > before
        finally:
            con.close()


def test_the_start_stops_when_an_installation_in_use_has_no_active_administrator(pool, world):
    from oap import settings as settings_mod, start
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET is_sysadmin = false WHERE is_sysadmin")
    with pytest.raises(start.NoAdministrator):
        start.run(settings_mod.Settings(), pool, lambda: b"x" * 32)
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET is_sysadmin = true WHERE id = :u", u=world.users["sys"])
    start.administrator_check(pool)              # one is active again: it goes on


# ------------------------------------------------------------------ a change to the sign-in settings checks the rule
def _checks(pool):
    with pool.tx(readonly=True) as tx:
        return [(r["new_value"], r["detail"]) for r in tx.all(
            "SELECT new_value, detail FROM oap.audit_events WHERE category = 'admin.rule_check' ORDER BY id")]


def test_each_change_to_the_sign_in_settings_checks_and_records_the_administrators(client, pool, world):
    n = len(_checks(pool))
    entity = "https://r92-%d.invalid/m" % next(_n)
    r = client.post("/api/v2/idps", json={"name": "R92", "entityid": entity}, headers=sysadmin_h(world))
    assert r.status_code in (200, 201), r.text
    got = _checks(pool)
    assert len(got) == n + 1 and got[-1][0] == "fewer" and got[-1][1]["without_end_date"] == 0   # it goes on, and says so
    admin(pool, world)
    admin(pool, world)
    idp_id = r.headers["Location"].rsplit("/", 1)[-1]
    assert client.patch("/api/v2/idps/%s" % idp_id, json={"name": "R92b"}, headers=sysadmin_h(world)).status_code == 200
    got = _checks(pool)
    assert len(got) == n + 2 and got[-1][0] == "ok"


# ------------------------------------------------------------------------------------------------ the handover check
def _handover_words(pool):
    from oap.people import handover
    with pool.tx(readonly=True) as tx:
        return [w for c, w in handover.database_problems(tx, {}) if c == "administrators"]


def _signed_in(pool, uid):
    with pool.tx() as tx:
        iid = tx.val("INSERT INTO oap.idps (name, entityid) VALUES ('h', :e) RETURNING id", e="https://r92h-%d.invalid/m" % next(_n))
        tx.run("INSERT INTO oap.user_identities (user_id, idp_id, name_id, email_at_idp) VALUES (:u, :i, 'x', 'x@example.com')",
               u=uid, i=iid)


def test_handover_needs_two_administrators_who_have_signed_in_and_one_without_an_end_date(pool, world):
    one = admin(pool, world)
    _signed_in(pool, one)
    assert "Fewer than two" in _handover_words(pool)[0]            # 'sys' has never signed in
    _signed_in(pool, world.users["sys"])
    assert _handover_words(pool) == []                             # two have signed in and one has no end date
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET valid_until = :d WHERE id = :u", d=FUTURE, u=one)
    assert "without an end date" in _handover_words(pool)[0]


def test_overview_shows_the_administrators_line_and_says_so_when_fewer_than_two():
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(here, "admin", "js", "overview.js"), encoding="utf-8") as fh:
        ov = fh.read()
    assert "health.administrators" in ov and "needs attention" in ov and "adminWarning" in ov
    assert "a.words" in ov


def test_refusing_the_last_permanent_administrator_is_refused_and_changes_nothing(client, pool, world):
    """#103 R113 (6): the refusal route (X-62) applies the rule; it passes when another permanent administrator remains."""
    only = admin(pool, world)
    r = client.post("/api/v2/oap/users/%d/refuse" % only, json={}, headers=sysadmin_h(world))
    assert r.status_code == 403, r.text
    assert "no active site administrator" in r.json()["message"]
    assert still_admin(pool, only)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.sessions WHERE user_id = :u AND revoked_at IS NOT NULL", u=only) == 0
    second = admin(pool, world)
    assert client.post("/api/v2/oap/users/%d/refuse" % second, json={}, headers=sysadmin_h(world)).status_code == 200
    assert not still_admin(pool, second)
