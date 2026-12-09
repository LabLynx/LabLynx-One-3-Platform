# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The installation write lock (#103 R115): one general time, 'writes allowed until', set only by Core's write-lock
credential; with no time, or once it has passed, every change is refused for every credential, while reads, the routes
of R115 (3) and the account and sign-in list of (3a) still work. Every catalog entry carries its mark (R115 (9)). Runs
against this file's own scratch database; touches no live system."""
import datetime as dt
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conftest import open_write_lock, write_lock_token  # noqa: E402
from oap import cli, writelock  # noqa: E402
from oap.api import deps  # noqa: E402
from oap.auth import apikeys, grants, sessions, signup  # noqa: E402
from oap.worker import jobs as jobs_mod  # noqa: E402

UTC = dt.timezone.utc
HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LOCKED = writelock.LOCKED_MESSAGE
PATH = "/api/v2/oap/installation-write-lock"


class FakeClock(writelock.Clock):
    def __init__(self, wall=None, mono=1000.0, boot="boot-1"):
        self._wall = wall or dt.datetime.now(UTC)
        self._mono = mono
        self._boot = boot

    def wall(self):
        return self._wall

    def mono(self):
        return self._mono

    def boot(self):
        return self._boot

    def step(self, seconds, wall=True):
        self._mono += seconds
        if wall:
            self._wall += dt.timedelta(seconds=seconds)


def _core(cfg):
    return {"Authorization": "Bearer " + write_lock_token(cfg)}


def _lock_now(client, cfg):
    n = client.get(PATH, headers=_core(cfg)).json()["number"]
    r = client.put(PATH, headers=_core(cfg), json={"writes_until": "now", "number": n})
    assert r.status_code == 200 and r.json()["locked"] is True, r.text


@pytest.fixture
def locked(client, cfg):
    _lock_now(client, cfg)
    yield
    open_write_lock(cfg)


def _session(client, pool, cfg, world, who, team):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users[who], world.teams[team])
    token = client.get("/api/v2/oap/session", cookies={sessions.COOKIE: cookie}).json()["csrf_token"]
    return {"cookies": {sessions.COOKIE: cookie}, "headers": {"X-CSRF-Token": token, "Origin": "http://testserver"}}


def _as(client, s, method, path, body=None):
    return client.request(method, path, json=body, cookies=s["cookies"], headers=s["headers"])


def _refused(r):
    return r.status_code == 403 and r.json().get("message") == LOCKED


def _new_user(client, world, email):
    r = client.post("/api/v2/users", headers=world.h("sys"), json={"email": email, "firstname": "N", "lastname": "U",
                                                                   "team": world.teams["A"], "usergroup": 4})
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[1])


# ------------------------------------------------------------------------------------------------ (1) and (2)
def test_a_new_installation_starts_locked(cfg, pool):
    """Migration 0028 makes the row with no time: locked, before any credential exists."""
    from oap.db import scratch
    import contextlib
    with contextlib.ExitStack() as st:
        name = st.enter_context(scratch.scratch(cfg.db_params(), suffix="wl_new_%d" % os.getpid()))
        from oap import db, settings as settings_mod
        c2 = settings_mod.Settings(database_url="postgresql:///%s" % name, write_lock_record_file="")
        params = dict(cfg.db_params(), database=name)
        p2 = db.Pool(params, size=1)
        st.callback(p2.close)
        row, ev = writelock.state(p2, c2)
        assert row["writes_until"] is None and row["credential_id"] is None
        assert ev["locked"] and ev["why"] == "no time"


def test_every_credential_is_bound_and_reads_still_work(client, pool, cfg, world, locked):
    rec = {"title": "locked?"}
    for who in ("alice", "sys", "admin"):
        r = client.post("/api/v2/experiments", headers=world.h(who), json=rec)
        assert _refused(r), (who, r.status_code, r.text)
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET write_exempt = true WHERE id = :u", u=world.users["bob"])
    try:
        assert _refused(client.post("/api/v2/experiments", headers=world.h("bob"), json=rec))
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET write_exempt = false WHERE id = :u", u=world.users["bob"])
    s = _session(client, pool, cfg, world, "sys", "C")
    assert _refused(_as(client, s, "PATCH", "/api/v2/teams/%d" % world.teams["A"], {"name": "x"}))
    assert _refused(_as(client, s, "DELETE", "/api/v2/users/%d" % world.users["out"]))
    assert _refused(_as(client, s, "PUT", "/api/v2/oap/identifier-scope", {}))
    # Reads, and the POST reads, still work.
    assert client.get("/api/v2/experiments", headers=world.h("alice")).status_code == 200
    assert client.post("/api/v2/oap/query", headers=world.h("alice"), json={"kind": "experiments"}).status_code != 403
    with pool.tx(readonly=True) as tx:
        n = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'write_lock.refused'")
    assert n >= 5


def test_the_routes_of_3_still_work_while_locked(client, pool, cfg, world, locked):
    s = _session(client, pool, cfg, world, "alice", "A")
    assert _as(client, s, "PATCH", "/api/v2/oap/session", {"team": world.teams["A"]}).status_code == 200
    r = client.post("/api/v2/exports", headers=world.h("alice"), json={"format": "json", "experiments": []})
    assert not _refused(r), r.text
    assert _as(client, s, "DELETE", "/api/v2/oap/sessions").status_code < 400
    assert _as(client, s, "DELETE", "/api/v2/oap/session").status_code < 400


def test_the_window_ending_is_audited_once(client, pool, cfg, world, locked):
    for _ in range(3):
        assert _refused(client.post("/api/v2/experiments", headers=world.h("alice"), json={"title": "x"}))
    with pool.tx(readonly=True) as tx:
        until = tx.val("SELECT writes_until FROM oap.write_lock")
        n = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'write_lock.ended' AND old_value = :o",
                   o=writelock._iso(until))
    assert n == 1


# ------------------------------------------------------------------------------------------------------ (4)
def test_only_cores_credential_reads_and_sets_the_time(client, pool, cfg, world):
    for h in (world.h("sys"), world.h("sys_site"), {"Authorization": "Bearer oapwl_1_nope"}, {}):
        assert client.get(PATH, headers=h).status_code == 403
        assert client.put(PATH, headers=h, json={"writes_until": "now", "number": "x"}).status_code == 403
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'write_lock.set_refused'") >= 8
    r = client.get(PATH, headers=_core(cfg))
    assert r.status_code == 200 and set(r.json()) == {"writes_until", "locked", "number"}
    assert r.headers["cache-control"] == "no-store"


def test_the_number_is_one_use_and_the_newest_only(client, pool, cfg, world):
    h = _core(cfg)
    first = client.get(PATH, headers=h).json()["number"]
    second = client.get(PATH, headers=h).json()["number"]
    far = "2998-01-01T00:00:00Z"
    assert client.put(PATH, headers=h, json={"writes_until": far, "number": first}).status_code == 403   # old
    second = client.get(PATH, headers=h).json()["number"]
    assert client.put(PATH, headers=h, json={"writes_until": far}).status_code == 403                    # none
    second = client.get(PATH, headers=h).json()["number"]
    assert client.put(PATH, headers=h, json={"writes_until": far, "number": second}).status_code == 200
    assert client.put(PATH, headers=h, json={"writes_until": far, "number": second}).status_code == 403  # used
    n = client.get(PATH, headers=h).json()["number"]
    assert client.put(PATH, headers=h, json={"writes_until": far, "number": n, "note": "x" * 201}).status_code == 400
    assert client.put(PATH, headers=h, json={"writes_until": far, "number": n, "other": 1}).status_code == 400
    open_write_lock(cfg)


def test_a_late_set_and_the_issue_time_rules(pool, cfg, world):
    num = writelock.parse_token(write_lock_token(cfg))[0]
    clock = FakeClock()
    later = (clock.wall() + dt.timedelta(days=400)).isoformat()
    n = writelock.read_for_core(pool, cfg, num, clock)["number"]
    clock.step(26)                              # an earlier time has no such limit
    earlier = (clock.wall() + dt.timedelta(days=1)).isoformat()
    assert writelock.set_by_core(pool, cfg, num, {"writes_until": earlier, "number": n}, clock)["locked"] is False
    n = writelock.read_for_core(pool, cfg, num, clock)["number"]
    clock.step(26)
    with pytest.raises(Exception) as e:          # a later time more than 25 s after its number
        writelock.set_by_core(pool, cfg, num, {"writes_until": later, "number": n}, clock)
    assert "25 seconds" in str(getattr(e.value, "description", "") or e.value)
    issued = clock.wall() - dt.timedelta(seconds=5)
    n = writelock.read_for_core(pool, cfg, num, clock)["number"]
    clock.step(3)
    writelock.set_by_core(pool, cfg, num, {"writes_until": later, "issued_at": issued.isoformat(), "number": n}, clock)
    with pool.tx(readonly=True) as tx:
        row = tx.one(writelock.ROW)
    assert row["last_issue_at"] == issued and row["latest_seen"] == issued
    n = writelock.read_for_core(pool, cfg, num, clock)["number"]
    old = (issued - dt.timedelta(minutes=1)).isoformat()      # replaying an older answer never unlocks
    with pytest.raises(Exception):
        writelock.set_by_core(pool, cfg, num, {"writes_until": later, "issued_at": old, "number": n}, clock)
    n = writelock.read_for_core(pool, cfg, num, clock)["number"]
    clock2 = FakeClock(wall=clock.wall(), mono=5.0, boot="boot-2")   # a server restart: the 25 s can't be counted
    with pytest.raises(Exception):
        writelock.set_by_core(pool, cfg, num, {"writes_until": later, "issued_at": issued.isoformat(), "number": n},
                              clock2)
    open_write_lock(cfg)


# ------------------------------------------------------------------------------------------------------ (6)
def test_the_protected_record_decides_and_a_restore_ends_every_credential(client, pool, cfg, world):
    assert not writelock.is_locked(pool, cfg)
    saved = open(cfg.write_lock_record_file).read()
    rc = cli.write_lock_before_restore(cfg)
    assert rc == 0
    assert writelock.is_locked(pool, cfg)
    assert client.get(PATH, headers=_core(cfg)).status_code == 403          # the ended credential is refused
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT writes_until FROM oap.write_lock") is None
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'write_lock.cleared'") >= 1
    # Putting the old record back doesn't bring the time back: the value was cleared.
    with open(cfg.write_lock_record_file, "w") as fh:
        fh.write(saved)
    assert writelock.is_locked(pool, cfg)
    open_write_lock(cfg)
    assert not writelock.is_locked(pool, cfg)
    os.rename(cfg.write_lock_record_file, cfg.write_lock_record_file + ".gone")
    try:
        assert writelock.is_locked(pool, cfg)                               # a missing record locks
    finally:
        os.rename(cfg.write_lock_record_file + ".gone", cfg.write_lock_record_file)
    open_write_lock(cfg)


def _put_back(cfg, saved):
    with open(cfg.write_lock_record_file, "w") as fh:
        fh.write(saved)
    open_write_lock(cfg)


def _row_now(pool):
    with pool.tx(readonly=True) as tx:
        return tx.one("SELECT writes_until, nonce_hash FROM oap.write_lock WHERE id = 1")


def test_the_restore_procedure_locks_the_installation_itself_before_anything_is_restored(client, pool, cfg, world, capsys):
    """R115 (6): the procedure's first step applies the write lock to the running installation: the time is cleared at
    once, with its audit entry, and no write is accepted from then on, before any restore or any later request."""
    open_write_lock(cfg)
    saved = open(cfg.write_lock_record_file).read()
    client.get(PATH, headers=_core(cfg))                       # leaves a one-use number in force
    assert _row_now(pool)["writes_until"] is not None and _row_now(pool)["nonce_hash"] is not None
    assert cli.write_lock_before_restore(cfg) == 0
    said = json.loads(capsys.readouterr().out)
    assert said["locked"] is True and said["locked_in_database"] is True
    row = _row_now(pool)
    assert row["writes_until"] is None and row["nonce_hash"] is None          # no request in between made it so
    with pool.tx(readonly=True) as tx:
        why = tx.val("SELECT detail->>'why' FROM oap.audit_events WHERE category = 'write_lock.cleared' "
                     "ORDER BY id DESC LIMIT 1")
    assert "manual restore" in why
    r = client.post("/api/v2/experiments", headers=world.h("alice"), json={"title": "x"})
    assert _refused(r), r.text
    # the database a restore puts back may hold an open window: no credential is current, so it stays locked
    with pool.tx() as tx:
        tx.run("UPDATE oap.write_lock SET writes_until = '2999-01-01Z'")
    assert writelock.is_locked(pool, cfg)
    assert _refused(client.post("/api/v2/experiments", headers=world.h("alice"), json={"title": "x"}))
    _put_back(cfg, saved)


def test_the_lock_comes_before_the_credentials_are_ended(pool, cfg, world, capsys, monkeypatch):
    """If the protected record can't be changed, the installation is locked anyway and the step says it failed; if the
    database can't be reached, every credential is still ended and the step says the lock wasn't applied there."""
    open_write_lock(cfg)
    saved = open(cfg.write_lock_record_file).read()
    monkeypatch.setattr(writelock, "end_every_credential", lambda path: (_ for _ in ()).throw(OSError("read-only folder")))
    assert cli.write_lock_before_restore(cfg) == 1
    assert _row_now(pool)["writes_until"] is None
    monkeypatch.undo()
    _put_back(cfg, saved)
    gone = type(cfg)(**{**cfg.__dict__, "database_url": "postgresql:///oap_no_such_database"})
    assert cli.write_lock_before_restore(gone) == 1
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["locked_in_database"] is False and out["ended"]
    assert writelock.read_record(cfg.write_lock_record_file)["current"] is None
    _put_back(cfg, saved)


def test_the_clock_rule(pool, cfg, world):
    num = writelock.parse_token(write_lock_token(cfg))[0]
    clock = FakeClock()
    until = clock.wall() + dt.timedelta(hours=1)
    n = writelock.read_for_core(pool, cfg, num, clock)["number"]
    writelock.set_by_core(pool, cfg, num, {"writes_until": until.isoformat(), "number": n}, clock)
    assert not writelock.state(pool, cfg, clock)[1]["locked"]
    # The counter moves the latest time seen: a clock moved back while counting neither opens nor closes the lock.
    clock.step(2 * 3600, wall=False)
    assert writelock.state(pool, cfg, clock)[1]["why"] == "ended"
    clock._wall -= dt.timedelta(days=1)
    assert writelock.state(pool, cfg, clock)[1]["locked"]
    # Core sets a new time; then a server restart with the clock more than a minute behind waits, keeping the time.
    clock = FakeClock(wall=clock._wall + dt.timedelta(days=1, hours=2), mono=10.0, boot="boot-a")
    until = clock.wall() + dt.timedelta(days=2)
    n = writelock.read_for_core(pool, cfg, num, clock)["number"]
    writelock.set_by_core(pool, cfg, num, {"writes_until": until.isoformat(), "number": n}, clock)
    writelock.state(pool, cfg, clock)
    restarted = FakeClock(wall=clock.wall() - dt.timedelta(hours=3), mono=1.0, boot="boot-b")
    row, ev = writelock.state(pool, cfg, restarted)
    assert ev["locked"] and ev["why"] == "waiting" and row["writes_until"] == until
    # It keeps counting; when the clock is right again, the lock ends.
    restarted._wall = row["latest_seen"] + dt.timedelta(seconds=30)
    restarted.step(40, wall=False)
    row, ev = writelock.state(pool, cfg, restarted)
    assert not ev["locked"], (row, ev)
    # A minute with no save that works locks until one does.
    restarted.step(61)
    row, _ = writelock.state(pool, cfg, restarted, save=False)
    assert writelock.evaluate(row, restarted, writelock.read_record(cfg.write_lock_record_file))["why"] == "no save"
    assert not writelock.state(pool, cfg, restarted)[1]["locked"]           # the save works, and it opens again
    open_write_lock(cfg)


# ------------------------------------------------------------------------------------------------------ (7)
def test_x25_says_only_whether_it_is_locked_and_the_time(client, pool, cfg, world):
    r = client.get("/api/v2/oap/health", headers=world.h("sys"))
    wl = r.json()["write_lock"]
    assert wl == {"locked": False, "writes_until": "2999-01-01T00:00:00Z", "time": "ends"}
    _lock_now(client, cfg)
    try:
        wl = client.get("/api/v2/oap/health", headers=world.h("sys")).json()["write_lock"]
        assert wl["locked"] is True and wl["time"] == "ended" and set(wl) == {"locked", "writes_until", "time"}
        assert client.get("/api/v2/oap/health", headers=world.h("alice")).status_code == 403
    finally:
        open_write_lock(cfg)


# ------------------------------------------------------------------------------------------------------ (3a)
def test_3a_approving_an_account_and_its_end_date_only(client, pool, cfg, world):
    uid = _new_user(client, world, "wl-pending@example.com")
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET validated = false WHERE id = :u", u=uid)
    _lock_now(client, cfg)
    try:
        s = _session(client, pool, cfg, world, "sys", "C")
        path = "/api/v2/users/%d" % uid
        assert _refused(_as(client, s, "PATCH", path, {"action": "validate", "firstname": "More"}))
        assert _refused(_as(client, s, "PATCH", path, {"is_sysadmin": 1}))
        assert _refused(client.patch(path, headers=world.h("sys"), json={"action": "validate"}))   # a key, not a session
        r = _as(client, s, "PATCH", path, {"action": "validate"})
        assert r.status_code == 200, r.text
        r = _as(client, s, "PATCH", path, {"valid_until": "2030-01-01"})
        assert r.status_code == 200, r.text
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT validated FROM oap.users WHERE id = :u", u=uid) is True
        # The routes of (3a) work only while read_only is off.
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
        try:
            assert _as(client, s, "PATCH", path, {"valid_until": "2031-01-01"}).status_code == 403
        finally:
            with pool.tx() as tx:
                tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")
    finally:
        open_write_lock(cfg)


def test_3a_sign_in_limits_keys_and_providers(client, pool, cfg, world):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        kid, _key = apikeys.create(tx, pepper, world.users["alice"], world.teams["A"], "to-revoke", can_write=True)
        kid2, _key2 = apikeys.create(tx, pepper, world.users["alice"], world.teams["A"], "own", can_write=True)
    _lock_now(client, cfg)
    try:
        s = _session(client, pool, cfg, world, "sys", "C")
        assert _refused(_as(client, s, "PATCH", "/api/v2/config", {"autologout_time": "20", "allow_purge": "1"}))
        r = _as(client, s, "PATCH", "/api/v2/config", {"autologout_time": "20"})
        assert not _refused(r), r.text
        assert _refused(client.patch("/api/v2/config", headers=world.h("sys"), json={"autologout_time": "20"}))
        assert _refused(client.delete("/api/v2/apikeys/%d" % kid2, headers=world.h("alice")))     # not even their own
        assert _as(client, s, "DELETE", "/api/v2/apikeys/%d" % kid).status_code == 204
        assert _refused(client.post("/api/v2/idps", headers=world.h("sys"), json={"name": "x"}))
        r = _as(client, s, "POST", "/api/v2/idps", {"name": "x"})
        assert not _refused(r)                    # the route's own rules decide from here (R93)
    finally:
        open_write_lock(cfg)


def _grant_key(pool, cfg, world, routes, lockout):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        kid, key = apikeys.create(tx, pepper, world.users["sys"], world.teams["C"], "grant", can_write=True,
                                  site_scope=True)
        tx.run("INSERT INTO oap.access_grants (requested_by, requested_name, requested_via, request_operator, "
               "identity_check, reason, access, starts_at, ends_at, approved_by, approval, approved_at, api_key_id) "
               "VALUES ('req@example.com', 'Req', 'command', 'op', 'called back', 'lockout', CAST(:a AS jsonb), "
               "now() - interval '1 minute', now() + interval '1 hour', 'appr@example.com', '{}'::jsonb, now(), :k)",
               a=json.dumps({"routes": [{"method": m, "path": p} for m, p in routes], "scope": {"site": True},
                             "account": world.users["sys"], "details": {"lockout": lockout}}), k=kid)
    return {"Authorization": key}


def test_3a_e_a_grants_key_makes_only_the_changes_its_grant_names(client, pool, cfg, world):
    target = _new_user(client, world, "wl-newadmin@example.com")
    h = _grant_key(pool, cfg, world, (("PATCH", "/api/v2/users/{user}"), ("POST", "/api/v2/users")),
                   [{"route": "USR-04", "user": target, "field": "is_sysadmin", "value": 1},
                    {"route": "USR-03", "email": "wl-repl@example.com", "firstname": "Re", "lastname": "Place",
                     "team": world.teams["A"]}])
    _lock_now(client, cfg)
    try:
        path = "/api/v2/users/%d" % target
        assert _refused(client.patch(path, headers=h, json={"is_sysadmin": 1, "firstname": "x"}))
        assert _refused(client.patch(path, headers=h, json={"action": "validate"}))
        assert _refused(client.patch("/api/v2/users/%d" % world.users["bob"], headers=h, json={"is_sysadmin": 1}))
        r = client.patch(path, headers=h, json={"is_sysadmin": 1})
        assert r.status_code == 200, r.text
        assert _refused(client.post("/api/v2/users", headers=h, json={"email": "other@example.com", "firstname": "Re",
                                                                      "lastname": "Place", "team": world.teams["A"]}))
        r = client.post("/api/v2/users", headers=h, json={"email": "wl-repl@example.com", "firstname": "Re",
                                                          "lastname": "Place", "team": world.teams["A"]})
        assert r.status_code == 201, r.text
        # Without a grant, no account is made while locked, even by a site administrator.
        s = _session(client, pool, cfg, world, "sys", "C")
        assert _refused(_as(client, s, "POST", "/api/v2/users", {"email": "x9@example.com", "firstname": "X",
                                                                  "lastname": "Y", "team": world.teams["A"]}))
    finally:
        open_write_lock(cfg)


def test_r78_makes_no_account_at_sign_in_while_locked(pool):
    class Login:
        email, idp_id, attributes = "nobody-yet@example.com", 1, {}
    with pool.tx() as tx:
        with pytest.raises(signup.Refused) as e:
            signup.create(tx, Login(), None, locked=True)
    assert e.value.hint == signup.LOCKED_HINT


# ------------------------------------------------------------------------------------------------------ (8)
def test_read_only_asked_for_under_the_lock_is_turned_on_when_it_ends(client, pool, cfg, world):
    s = _session(client, pool, cfg, world, "sys", "C")
    _lock_now(client, cfg)
    try:
        assert _refused(_as(client, s, "PATCH", "/api/v2/oap/write-policy", {"read_only": 1}))
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT value FROM oap.site_config WHERE name = 'read_only'") == "0"
            assert tx.val("SELECT read_only_wanted FROM oap.write_lock") is True
        open_write_lock(cfg)
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT value FROM oap.site_config WHERE name = 'read_only'") == "1"
            assert tx.val("SELECT read_only_wanted FROM oap.write_lock") is False
        # Opening the lock never turns read_only off.
        assert client.post("/api/v2/experiments", headers=world.h("alice"), json={"title": "x"}).status_code == 403
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")
        open_write_lock(cfg)


# ------------------------------------------------------------------------------------------------- the worker
def test_background_jobs_wait_while_locked(client, pool, cfg, world):
    from oap.worker import runner
    with pool.tx() as tx:
        jid = tx.val("INSERT INTO oap.jobs (kind, payload) VALUES ('revisions-prune', '{}'::jsonb) RETURNING id")
    _lock_now(client, cfg)
    try:
        ctx = runner.make_ctx(cfg, pool)
        got = jobs_mod.run_one(ctx, "wl-test", kinds=["revisions-prune"])
        assert got == (jid, "locked")
        with pool.tx(readonly=True) as tx:
            row = tx.one("SELECT state, attempts FROM oap.jobs WHERE id = :i", i=jid)
        assert row["state"] == "queued" and row["attempts"] == 0
    finally:
        open_write_lock(cfg)
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.jobs WHERE id = :i", i=jid)


# --------------------------------------------------------------------------------------------- the command
def test_the_setup_command_first_use_and_later_use(pool, cfg, world, tmp_path, capsys):
    class A:
        operator, approved_by, grant, reset_issue_time = "Op", "Op", None, False
        to = str(tmp_path / "cred")
    assert cli.setup_write_lock_credential(cfg, A()) == 1          # credentials exist already: a grant is needed
    A.grant = 999999
    assert cli.setup_write_lock_credential(cfg, A()) == 1          # no such grant
    with pool.tx() as tx:
        gid = tx.val("INSERT INTO oap.access_grants (requested_by, requested_name, requested_via, request_operator, "
                     "identity_check, reason, access, starts_at, ends_at, approved_by, approval, approved_at) "
                     "VALUES ('req@example.com', 'Req', 'command', 'op', 'called back', 'replace', "
                     "'{\"routes\": [], \"scope\": {\"site\": true}, \"details\": {\"command\": "
                     "\"setup-write-lock-credential\"}}'::jsonb, now() - interval '1 minute', now() + interval '1 hour', "
                     "'appr@example.com', '{}'::jsonb, now()) RETURNING id")
    A.grant = gid
    A.reset_issue_time = True
    assert cli.setup_write_lock_credential(cfg, A()) == 1          # the grant doesn't name the reset
    A.reset_issue_time = False
    capsys.readouterr()
    assert cli.setup_write_lock_credential(cfg, A()) == 0
    out = capsys.readouterr().out
    token = open(A.to).read().strip()
    assert token not in out and oct(os.stat(A.to).st_mode & 0o777) == "0o600"
    assert writelock.is_locked(pool, cfg)                          # the new credential locks until Core sets a time
    write_lock_token(cfg, token)
    open_write_lock(cfg)
    assert not writelock.is_locked(pool, cfg)


def test_the_credential_file_is_its_owners_alone_even_if_it_was_there_before(pool, cfg, world, tmp_path, capsys):
    """R115 (4): the credential is kept only where its owner reads it. A file already at --to keeps no wider mode, and a
    link or a folder at --to is refused before anything is made."""
    with pool.tx() as tx:
        gid = tx.val("INSERT INTO oap.access_grants (requested_by, requested_name, requested_via, request_operator, "
                     "identity_check, reason, access, starts_at, ends_at, approved_by, approval, approved_at) "
                     "VALUES ('req@example.com', 'Req', 'command', 'op', 'called back', 'replace', "
                     "'{\"routes\": [], \"scope\": {\"site\": true}, \"details\": {\"command\": "
                     "\"setup-write-lock-credential\"}}'::jsonb, now() - interval '1 minute', now() + interval '1 hour', "
                     "'appr@example.com', '{}'::jsonb, now()) RETURNING id")

    class A:
        operator, approved_by, grant, reset_issue_time = "Op", None, gid, False
        to = str(tmp_path / "cred")

    def made():
        with pool.tx(readonly=True) as tx:
            return tx.val("SELECT count(*) FROM oap.write_lock_credentials")
    before = made()
    os.symlink(str(tmp_path / "elsewhere"), A.to)
    assert cli.setup_write_lock_credential(cfg, A()) == 1
    assert made() == before and not os.path.exists(tmp_path / "elsewhere")
    os.unlink(A.to)
    os.mkdir(A.to)
    assert cli.setup_write_lock_credential(cfg, A()) == 1 and made() == before
    os.rmdir(A.to)
    with open(A.to, "w") as fh:
        fh.write("old")
    os.chmod(A.to, 0o644)
    capsys.readouterr()
    assert cli.setup_write_lock_credential(cfg, A()) == 0
    assert oct(os.stat(A.to).st_mode & 0o777) == "0o600" and made() == before + 1
    token = open(A.to).read().strip()
    assert token not in capsys.readouterr().out
    write_lock_token(cfg, token)
    open_write_lock(cfg)
    assert not writelock.is_locked(pool, cfg)


def test_sign_in_binding_is_refused_while_locked(client, cfg, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_cfg", lambda args: cfg)
    _lock_now(client, cfg)
    try:
        assert cli.main(["sign-in-binding", "clear", "--by", "sys@example.com"]) == 1
        assert LOCKED in capsys.readouterr().out
    finally:
        open_write_lock(cfg)


# -------------------------------------------------------------------------------------------------- (9) marks
def _catalog():
    with open(os.path.join(HERE, "docs", "design", "endpoints.json"), encoding="utf-8") as fh:
        return json.load(fh)


def _served(client):
    def walk(routes):
        for r in routes:
            inner = getattr(r, "original_router", None)
            if inner is not None:
                yield from walk(inner.routes)
            else:
                yield r
    out = {}
    for r in walk(client.app.routes):
        for m in (getattr(r, "methods", None) or set()) - {"HEAD", "OPTIONS"}:
            out[(m, grants._shape(r.path))] = r.endpoint
    return out


def test_every_catalog_entry_is_marked_and_the_code_agrees(client):
    served = _served(client)
    seen = 0
    for e in _catalog():
        mark = e.get("lock")
        assert mark in ("locked", "open", "(3a)"), "%s has no write-lock mark (R115 (9))" % e["id"]
        if e.get("withdrawn"):
            continue
        if e["method"] == "GET":
            assert mark == "open", e["id"]
        ep = served.get((e["method"], grants._shape(e["path"])))
        if ep is None or e["method"] == "GET":
            continue
        seen += 1
        code = "open" if getattr(ep, "oap_reads_only", False) else deps.route_lock(ep)
        assert code == mark, "%s: the catalog says %s, the code %s" % (e["id"], mark, code)
    assert seen > 100


def test_x28_is_open_only_for_the_key_replacement(client, world):
    x28 = next(e for e in _catalog() if e["id"] == "X-28")
    assert x28["lock"] == "open" and "only for" in x28["notes"]
    ep = _served(client)[("POST", "/api/v2/oap/application-keys")]
    allowed, _why = ep.oap_lock_only
    # The gate hands a locked request to the route, which allows only the key replacement and answers every other use
    # with the lock's refusal (tests/unit/test_x28_key_replacement.py).
    assert allowed is deps.KEY_REPLACEMENT_UNDER_LOCK[0]


def test_a_route_marked_locked_lets_no_locked_change_through(client, pool, cfg, world):
    """Every write route the catalog marks locked answers the lock's 403 while it is on, whoever calls it, before the
    route itself looks at anything."""
    import re
    served = _served(client)
    paths = {}
    def walk(routes):
        for r in routes:
            inner = getattr(r, "original_router", None)
            if inner is not None:
                yield from walk(inner.routes)
            else:
                yield r
    for r in walk(client.app.routes):
        for m in (getattr(r, "methods", None) or set()) - {"HEAD", "OPTIONS"}:
            paths[(m, grants._shape(r.path))] = r.path
    fill = {"kind:kind": "experiments", "kind:ownkind": "entries", "lookup:lookup": "experiments_status",
            "lookup:ownlookup": "entries_status", "links:links": "experiments_links"}
    _lock_now(client, cfg)
    tried = 0
    try:
        for e in _catalog():
            if e.get("withdrawn") or e["method"] == "GET" or e["lock"] != "locked" or not e["path"].startswith("/api/"):
                continue
            key = (e["method"], grants._shape(e["path"]))
            if key not in served:
                continue
            path = re.sub(r"\{([^}]+)\}", lambda m: fill.get(m.group(1), "1"), paths[key])
            r = client.request(e["method"], path, headers=world.h("sys"), json={})
            assert _refused(r), (e["id"], path, r.status_code, r.text[:200])
            tried += 1
    finally:
        open_write_lock(cfg)
    assert tried > 80


# ------------------------------------------------------------------------------------------- R119 and R120
def test_r119_r120_rights_and_switches_are_refused_while_locked_for_everyone(client, pool, cfg, world):
    """The edit rights of R119, their two settings and R120's two team switches are marked locked: while the lock is on,
    a change is refused for everyone, write_exempt accounts included, even beside an allowed (3a) change."""
    uid = _new_user(client, world, "wl-rights@example.com")
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET write_exempt = true WHERE id = :u", u=world.users["sys"])
    _lock_now(client, cfg)
    try:
        s = _session(client, pool, cfg, world, "sys", "C")
        for body in ({"can_manage_compounds": 1}, {"can_manage_inventory_locations": 1},
                     {"action": "validate", "can_manage_compounds": 1}):
            assert _refused(_as(client, s, "PATCH", "/api/v2/users/%d" % uid, body)), body
        for body in ({"inventory_require_edit_rights": "1"}, {"compounds_require_edit_rights": "1"},
                     {"autologout_time": "20", "compounds_require_edit_rights": "1"}):
            assert _refused(_as(client, s, "PATCH", "/api/v2/config", body)), body
        for body in ({"users_canwrite_experiments": 0}, {"users_canwrite_resources": 0}):
            assert _refused(_as(client, s, "PATCH", "/api/v2/teams/%d" % world.teams["A"], body)), body
        with pool.tx(readonly=True) as tx:
            u = tx.one("SELECT can_manage_compounds, can_manage_inventory_locations FROM oap.users WHERE id = :u", u=uid)
        assert not u["can_manage_compounds"] and not u["can_manage_inventory_locations"]
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET write_exempt = false WHERE id = :u", u=world.users["sys"])
        open_write_lock(cfg)


def test_overview_shows_the_lock_and_warns_in_the_last_48_hours():
    """R115 (7): Overview reads X-25's write_lock, shows whether changes are allowed, and from 48 hours before the time
    says when writes end and that the time hasn't been renewed. It names no application and no license."""
    with open(os.path.join(HERE, "admin", "js", "overview.js"), encoding="utf-8") as fh:
        ov = fh.read()
    assert "health.write_lock" in ov and "WARN_HOURS = 48" in ov and "hasn't been renewed" in ov
    part = ov[ov.index("function lockTile"):ov.index("export async function overview")]
    assert "license" not in part.lower() and "application" not in part.lower()


# ---------------------------------------------------- R114 (1), R115 (3a) (e), C55: replacing a failed provider by grant
def test_3a_e_a_grants_key_replaces_a_failed_provider_exactly_as_the_grant_names_it(client, pool, cfg, world):
    import base64
    from oap.people import setup_record as SR
    cert = base64.b64encode(b"replacement-provider-cert").decode()
    with pool.tx() as tx:
        failed = tx.val("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('Failed', 'https://failed.example/idp', true) "
                        "RETURNING id")
    item = {"route": "PROVIDER", "failed": "https://failed.example/idp", "no_administrator_can_sign_in": True,
            "new": {"entityid": "https://new.example/idp", "address": "https://new.example/sso", "fingerprint": SR._fp(cert)},
            "confirmation": {"by": "contact@customer.example", "at": "2026-12-03T10:00:00Z"}}
    h = _grant_key(pool, cfg, world, (("POST", "/api/v2/idps"), ("PATCH", "/api/v2/idps/{idp_id}"),
                                 ("DELETE", "/api/v2/idps/{idp_id}"), ("POST", "/api/v2/idps_sources")), [item])
    good = {"name": "New", "entityid": "https://new.example/idp", "enabled": 0, "certs": [cert],
            "endpoints": [{"location": "https://new.example/sso", "binding": "HTTP-POST"}]}
    _lock_now(client, cfg)
    try:
        assert _refused(client.post("/api/v2/idps", headers=h, json=dict(good, entityid="https://other.example/idp")))
        assert _refused(client.post("/api/v2/idps", headers=h, json=dict(good, certs=["QUJDREVGRw=="])))
        assert _refused(client.post("/api/v2/idps", headers=h, json=dict(good, endpoints=[
            {"location": "https://evil.example/sso", "binding": "HTTP-POST"}])))
        assert _refused(client.post("/api/v2/idps", headers=h, json=dict(good, email_attr="mail")))
        r = client.post("/api/v2/idps", headers=h, json=good)
        assert r.status_code == 201, r.text
        new = int(r.headers["location"].rsplit("/", 1)[1])
        assert _refused(client.patch("/api/v2/idps/%d" % new, headers=h, json={"enabled": 1, "name": "Renamed"}))
        assert _refused(client.patch("/api/v2/idps/%d" % failed, headers=h, json={"name": "x"}))
        assert _refused(client.patch("/api/v2/idps/%d" % failed, headers=h, json={"enabled": 1}))
        assert _refused(client.delete("/api/v2/idps/%d" % failed, headers=h))
        assert _refused(client.post("/api/v2/idps_sources", headers=h, json={"url": "https://new.example/md"}))
        r = client.patch("/api/v2/idps/%d" % new, headers=h, json={"enabled": 1, "first_sign_in": 1})
        assert r.status_code == 200, r.text
        r = client.patch("/api/v2/idps/%d" % failed, headers=h, json={"enabled": 0})
        assert r.status_code == 200, r.text
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT enabled FROM oap.idps WHERE id = :i", i=failed) is False
            assert tx.val("SELECT enabled FROM oap.idps WHERE id = :i", i=new) is True
    finally:
        open_write_lock(cfg)
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.idps WHERE entityid IN ('https://failed.example/idp', 'https://new.example/idp')")


def test_3a_e_a_grant_without_the_provider_details_gets_no_provider_change(client, pool, cfg, world):
    h = _grant_key(pool, cfg, world, (("POST", "/api/v2/idps"),), [{"route": "PROVIDER", "failed": "https://f.example/idp"}])
    _lock_now(client, cfg)
    try:
        assert _refused(client.post("/api/v2/idps", headers=h, json={"name": "N", "entityid": "https://n.example/idp"}))
    finally:
        open_write_lock(cfg)


# ---------------------------------------------------------------- R115 (5): an entry that can't be saved
def _fail_audit_appends(monkeypatch):
    import oap.db as dbmod
    monkeypatch.setattr(dbmod, "AUDIT_APPEND", "SELECT 1/0")
    monkeypatch.setattr(dbmod, "AUDIT_APPEND_MANY", "SELECT 1/0")
    from oap.audit import refused
    monkeypatch.setattr(refused, "enter_held", lambda pool: 0)        # the chain can't take anything meanwhile


def _until(pool):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT writes_until FROM oap.write_lock WHERE id = 1")


def test_an_earlier_set_whose_entry_cannot_be_saved_takes_effect_and_its_entry_is_held(client, pool, cfg, monkeypatch):
    from oap.audit import refused
    open_write_lock(cfg)
    before = _until(pool)
    with pool.tx(readonly=True) as tx:
        held_before = len(refused.held(tx))
    n = client.get(PATH, headers=_core(cfg)).json()["number"]
    with monkeypatch.context() as m:
        _fail_audit_appends(m)
        r = client.put(PATH, headers=_core(cfg), json={"writes_until": "now", "number": n})
        assert r.status_code == 200 and r.json()["locked"] is True, r.text
    assert _until(pool) != before
    with pool.tx(readonly=True) as tx:
        held = refused.held(tx)
        assert len(held) == held_before + 1
        assert held[-1]["payload"]["category"] == "write_lock.set"
        assert tx.val("SELECT kind FROM oap.refused_tries WHERE id = :i", i=held[-1]["id"]) == refused.KIND_LOCK_AUDIT_UNSAVED
    assert "oap_audit_entries_held 1" in client.get("/metrics").text
    # Once the chain can take it, the entry is entered, once, and the alarm ends.
    assert refused.enter_held(pool) >= 1               # the chain can take it now (the patch above has ended)
    with pool.tx(readonly=True) as tx:
        assert refused.held(tx) == []
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'write_lock.set' AND "
                      "detail ->> 'held_refused_id' = :i", i=str(held[-1]["id"])) == 1
    assert refused.enter_held(pool) == 0
    assert "oap_audit_entries_held 0" in client.get("/metrics").text
    open_write_lock(cfg)


def test_a_later_set_whose_entry_cannot_be_saved_is_refused_and_changes_nothing(client, pool, cfg, monkeypatch):
    from oap.audit import refused
    _lock_now(client, cfg)
    before = _until(pool)
    n = client.get(PATH, headers=_core(cfg)).json()["number"]
    when = (dt.datetime.now(UTC) + dt.timedelta(days=30)).isoformat()
    with monkeypatch.context() as m:
        _fail_audit_appends(m)
        r = client.put(PATH, headers=_core(cfg), json={"writes_until": when, "number": n})
        assert r.status_code == 503 and "audit entry can't be saved" in r.text, r.text
    assert _until(pool) == before
    with pool.tx(readonly=True) as tx:
        assert not [h for h in refused.held(tx) if h["payload"]["new_value"] and h["payload"]["new_value"][:4] == when[:4]
                    and h["payload"]["new_value"][:10] == when[:10]]
    n = client.get(PATH, headers=_core(cfg)).json()["number"]       # and the same set works once the entry can be saved
    assert client.put(PATH, headers=_core(cfg), json={"writes_until": when, "number": n}).status_code == 200
    open_write_lock(cfg)


# ------------------------------------------------- #111 R72 (1): the first start waits for the first credential
def test_the_first_start_is_refused_until_the_first_credential_is_complete(client, pool, cfg, tmp_path):
    import copy
    open_write_lock(cfg)                                    # the database now has its current credential, entry saved
    with pool.tx(readonly=True) as tx:
        cur = tx.val("SELECT credential_id FROM oap.write_lock WHERE id = 1")
    c2 = copy.copy(cfg)
    c2.write_lock_record_file = str(tmp_path / "record.json")
    with pytest.raises(writelock.FirstCredentialIncomplete, match="names no current credential"):      # no record yet
        writelock.first_credential_check(pool, c2)
    writelock.write_record(c2.write_lock_record_file, cur + 1000, [])                                # a record that differs
    with pytest.raises(writelock.FirstCredentialIncomplete, match="both show one current"):
        writelock.first_credential_check(pool, c2)
    writelock.write_record(c2.write_lock_record_file, cur, [])                                       # complete
    assert writelock.first_credential_check(pool, c2) is None
    # After a restore or a replacement the record lists an ended credential, and the installation starts (locked).
    writelock.write_record(c2.write_lock_record_file, None, [cur - 1])
    assert writelock.first_credential_check(pool, c2) is None


def test_a_release_installation_does_not_start_without_its_first_credential(cfg, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from oap import main
    from oap.people import handover
    monkeypatch.setattr(handover, "start_check", lambda cfg: None)
    monkeypatch.setattr(handover, "is_release", lambda cfg: True)
    monkeypatch.setattr("oap.db.audit_account.start_check", lambda pool, cfg: [])
    import copy
    c2 = copy.copy(cfg)
    c2.write_lock_record_file = str(tmp_path / "none.json")
    app = main.create_app(c2)
    with pytest.raises(writelock.FirstCredentialIncomplete):
        with TestClient(app):
            pass


# ---------------------------------------------------- R115 (7): each site administrator's one notice for each lock time
def _set_until(client, cfg, when):
    n = client.get(PATH, headers=_core(cfg)).json()["number"]
    r = client.put(PATH, headers=_core(cfg), json={"writes_until": when.isoformat(), "number": n})
    assert r.status_code == 200, r.text


def _notices(client, pool, cfg, world, who):
    s = _session(client, pool, cfg, world, who, "C" if who == "sys" else "A")
    r = client.get("/api/v2/oap/notices", cookies=s["cookies"])
    assert r.status_code == 200, r.text
    return [n for n in r.json()["notices"] if n["kind"] == "write_lock"]


def test_a_site_administrator_gets_one_notice_for_each_lock_time(client, pool, cfg, world):
    now = dt.datetime.now(UTC)
    try:
        _set_until(client, cfg, now + dt.timedelta(days=30))
        assert _notices(client, pool, cfg, world, "sys") == []                  # more than 48 hours away
        _set_until(client, cfg, now + dt.timedelta(hours=40))
        assert _notices(client, pool, cfg, world, "alice") == []                # not a site administrator
        first = _notices(client, pool, cfg, world, "sys")
        assert len(first) == 1 and first[0]["locked"] is False and "will end on" in first[0]["message"]
        assert "license" not in first[0]["message"].lower()
        assert _notices(client, pool, cfg, world, "sys") == []                  # once
        with pool.tx(readonly=True) as tx:
            n = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'write_lock.notice' AND new_value = :v",
                       v=first[0]["writes_until"])
        assert n == 1
        _set_until(client, cfg, now + dt.timedelta(hours=44))                   # a renewal: a new time, a new notice
        assert len(_notices(client, pool, cfg, world, "sys")) == 1
        _set_until(client, cfg, now + dt.timedelta(days=60))                    # a far renewal: nothing to say yet
        assert _notices(client, pool, cfg, world, "sys") == []
    finally:
        open_write_lock(cfg)


def _warning_text(tmp_path, w, zone, now_ms):
    """Run Overview's own warning function under node, from a copy of the real admin scripts."""
    import shutil
    import subprocess
    d = tmp_path / ("js%d" % len(list(tmp_path.iterdir())))
    shutil.copytree(os.path.join(HERE, "admin", "js"), d)
    (d / "package.json").write_text('{"type": "module"}')
    (d / "run.mjs").write_text("import { lockWarningText } from './overview.js';\n"
                               "console.log(JSON.stringify(lockWarningText(%s, %s, %d)));\n"
                               % (json.dumps(w), json.dumps(zone), now_ms))
    out = subprocess.run(["node", str(d / "run.mjs")], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_overview_warning_acts_only_in_the_last_48_hours_and_names_the_time_in_the_site_zone(tmp_path):
    """R115 (7): from 48 hours before the time, while changes are still allowed, Overview says when they end (in the
    installation's zone, named) and that the time hasn't been renewed; before that, and once locked, no warning."""
    end = dt.datetime(2027, 1, 31, 23, 0, 0, tzinfo=UTC)
    ms = lambda h: int((end - dt.timedelta(hours=h)).timestamp() * 1000)       # noqa: E731
    w = {"locked": False, "writes_until": "2027-01-31T23:00:00Z", "time": "ends"}
    assert _warning_text(tmp_path, w, "America/Chicago", ms(49)) is None
    text = _warning_text(tmp_path, w, "America/Chicago", ms(47))
    assert "2027-01-31 17:00:00 (America/Chicago)" in text and "hasn't been renewed" in text
    assert "license" not in text.lower() and "application" not in text.lower()
    assert _warning_text(tmp_path, dict(w, locked=True, time="ended"), "UTC", ms(-1)) is None
    assert _warning_text(tmp_path, {"locked": True, "writes_until": None, "time": "not set"}, "UTC", ms(1)) is None
    assert "2027-01-31 23:00:00 (UTC)" in _warning_text(tmp_path, w, None, ms(1))


# ------------------------------------------------------- (11): LabLynx's demo, as far as LabLynx OAP is concerned
def test_r115_11_oap_has_no_demo_or_license_code_in_the_lock():
    """(11): 'LabLynx OAP itself has no demo setting or check.' The lock's code and its route name no demo, license,
    contract or rehearsal anywhere in an identifier, a setting name or a route; what the demo does is Core's own part."""
    import ast
    names = set()
    for rel in ("oap/writelock.py", "oap/api/platform/write_lock.py"):
        path = os.path.join(HERE, rel)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
            elif isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                names.add(node.attr)
            elif isinstance(node, ast.keyword) and node.arg:
                names.add(node.arg)
            elif isinstance(node, ast.arg):
                names.add(node.arg)
    bad = sorted(n for n in names if any(w in n.lower() for w in ("demo", "licen", "contract", "rehears")))
    assert bad == [], bad


def test_r115_11_the_demo_sequence_uses_only_the_general_rules(client, pool, cfg, world):
    """(11): the demo starts locked; Core sets the time once, far ahead, with no answer and no issue time (no cap), then
    read_only is turned off. After a save failure read_only is on first, then Core sets the time to now with no answer
    and no 25-second limit; only another set (the new go) opens it again. A body that names a demo is refused."""
    num = writelock.parse_token(write_lock_token(cfg))[0]
    s = _session(client, pool, cfg, world, "sys", "C")
    clock = FakeClock()
    try:
        n = writelock.read_for_core(pool, cfg, num, clock)["number"]
        writelock.set_by_core(pool, cfg, num, {"writes_until": "now", "number": n}, clock)       # the start: locked
        assert writelock.is_locked(pool, cfg)
        n = client.get(PATH, headers=_core(cfg)).json()["number"]
        assert client.put(PATH, headers=_core(cfg), json={"writes_until": "2999-01-01T00:00:00Z", "number": n,
                                                          "demo": True}).status_code == 400
        assert writelock.is_locked(pool, cfg)                                   # nothing opened it
        with pool.tx(readonly=True) as tx:
            before = tx.one("SELECT last_issue_at, latest_seen FROM oap.write_lock")
        n = client.get(PATH, headers=_core(cfg)).json()["number"]
        r = client.put(PATH, headers=_core(cfg), json={"writes_until": "2999-01-01T00:00:00Z", "number": n,
                                                       "note": "go"})
        assert r.status_code == 200 and r.json()["locked"] is False, r.text
        with pool.tx(readonly=True) as tx:
            after = tx.one("SELECT last_issue_at, latest_seen FROM oap.write_lock")
        assert after["last_issue_at"] == before["last_issue_at"]                  # no issue time: the last one is untouched
        assert after["latest_seen"] is None or after["latest_seen"].year < 2100     # and the far time is never 'seen'
        r = _as(client, s, "PATCH", "/api/v2/oap/write-policy", {"read_only": 0})
        assert r.status_code == 200, r.text
        # A save failure: read_only first, then the time to now, with no answer, however long after the number.
        r = _as(client, s, "PATCH", "/api/v2/oap/write-policy", {"read_only": 1})
        assert r.status_code == 200, r.text
        n = writelock.read_for_core(pool, cfg, num, clock)["number"]
        clock.step(120)
        assert writelock.set_by_core(pool, cfg, num, {"writes_until": "now", "number": n}, clock)["locked"] is True
        assert writelock.is_locked(pool, cfg)
        assert _refused(_as(client, s, "PATCH", "/api/v2/oap/write-policy", {"read_only": 0}))   # only a new go opens it
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")
        open_write_lock(cfg)
