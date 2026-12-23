# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Shared fixtures: one scratch database per test FILE (oap_scratch_t<pid>_<n>), built from the
migrations and dropped when the file finishes whatever happens, so no run leaves a database
behind and no file sees another file's site settings, rows or audit ids; an API key pepper and
file root in a
temporary folder; a small world of people and teams made through LabLynx OAP's own code."""
import itertools
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
OAP_ROOT = os.path.dirname(HERE)
if OAP_ROOT not in sys.path:
    sys.path.insert(0, OAP_ROOT)
os.environ["OAP_NO_AUTOAPP"] = "1"

# THE TEST SAFETY GUARD GOES IN FIRST (release step 5.4): before anything of ours is imported, so no test reaches a live
# system, a shared database or a real key folder without a recorded permission. See tests/safety_guard.py.
sys.path.insert(0, HERE)
from safety_guard import pytest_configure as _guard_configure, pytest_terminal_summary  # noqa: E402,F401
import safety_guard  # noqa: E402
safety_guard.install()
import scratch_pg  # noqa: E402
scratch_pg.redirect_shared_socket()      # the scratch databases live on a server this run makes, never the shared one

from oap import db, settings as settings_mod  # noqa: E402
from oap.auth import apikeys  # noqa: E402
from oap.db import scratch  # noqa: E402
import private_cluster_guard  # noqa: E402  (refuses the shared PostgreSQL; tests/private_cluster_guard.py)

private_cluster_guard.redirect_default_socket()
private_cluster_guard.install()


LOG_CAPTURE = os.environ.get("OAP_TEST_LOG_CAPTURE")


def pytest_configure(config):
    """With OAP_TEST_LOG_CAPTURE=<file> (the conformance run): every log line of the whole run goes
    to <file>, and every key and session cookie the run mints, and the signing tests' passphrase, is
    remembered, so the end of the run can say that none of them reached a log line."""
    _guard_configure(config)
    if not LOG_CAPTURE:
        return
    import atexit
    import json
    import logging
    from oap.auth import sessions
    from oap.logs import JsonFormatter
    secrets = {"a long enough passphrase"}
    handler = logging.FileHandler(LOG_CAPTURE, encoding="utf-8")
    handler.setFormatter(JsonFormatter())
    for name in ("", "oap", "uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).addHandler(handler)
    logging.getLogger("oap").setLevel(logging.INFO)
    real_key, real_session = apikeys.create, sessions.create

    def key(*a, **k):
        kid, text = real_key(*a, **k)
        secrets.add(text)
        return kid, text

    def session(*a, **k):
        value = real_session(*a, **k)
        secrets.add(value if isinstance(value, str) else str(value))
        return value
    apikeys.create, sessions.create = key, session

    def finish():
        handler.flush()
        with open(LOG_CAPTURE, encoding="utf-8") as fh:
            text = fh.read()
        with open(LOG_CAPTURE + ".result", "w", encoding="utf-8") as fh:
            json.dump({"log_lines": text.count("\n"), "secrets_watched": len(secrets),
                       "found": sum(1 for x in secrets if x in text)}, fh)
    atexit.register(finish)


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def sweep_abandoned(params):
    """Drop the scratch databases of runs that were killed before their own drop ran.

    A check that is killed, by a timeout or a restart, never reaches its `finally`, so its scratch database stays.
    Every name a run makes carries the process id that made it, so a database is abandoned when every process id
    in its name is gone. One with no process id in its name, or with any of them still running (another worktree's
    tests, a parity run), is left alone. Returns the names dropped."""
    import re
    gone = []
    for name in scratch.leftovers(params):
        pids = [int(x) for x in re.findall(r"(\d{4,})", name[len("oap_scratch_"):])]
        if not pids or any(_alive(p) for p in pids):
            continue
        try:
            scratch.drop(params, name)
            gone.append(name)
        except Exception:  # noqa: BLE001 - a sweep never fails the run; the leftover check still reports it
            pass
    return gone


@pytest.fixture(scope="session")
def base_params():
    params = settings_mod.load(env_file="/nonexistent").db_params()
    sweep_abandoned(params)
    return params


_FILE_NO = itertools.count(1)


@pytest.fixture(scope="module")
def scratchdb(base_params):
    with scratch.scratch(base_params, suffix="t%d_%d" % (os.getpid(), next(_FILE_NO))) as name:
        yield name


@pytest.fixture(scope="module")
def cfg(scratchdb, tmp_path_factory):
    t = tmp_path_factory.mktemp("oap")
    c = settings_mod.Settings(database_url="postgresql:///%s" % scratchdb, api_key_pepper_file=str(t / "pepper"),
                              files_root=str(t / "files"), base_url="http://testserver", timezone="America/Chicago",
                              pool_size=4, rate_burst=0)
    apikeys.make_pepper_file(c.api_key_pepper_file)
    # Every installation of a release has its outside audit copy set up (#103 R72, R87): the tests' installation has the
    # in-process storage stand-in, never a cloud account. A test that needs no place sets audit_copy_place to None.
    from audit_copy_stand_in import Storage, place
    c.audit_copy_place = place(Storage())
    # A new installation starts locked against changes (#103 R115 (1)). The tests' installation gets its write-lock
    # credential and a time far ahead, through the same code Core's credential uses; a test of the lock itself locks it.
    c.write_lock_record_file = str(t / "write-lock-record.json")
    open_write_lock(c)
    return c


FAR_AHEAD = "2999-01-01T00:00:00Z"
_WRITE_LOCK_TOKENS = {}         # the tests' write-lock credential, by protected record (kept off Settings, which is copied)


def write_lock_token(c, token=None):
    if token is not None:
        _WRITE_LOCK_TOKENS[c.write_lock_record_file] = token
    return _WRITE_LOCK_TOKENS.get(c.write_lock_record_file)


def open_write_lock(c, until=FAR_AHEAD):
    """Make the tests' write-lock credential (if there is none) and set the time writes are allowed until. Returns the
    credential's text."""
    from oap import writelock
    from oap.audit import writer as audit
    p = db.Pool(c.db_params(), size=1)
    try:
        token = write_lock_token(c)
        if token is None:
            with p.tx() as tx:
                _num, token = writelock.make_credential(tx, c, audit.Actor(kind="system"), "the tests' installation",
                                                        {"operator": "tests"})
            write_lock_token(c, token)
        num = writelock.parse_token(token)[0]
        nonce = writelock.read_for_core(p, c, num)["number"]
        writelock.set_by_core(p, c, num, {"writes_until": until, "number": nonce})
    finally:
        p.close()
    return token


@pytest.fixture(scope="module")
def pool(cfg):
    p = db.Pool(cfg.db_params(), size=4)
    yield p
    p.close()


class World:
    """Teams A and B; in A an admin, two members and a group; in B one member; one outsider with
    no team; one sysadmin. Keys for each, read-write unless named ro."""

    def __init__(self, cfg, pool):
        pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
        self.keys, self.users, self.teams = {}, {}, {}
        with pool.tx() as tx:
            for name in ("A", "B", "C"):
                self.teams[name] = tx.val("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n="Team " + name)
            people = (("sys", "C", False, True), ("admin", "A", True, False), ("alice", "A", False, False),
                      ("bob", "A", False, False), ("bea", "B", False, False), ("out", "C", False, False))
            for (who, team, admin, sysadmin) in people:
                uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                             "VALUES (:e, :f, 'Test', true, :s) RETURNING id", e=who + "@example.com", f=who.title(),
                             s=sysadmin)
                self.users[who] = uid
                tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, :a)",
                       u=uid, t=self.teams[team], a=admin)
                _kid, key = apikeys.create(tx, pepper, uid, self.teams[team], who, can_write=True)
                self.keys[who] = key
            _kid, self.keys["alice_ro"] = apikeys.create(tx, pepper, self.users["alice"], self.teams["A"], "ro",
                                                         can_write=False)
            _kid, self.keys["sys_site"] = apikeys.create(tx, pepper, self.users["sys"], self.teams["C"], "site",
                                                         can_write=False, site_scope=True)
            self.group = tx.val("INSERT INTO oap.team_groups (team_id, name) VALUES (:t, 'Readers') RETURNING id",
                                t=self.teams["A"])
            tx.run("INSERT INTO oap.team_group_members (group_id, user_id) VALUES (:g, :u)", g=self.group,
                   u=self.users["bob"])
            tx.run("INSERT INTO oap.site_config (name, value) VALUES ('read_only', '0'), ('min_delta_revisions', '10')")
            # D.5714: an installation keeps teams apart unless a site administrator sets team_isolation to 0. This small
            # world is the setting at 0, because the files that use it prove the rules teams share by (sharing bases 40
            # and 50, other teams' shared statuses, named shares across teams), which an installation still offers.
            # Teams kept apart, the default, is proved by tests/unit/test_d5714_team_isolation.py, which removes the
            # setting.
            tx.run("INSERT INTO oap.site_config (name, value) VALUES ('team_isolation', '0')")

    def h(self, who):
        return {"Authorization": self.keys[who]}


@pytest.fixture(scope="module")
def world(cfg, pool):
    return World(cfg, pool)


@pytest.fixture(scope="module")
def client(cfg, world):
    from fastapi.testclient import TestClient
    from oap.main import create_app
    with TestClient(create_app(cfg)) as c:
        yield c


class _Logs:
    """What a test reads of the log lines its code wrote: records, text and at_level, as pytest's caplog offers. It
    works when pytest's logging plugin is switched off (-p no:logging), as a conformance run switches it off so
    that its own capture (OAP_TEST_LOG_CAPTURE) sees every line; caplog does not exist then."""

    def __init__(self):
        import logging
        self.records = []
        outer = self

        class H(logging.Handler):
            def emit(self, record):
                if not any(r is record for r in outer.records):    # held on two loggers: count a line once
                    outer.records.append(record)
        self.handler = H(logging.DEBUG)

    @property
    def text(self):
        return "\n".join(r.getMessage() for r in self.records)

    def at_level(self, level, logger=None):
        import contextlib
        import logging

        @contextlib.contextmanager
        def ctx():
            lg = logging.getLogger(logger)
            old = lg.level
            lg.setLevel(level)
            try:
                yield self
            finally:
                lg.setLevel(old)
        return ctx()


@pytest.fixture
def logs():
    import logging
    cap = _Logs()
    # the root, and the platform's own loggers: once an app is made, oap.logs.setup stops "oap" propagating to the root
    loggers = [logging.getLogger(n) for n in (None, "oap", "oap_host")]
    old = [lg.level for lg in loggers]
    for lg in loggers:
        lg.addHandler(cap.handler)
    loggers[0].setLevel(logging.DEBUG)
    try:
        yield cap
    finally:
        for lg, level in zip(loggers, old):
            lg.removeHandler(cap.handler)
            lg.setLevel(level)


@pytest.fixture(autouse=True, scope="module")
def _release_database_rule_off_for_the_scratch_database(request):
    """Tests of the setup record's behavior name a setup record while using the scratch database, which is a local socket;
    R99 refuses that on a release installation, as it must. So the rule is switched off for them here, in the tests only.
    A test file that proves the rule itself sets REAL_DB_RULES = True and gets the product's rule."""
    if getattr(request.module, "REAL_DB_RULES", False):
        yield
        return
    mp = pytest.MonkeyPatch()
    mp.setattr(settings_mod, "_release_database_rules", lambda q, host: None)
    yield
    mp.undo()


@pytest.fixture(autouse=True)
def _outside_connections_start_unset():
    """connections.configure(cfg) (#103 R110) is process-wide, as it is in a running installation; a test that makes a
    release application must not leave every later test under a release installation's rule."""
    from oap import connections
    connections._release = False
    yield
    connections._release = False
