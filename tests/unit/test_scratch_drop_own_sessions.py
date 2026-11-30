# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A scratch database is dropped without superuser rights: the drop ends only this
role's own sessions on it, never asks for FORCE (which needs the right to end the server's own autovacuum worker), and
retries while a session is still closing."""
import pytest

from oap.db import connect, scratch


def test_a_scratch_database_with_an_open_session_of_this_role_is_dropped(base_params):
    name = scratch.create(base_params, "dropown_%d" % id(base_params))
    held = connect(scratch.params_for(base_params, name))      # a session left open on it, as a killed run leaves one
    try:
        scratch.drop(base_params, name)
        assert name not in scratch.leftovers(base_params)
    finally:
        try:
            held.close()
        except Exception:       # noqa: BLE001 - the drop ended it
            pass


def test_dropping_a_scratch_database_that_is_gone_is_done(base_params):
    scratch.drop(base_params, "oap_scratch_never_made_%d" % id(base_params))


class Con:
    """A stand-in connection: records each statement; the drop is refused while `busy` drops remain."""

    def __init__(self, log, busy):
        self.log, self.busy = log, busy

    def run(self, sql, **kw):
        self.log.append((sql, kw))
        if sql.startswith("DROP") and self.busy[0]:
            self.busy[0] -= 1
            raise Exception("database is being accessed by other users")
        return []

    def close(self):
        pass


def test_the_drop_ends_only_its_own_sessions_and_never_asks_for_force(monkeypatch):
    log, busy = [], [2]
    monkeypatch.setattr(scratch, "_admin", lambda params: Con(log, busy))
    monkeypatch.setattr(scratch.time, "sleep", lambda s: None)
    scratch.drop({}, "oap_scratch_x")
    drops = [sql for sql, _ in log if sql.startswith("DROP")]
    ends = [(sql, kw) for sql, kw in log if "pg_terminate_backend" in sql]
    assert len(drops) == 3 and not any("FORCE" in d for d in drops), drops
    assert len(ends) == 3 and all("usename = current_user" in s and kw == {"name": "oap_scratch_x"} for s, kw in ends)
    assert log[0][0] == scratch.END_OWN_SESSIONS, "the own sessions are ended before the drop"


def test_another_refusal_is_not_retried(monkeypatch):
    class Refusing(Con):
        def run(self, sql, **kw):
            if sql.startswith("DROP"):
                raise Exception("must be owner of database oap_scratch_x")
            return []
    monkeypatch.setattr(scratch, "_admin", lambda params: Refusing([], [0]))
    with pytest.raises(Exception, match="must be owner"):
        scratch.drop({}, "oap_scratch_x")


def test_a_name_that_is_not_a_scratch_database_is_refused():
    with pytest.raises(ValueError, match="not a scratch database"):
        scratch.drop({}, "lablynx_one")
