# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A start waits for the database instead of exiting (oap/db/wait.py). No real sleeping: the clock and sleep are fakes."""
import pg8000.exceptions
import pytest

from oap.db import wait


class Clock:
    def __init__(self):
        self.now = 0.0
        self.slept = []

    def time(self):
        return self.now

    def sleep(self, s):
        self.slept.append(s)
        self.now += s


class Con:
    closed = False

    def close(self):
        self.closed = True


def fake_connect(fail_times, error=None):
    state = {"calls": 0, "con": Con()}

    def connect(params):
        state["calls"] += 1
        if state["calls"] <= fail_times:
            raise (error or pg8000.exceptions.InterfaceError("Can't create a connection to host db and port 5432"))
        return state["con"]
    return connect, state


def run(connect, timeout=120, log=None):
    c = Clock()
    lines = []
    tries = wait.wait_for_db({}, timeout=timeout, log=log or (lambda m, t, w: lines.append(m)),
                             connect_fn=connect, sleep=c.sleep, clock=c.time)
    return tries, lines, c


def test_succeeds_after_failed_tries_and_closes_the_probe_connection():
    connect, state = fake_connect(3)
    tries, lines, c = run(connect)
    assert tries == 4 and state["calls"] == 4
    assert state["con"].closed
    assert len(c.slept) == 3


def test_an_os_error_is_waited_out_too():
    connect, _ = fake_connect(2, OSError("no such socket"))
    assert run(connect)[0] == 3


def test_one_log_line_per_failed_try_and_none_when_it_answers_at_once():
    connect, _ = fake_connect(2)
    _, lines, _ = run(connect)
    assert len(lines) == 2 and all("try" in m for m in lines)
    connect, _ = fake_connect(0)
    assert run(connect)[1] == []


def test_pause_grows_and_is_capped():
    connect, _ = fake_connect(8)
    _, _, c = run(connect)
    assert c.slept[0] == wait.FIRST_PAUSE
    assert c.slept == sorted(c.slept) and max(c.slept) == wait.LONGEST_PAUSE


def test_gives_up_at_the_timeout_with_a_clear_error():
    connect, state = fake_connect(10 ** 6)
    c = Clock()
    with pytest.raises(wait.DatabaseUnreachable) as e:
        wait.wait_for_db({}, timeout=120, log=lambda *a: None, connect_fn=connect, sleep=c.sleep, clock=c.time)
    assert "did not answer in 120 seconds" in str(e.value) and "InterfaceError" in str(e.value)
    assert 100 < c.now <= 120


def test_other_errors_are_not_swallowed():
    for err in (ValueError("bad"), pg8000.exceptions.DatabaseError({"M": "password authentication failed"})):
        connect, state = fake_connect(5, err)
        with pytest.raises(type(err)):
            run(connect)
        assert state["calls"] == 1


def test_the_setting_defaults_to_120_and_reads_the_environment(tmp_path):
    from oap import settings
    assert settings.Settings().db_wait_seconds == 120
    f = tmp_path / "oap.env"
    f.write_text("OAP_DB_WAIT_SECONDS=30\n")
    assert settings.load(str(f)).db_wait_seconds == 30


def test_the_cli_start_writes_the_wait_lines_to_the_json_log(monkeypatch, capsys):
    # The api's entry (oap migrate) and the worker (oap worker) had no log handler, so the lines were dropped.
    import json
    import logging
    from oap import cli

    def fake_wait(params, timeout):
        wait._log_line(logging.getLogger("oap.db"))("database not reachable yet", 1, 0.0)
        raise wait.DatabaseUnreachable("the database did not answer in %d seconds" % timeout)

    monkeypatch.setattr(cli.wait, "wait_for_db", fake_wait)
    # a handler an earlier test set up writes to that test's captured stream; start from none, as a container does
    monkeypatch.setattr(logging.getLogger("oap"), "handlers", [])
    for cmd in (["migrate"], ["worker", "--once"]):
        assert cli.main(["--database", "nowhere"] + cmd) == 1
        err = capsys.readouterr().err
        line = json.loads(next(l for l in err.splitlines() if l.startswith("{")))
        assert line["event"] == "waiting for database" and line["detail"] == {"try": 1, "waited_s": 0.0}
        assert "did not answer in 120 seconds" in err
