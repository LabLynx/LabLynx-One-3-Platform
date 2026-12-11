# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (the Swarm drivers are given recording stand-ins for the engine command; nothing is run on any server)
"""D.4859: the update and restore tools never wait for ever with nothing written (5.7 backup rb4wipe-4 on
lablynxone-test, 2026-12-10, ran two hours with an empty log).

  * every engine command carries a time limit, and one that does not answer is a failed step (TimedOut, a StepFailed)
    that names the command, never an endless wait;
  * a one-off platform task or keys task the swarm never starts (Pending) ends in TimedOut with its last state;
  * a failed step is handled like any other: journal line, log line, everything started as it was;
  * the tool's first line, and every log line, reach the log file at once although stdout is a file (not a terminal).
"""
import importlib.util as _iu
import json
import os
import subprocess
import sys
import time

import pytest

import stack_update_world as W
from oap_host import stack_update as SU

_spec = _iu.spec_from_file_location("restore_rehearsal_d4859", os.path.join(W.ROOT, "tools", "restore_rehearsal.py"))
RR = _iu.module_from_spec(_spec)
_spec.loader.exec_module(RR)

ENGINE = "do" + "cker"
API = {"Spec": {"TaskTemplate": {"ContainerSpec": {"Image": "lablynx/lablynxone-api@sha256:" + "1" * 64}, "Networks": []}}}


class _R:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout, self.stderr = rc, out, ""


class Pending:
    """A swarm whose one-off tasks never start, and whose `service scale --detach=false` never answers."""

    def __init__(self, vols):
        self.calls, self.kw, self.vols = [], [], vols

    def __call__(self, argv, **kw):
        assert argv[0] == ENGINE
        a = argv[1:]
        self.calls.append(a)
        self.kw.append(kw)
        if a[:2] == ["service", "scale"]:
            raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
        if a[:2] == ["service", "inspect"]:
            return _R(out=json.dumps([API]))
        if a[:2] == ["service", "ps"]:
            return _R(out="Pending 2 hours ago|no suitable node (1 node not available for new tasks)")
        if a[:2] == ["volume", "inspect"]:
            name = a[-1]
            return _R(out=self.vols[name]) if name in self.vols else _R(1)
        if a[:2] in (["secret", "inspect"], ["config", "inspect"]):
            return _R(1)
        return _R()


def _vols(tmp_path, *names):
    out = {}
    for n in names:
        p = tmp_path / n
        p.mkdir()
        out["lablynxone_" + n] = str(p)
    return out


def test_every_engine_command_has_a_time_limit_and_a_silent_one_is_a_failed_step(tmp_path):
    fake = Pending({})
    d = SU.SwarmDriver("lablynxone", run=fake, sleep=lambda s: None, timeout=30)
    with pytest.raises(SU.TimedOut) as e:
        d.stop("api")
    assert isinstance(e.value, SU.StepFailed)
    assert "service scale" in e.value.why and "30 s" in e.value.why
    assert all(kw.get("timeout") == 30 for kw in fake.kw)


def test_a_platform_task_the_swarm_never_starts_ends_in_timed_out_with_its_state(tmp_path):
    fake = Pending(_vols(tmp_path, "update-sets", "update-shared", "oap-files-1-0-0"))
    d = SU.SwarmDriver("lablynxone", run=fake, sleep=lambda s: None, timeout=0)
    d.own = lambda path: None                       # not root here
    with pytest.raises(SU.TimedOut) as e:
        d.platform_step("read-only-state", "lablynx/lablynxone-api@sha256:" + "1" * 64)
    assert "Pending" in e.value.why and "no suitable node" in e.value.why
    assert fake.calls[-1][:2] == ["service", "rm"]  # the task is not left behind


def test_a_keys_task_the_swarm_never_starts_ends_in_timed_out_and_is_removed(tmp_path):
    fake = Pending(_vols(tmp_path, "restore-keys", "write-lock-record"))
    d = RR.SwarmKeysDriver("lablynxone", run=fake, sleep=lambda *_: None, timeout=0)
    d.own = lambda path: None
    t0 = time.monotonic()
    with pytest.raises(SU.TimedOut) as e:
        d.keys_copy("r1")
    assert time.monotonic() - t0 < 10
    assert e.value.step == "keys" and "Pending" in e.value.why
    assert fake.calls[-1][:2] == ["service", "rm"]


class SilentDriver:
    """A driver whose first platform step times out; records what was started again."""

    def __init__(self):
        self.started, self.maint = [], []

    def running(self):
        return {"api": "img-api", "worker": "img-worker", "db": "img-db"}

    def writers(self):
        return ["api", "worker"]

    def platform_step(self, step, image):
        if step == "read-only-state":
            raise SU.TimedOut("engine", "docker service ps lablynxone_update-task did not answer within 900 s")
        return {}

    def start(self, svc, image):
        self.started.append(svc)
        return True

    def image_of(self, svc):
        return "img-" + svc

    def maintenance(self, on, notice):
        self.maint.append(on)

    def report(self, row):
        pass


def test_a_timed_out_step_is_journaled_logged_and_everything_starts_as_it_was(tmp_path):
    lines, d = [], SilentDriver()
    u = RR.Rehearsal(d, str(tmp_path / "state"))
    u.log = lines.append
    code = u.backup_run("rb1", "Claude (test operator)")
    assert code == 1
    rows = [json.loads(x) for x in open(tmp_path / "state" / "rehearsals" / "rb1" / "journal.jsonl")]
    assert [(r["step"], r["event"]) for r in rows][:2] == [("read_only_was", "start"), ("read_only_was", "failed")]
    assert "did not answer within 900 s" in rows[1]["why"]
    assert any("did not answer" in x for x in lines)
    assert not os.path.exists(tmp_path / "state" / "open")          # finished, not left open
    assert d.maint == [False]


def test_log_lines_reach_the_file_at_once_while_the_tool_still_runs(tmp_path):
    log = tmp_path / "unit.log"
    code = ("import sys, time; sys.path.insert(0, %r); from oap_host import stack_update as SU; "
            "SU.say('2026-12-10T00:00:00Z read_only_was start'); time.sleep(30)" % os.path.join(W.ROOT, "host"))
    with open(log, "ab") as fh:
        p = subprocess.Popen([sys.executable, "-I", "-c", code], stdout=fh, stderr=fh)
    try:
        end = time.monotonic() + 15
        while time.monotonic() < end and b"read_only_was start" not in log.read_bytes():
            time.sleep(0.2)
        assert b"read_only_was start" in log.read_bytes(), "the line stayed in the buffer"
        assert p.poll() is None                                       # proved while the process is alive
    finally:
        p.kill()
        p.wait()


def test_the_tools_first_line_is_written_before_anything_can_wait(tmp_path):
    log = tmp_path / "unit.log"
    with open(log, "ab") as fh:
        r = subprocess.run([sys.executable, "-I", os.path.join(W.ROOT, "tools", "restore_rehearsal.py"),
                            "--state", str(tmp_path / "state"), "status"], stdout=fh, stderr=fh, timeout=60)
    assert r.returncode == 0
    assert b"tool start restore_rehearsal status" in log.read_bytes()
