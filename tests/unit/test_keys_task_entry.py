# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a recording stand-in for the engine command; nothing is run on any server)
"""5.7 backup r57-b4-1 on lablynxone-test (2026-12-11 00:57 UTC): with D.4860 fixed (the keys volume and the run's
folder belong to 10001, readout seq 4064), the keys task still ended at once with "task: non-zero exit (1)".

The keys task runs the API image. That image's ENTRYPOINT (build/api/entry.sh) runs `python -m oap.cli migrate` before
the command, and the keys task gives it no database address, network or environment, so migrate failed and the copy
never ran. The keys task now names its own entry (python), so only the copy runs; and a failed keys task's own last
log lines are kept in the reason, as D.4776 made the update task's, so the next failure says why.
"""
import importlib.util as _iu
import json
import os

import pytest

import stack_update_world as W
from oap_host import stack_update as SU

_spec = _iu.spec_from_file_location("restore_rehearsal_keys_entry", os.path.join(W.ROOT, "tools", "restore_rehearsal.py"))
RR = _iu.module_from_spec(_spec)
_spec.loader.exec_module(RR)

ENGINE = "do" + "cker"


class _R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class Engine:
    def __init__(self, tmp, state="Complete 1 second ago", log=""):
        self.vols, self.calls, self.state, self.log = {}, [], state, log
        for v in ("restore-keys", "write-lock-record"):
            os.makedirs(os.path.join(tmp, v))
            self.vols["lablynxone_" + v] = os.path.join(tmp, v)

    def __call__(self, argv, **kw):
        assert argv[0] == ENGINE
        a = argv[1:]
        self.calls.append(a)
        if a[:2] == ["volume", "inspect"]:
            return _R(out=self.vols[a[-1]]) if a[-1] in self.vols else _R(1)
        if a[:2] == ["service", "inspect"]:
            return _R(out=json.dumps([{"Spec": {"TaskTemplate": {"ContainerSpec": {
                "Image": "lablynx/lablynxone-api@sha256:" + "1" * 64}}}}]))
        if a[:2] == ["service", "ps"]:
            return _R(out=self.state)
        if a[:2] == ["service", "logs"]:
            return _R(out=self.log)
        if a[:2] == ["secret", "inspect"]:
            return _R(0) if a[-1] == "lablynxone_oap_pepper" else _R(1)
        if a[:2] == ["config", "inspect"]:
            return _R(1)
        return _R()


def _driver(tmp, monkeypatch, **kw):
    eng = Engine(tmp, **kw)
    d = RR.SwarmKeysDriver("lablynxone", run=eng, sleep=lambda *_: None)
    monkeypatch.setattr(d, "own", lambda p: None)
    return d, eng


def test_the_keys_task_runs_python_itself_not_the_api_images_entry(tmp_path, monkeypatch):
    d, eng = _driver(str(tmp_path), monkeypatch)
    d.keys_copy("rb1")
    create = [c for c in eng.calls if c[:2] == ["service", "create"]]
    assert len(create) == 1
    c = create[0]
    assert "--entrypoint" in c, "the API image's entry runs migrate first, which fails in the keys task"
    assert c[c.index("--entrypoint") + 1] == "python"
    img = c.index("lablynx/lablynxone-api@sha256:" + "1" * 64)
    assert c[img + 1:img + 3] == ["-I", "-c"], "after the image: python's own arguments, the copy script"
    assert c[-2:] == ["rb1", "oap_pepper"]


def test_a_failed_keys_task_says_why_from_its_own_log(tmp_path, monkeypatch):
    d, eng = _driver(str(tmp_path), monkeypatch, state='Failed 1 second ago|"task: non-zero exit (1)"',
                     log="lablynxone_keys-task.1.x | PermissionError: [Errno 13] Permission denied: '/srv/keys/rb1'\n"
                         "lablynxone_keys-task.1.x | password=hunter2\n")
    with pytest.raises(SU.StepFailed) as e:
        d.keys_copy("rb1")
    assert "Permission denied: '/srv/keys/rb1'" in e.value.why
    assert "hunter2" not in e.value.why
    assert ["service", "rm", "lablynxone_keys-task"] == [c for c in eng.calls if c[:2] == ["service", "rm"]][-1]
