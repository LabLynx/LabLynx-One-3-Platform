# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (stand-in drivers and a recording stand-in for the engine command; nothing is run on any server)
"""Two faults read from the hung 5.7 backup rb4wipe-4 on lablynxone-test (2026-12-10, readout seq 3917).

  * D.4860: the keys volume's top folder, and the run's folder in it, were root's alone (drwx------ 0 0), so the keys
    task, which runs as the platform's account (10001), could not reach its secrets folder and failed at once
    ("the keys task ended: Failed"). Both now belong to that account (0700), as D.4777 made the update tool's sets and
    shared volumes; the configs and the write-lock record are still written by root into folders only it and that
    account can open.
  * D.4861: starting everything again after a backup (and after one that did not finish) went in the reverse of the
    stop order, which put the applications (oap-app-lablynx-one) before the API; an application that waits on the
    API never settled and the restart waited on it. The API starts first, then everything else in the old order.
"""
import importlib.util as _iu
import json
import os

import stack_update_world as W
from oap_host import stack_update as SU

_spec = _iu.spec_from_file_location("restore_rehearsal_d4860", os.path.join(W.ROOT, "tools", "restore_rehearsal.py"))
RR = _iu.module_from_spec(_spec)
_spec.loader.exec_module(RR)

ENGINE = "do" + "cker"


class _R:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout, self.stderr = rc, out, ""


class KeysSwarm:
    """Volumes are folders; the keys task completes; nothing else exists."""

    def __init__(self, tmp):
        self.vols = {}
        for v in ("restore-keys", "write-lock-record"):
            os.makedirs(os.path.join(tmp, v))
            self.vols["lablynxone_" + v] = os.path.join(tmp, v)

    def __call__(self, argv, **kw):
        assert argv[0] == ENGINE
        a = argv[1:]
        if a[:2] == ["volume", "inspect"]:
            return _R(out=self.vols[a[-1]]) if a[-1] in self.vols else _R(1)
        if a[:2] == ["service", "inspect"]:
            return _R(out=json.dumps([{"Spec": {"TaskTemplate": {"ContainerSpec": {
                "Image": "lablynx/lablynxone-api@sha256:" + "1" * 64}}}}]))
        if a[:2] == ["service", "ps"]:
            return _R(out="Complete 1 second ago")
        if a[:2] in (["secret", "inspect"], ["config", "inspect"]):
            return _R(1)
        return _R()


def test_d4860_the_keys_volume_and_the_runs_folder_belong_to_the_platform_account(tmp_path, monkeypatch):
    fake = KeysSwarm(str(tmp_path))
    d = RR.SwarmKeysDriver("lablynxone", run=fake, sleep=lambda *_: None)
    owned = []
    monkeypatch.setattr(d, "own", lambda p: owned.append(p))
    monkeypatch.setattr(RR.os, "geteuid", lambda: 0)          # the tool runs as root on the server
    monkeypatch.setattr(RR.os, "chown", lambda *a: None)      # not root here
    d.keys_copy("rb1")
    root = fake.vols["lablynxone_restore-keys"]
    assert root in owned, "the keys volume's top folder stays root's, so the keys task (10001) cannot enter it"
    assert os.path.join(root, "rb1") in owned, "the run's folder stays root's, so the keys task cannot enter it"
    assert os.path.join(root, "rb1", "secrets") in owned
    assert SU.TASK_UID == 10001


def test_d4860_own_gives_a_folder_to_the_task_account_readable_by_it_alone(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(SU.os, "chown", lambda p, u, g: calls.append((p, u, g)))
    p = tmp_path / "keys"
    p.mkdir(mode=0o755)
    SU.SwarmDriver("lablynxone", run=lambda *a, **k: _R()).own(str(p))
    assert calls == [(str(p), 10001, 10001)]
    assert os.stat(p).st_mode & 0o777 == 0o700


class StartOrderDriver:
    """The services of the live stack in rb4wipe-4, with its application; records the order things start in."""

    IMAGES = {s: "img-" + s for s in ("api", "worker", "backup", "backup-nightly", "host", "relay", "admin", "alerts",
                                       "db", "front", "lablynx-one")}

    def __init__(self, fail_keys=False):
        self.started, self.fail_keys = [], fail_keys

    def running(self):
        return dict(self.IMAGES)

    def writers(self):
        return [s for s in self.IMAGES if s not in SU.KEPT_UP]

    def platform_step(self, step, image):
        if step == "read-only-state":
            return {"read_only": False}
        if step == "counts":
            return {"teams": 1}
        if step.startswith("part-check:"):
            return {"name": step.split(":", 1)[1], "sha256": "0" * 64}
        if step == "db-sums":
            return {"schema": "s", "tables": {}}
        return {}

    def folder_step(self, step, part, image):
        return {"name": step.split(":", 1)[1] if ":" in step else part, "sha256": "0" * 64, "tree_sha256": "1" * 64,
                "entries": 1}

    def keys_copy(self, run):
        if self.fail_keys:
            raise SU.StepFailed("keys", "the keys task ended: Failed less than a second ago")
        return {"secrets/oap_pepper": "2" * 64}

    def stop(self, svc):
        return True

    def stopped(self, svc):
        return True

    def start(self, svc, image):
        self.started.append(svc)
        return True

    def image_of(self, svc):
        return "img-" + svc

    def maintenance(self, on, notice):
        pass

    def report(self, row):
        pass

    def alert(self, text):
        pass


def _backup(tmp_path, d):
    u = RR.Rehearsal(d, str(tmp_path / "state"))
    u.log = lambda *_: None
    return u.backup_run("rb1", "Claude (test operator)", folders=["lablynx-one"],
                        volumes={"lablynx-one": "oap-app-lablynx-one-data"},
                        app_services={"lablynx-one": "oap-app-lablynx-one"})


def test_d4861_after_a_backup_the_api_starts_before_every_application(tmp_path):
    d = StartOrderDriver()
    assert _backup(tmp_path, d) == 0
    assert d.started[0] == "api", "started in this order: %s" % d.started
    assert d.started.index("api") < d.started.index("lablynx-one")
    assert d.started.index("api") < d.started.index("alerts")
    assert sorted(d.started) == sorted(s for s in StartOrderDriver.IMAGES if s not in SU.KEPT_UP)


def test_d4861_after_a_backup_that_failed_the_api_starts_first_too(tmp_path):
    d = StartOrderDriver(fail_keys=True)                         # the keys step failed, as in rb4wipe-4
    assert _backup(tmp_path, d) == 1
    assert d.started[0] == "api", "started in this order: %s" % d.started
    assert not os.path.exists(tmp_path / "state" / "open")


def test_d4861_the_start_order_is_the_api_then_the_reverse_of_the_stop_order(tmp_path):
    u = SU.Update(StartOrderDriver(), str(tmp_path / "state"))
    plan = {"from": {"images": dict(StartOrderDriver.IMAGES)}}
    stop = u.stop_list(plan)
    start = u.start_list(plan)
    assert start[0] == "api" and sorted(start) == sorted(stop)
    early = [s for s in ("api", "relay", "host") if s in stop]                  # D.5235: then the relay and the Host
    assert start[:len(early)] == early
    assert start[len(early):] == [s for s in reversed(stop) if s not in early]
