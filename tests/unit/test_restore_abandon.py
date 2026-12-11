# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a scratch state folder and a stand-in driver; nothing is run on any server)
"""`restore abandon` (release item 5.7, 2026-12-11): a backup that stopped before its keys were copied leaves the
open marker set. Its only way out was `resume`, which starts every service it stopped on the images the backup
recorded. After the installation was wiped and installed again (rb4wipe-4 on lablynxone-test), Core runs a newer
image, so `resume` would have moved it back. `abandon` clears the marker and records the run `not_done`, starting and
stopping nothing, and only when the run's set has no keys and every service it stopped is running (1/1) now.
"""
import importlib.util as _iu
import json
import os

import pytest

import stack_update_world as W

_spec = _iu.spec_from_file_location("restore_rehearsal_abandon", os.path.join(W.ROOT, "tools", "restore_rehearsal.py"))
RR = _iu.module_from_spec(_spec)
_spec.loader.exec_module(RR)

RUN = "rbx-1"
STOPPED = ("worker", "api", "lablynx-one")


class Watch:
    """Answers replicas only; every other act is recorded so a test can prove nothing was started or stopped."""

    def __init__(self, down=()):
        self.down, self.acts = set(down), []

    def replicas(self, name):
        self.acts.append(("replicas", name))
        return "0/0" if name in self.down else "1/1"

    def report(self, row):
        """The lasting record's hand-off (the Swarm driver's does nothing); it starts and stops nothing."""
        self.acts.append(("report", row["update_id"]))

    def __getattr__(self, name):
        def act(*a, **kw):
            self.acts.append((name,) + a)
            raise AssertionError("abandon must not call %s" % name)
        return act


def _open_run(root, keys=None):
    """A backup run left open as rb4wipe-4 was: stopped services, set complete, no keys (or some)."""
    os.makedirs(os.path.join(root, "rehearsals", RUN), mode=0o700)
    imgs = {s: "img/%s:old" % s for s in STOPPED}
    plan = {"update_id": RUN, "kind": "backup", "approved_by": "tester", "downtime_notice": "",
            "from": {"version": "installed", "images": imgs}, "to": {"version": "installed", "images": imgs},
            "folders": [], "volumes": {}, "app_services": {}}
    st = {"plan": plan, "fingerprint": "f" * 64, "phase": "close", "done": [], "started": "2026-12-10T19:26:25Z",
          "set": {"parts": {"db": {"sha256": "a" * 64}}, "complete": True}}
    if keys:
        st["set"]["keys"] = keys
    with open(os.path.join(root, "rehearsals", RUN, "state.json"), "w") as fh:
        json.dump(st, fh)
    with open(os.path.join(root, "rehearsals", RUN, "journal.jsonl"), "w") as fh:
        for s in STOPPED:
            for ev in ("start", "done"):
                fh.write(json.dumps({"step": "stop:" + s, "event": ev, "update_id": RUN}) + "\n")
        fh.write(json.dumps({"step": "backup:keys", "event": "failed", "update_id": RUN}) + "\n")
    with open(os.path.join(root, "open"), "w") as fh:
        fh.write("rehearsal:" + RUN)


def _records(root):
    try:
        with open(os.path.join(root, "records.jsonl")) as fh:
            return [json.loads(x) for x in fh]
    except FileNotFoundError:
        return []


def _snapshot(root):
    out = {}
    for here, _d, files in os.walk(root):
        for f in files:
            with open(os.path.join(here, f), "rb") as fh:
                out[os.path.relpath(os.path.join(here, f), root)] = fh.read()
    return out


def test_abandon_refused_when_the_set_has_keys(tmp_path):
    root = str(tmp_path)
    _open_run(root, keys={"secrets/oap_pepper": "b" * 64})
    before = _snapshot(root)
    d = Watch()
    assert RR.Rehearsal(d, root).abandon() == 2
    assert _snapshot(root) == before
    assert all(a[0] == "replicas" for a in d.acts)


def test_abandon_refused_when_a_stopped_service_is_not_running(tmp_path):
    root = str(tmp_path)
    _open_run(root)
    before = _snapshot(root)
    d = Watch(down=("lablynx-one",))
    assert RR.Rehearsal(d, root).abandon() == 2
    assert _snapshot(root) == before
    assert all(a[0] == "replicas" for a in d.acts)


def test_abandon_refused_when_nothing_of_this_tool_is_open(tmp_path):
    root = str(tmp_path)
    assert RR.Rehearsal(Watch(), root).abandon() == 2
    with open(os.path.join(root, "open"), "w") as fh:
        fh.write("upd-7")
    before = _snapshot(root)
    assert RR.Rehearsal(Watch(), root).abandon() == 2
    assert _snapshot(root) == before


def test_abandon_clears_the_marker_and_records_not_done_and_starts_nothing(tmp_path):
    root = str(tmp_path)
    _open_run(root)
    d = Watch()
    assert RR.Rehearsal(d, root).abandon() == 0
    assert not os.path.exists(os.path.join(root, "open"))
    rows = _records(root)
    assert len(rows) == 1
    assert rows[0]["update_id"] == RUN and rows[0]["result"] == "not_done" and rows[0]["kind"] == "backup"
    assert rows[0]["reason"] == RR.ABANDON_REASON
    assert RR.ABANDON_REASON == ("abandoned: the installation was replaced after the backup (wipe and reinstall); "
                                 "nothing to put back")
    # every service the run stopped was checked, and nothing but that was done
    assert sorted(a[1] for a in d.acts if a[0] == "replicas") == sorted(STOPPED)
    assert [a for a in d.acts if a[0] != "replicas"] == [("report", RUN)]
    with open(os.path.join(root, "rehearsals", RUN, "journal.jsonl")) as fh:
        last = json.loads(fh.readlines()[-1])
    assert last["step"] == "abandon" and last["event"] == "done"
    assert RR.Rehearsal(d, root).status()["open"] is None


def test_abandon_reads_replicas_from_the_engine(tmp_path):
    """The Swarm driver's replicas: the service's own line of `service ls`, exact name only."""
    seen = []

    class _R:
        returncode, stderr = 0, ""
        stdout = "lablynxone_api-x 0/1\nlablynxone_api 1/1\noap-app-lablynx-one 1/1 (max 1 per node)\n"

    def run(argv, **kw):
        seen.append(argv)
        return _R()
    d = RR.SwarmKeysDriver("lablynxone", run=run, sleep=lambda *_: None, apps={"lablynx-one": "oap-app-lablynx-one"})
    assert d.replicas("api") == "1/1"
    assert d.replicas("lablynx-one") == "1/1"
    assert all(a[1:3] == ["service", "ls"] for a in seen)


@pytest.mark.parametrize("argv", [["abandon"]])
def test_abandon_is_a_command(tmp_path, argv):
    assert RR.main(["--state", str(tmp_path)] + argv) == 2      # nothing open: refused, nothing changed
    assert _snapshot(str(tmp_path)) == {}
