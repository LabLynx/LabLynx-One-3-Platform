# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a recording stand-in for the engine command; nothing is run on any server)
"""5.7 step 3.1 on lablynxone-test (2026-12-11 01:41 UTC): restore r57-b4-2-restore-1 put back the database, the file
store and Core's folder, then stopped closed at rb:earlier: "readyz answered not ready (exit 1)".

The Swarm driver asked http://api:8710/readyz from a one-off task on the stack's network. /readyz answers only a
caller on the API's own loopback (D.3996, oap/main.py _local: anyone else gets 404), so that question could never
pass on a live swarm, and it was asked once, straight after the start. The driver now asks from inside the API's
own running container (its loopback), and asks again every few seconds until it answers ready or a time limit
passes (D.4859: every wait ends), naming the checks that were not ok.
"""
import json

import stack_update_world  # noqa: F401  (puts host/ on the path)
from oap_host import stack_update as SU

ENGINE = "do" + "cker"


class _R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class Engine:
    def __init__(self, answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, argv, **kw):
        assert argv[0] == ENGINE
        a = argv[1:]
        self.calls.append(a)
        if a[0] == "ps":
            return _R(out="c0ffee\n")
        if a[0] == "exec":
            return self.answers.pop(0) if self.answers else _R(1, out="not ready")
        if a[:2] == ["service", "create"]:
            raise AssertionError("a one-off task on the network cannot reach /readyz (D.3996)")
        return _R()


def _driver(eng, timeout=60):
    slept = []
    d = SU.SwarmDriver("lablynxone", run=eng, sleep=slept.append, timeout=timeout)
    return d, slept


def test_ready_is_asked_on_the_apis_own_loopback_and_asked_again_until_ready():
    eng = Engine([_R(1, out=json.dumps({"ok": False, "checks": {"database": "unreachable (OSError)"}})), _R(0, out="ready")])
    d, slept = _driver(eng)
    ok, why = d.health("api")
    assert ok and why == "ready" and slept == [5]
    ex = [c for c in eng.calls if c[0] == "exec"]
    assert len(ex) == 2 and ex[0][1] == "c0ffee"
    assert "127.0.0.1:8710/readyz" in " ".join(ex[0])
    ps = [c for c in eng.calls if c[0] == "ps"][0]
    assert "label=com.docker.swarm.service.name=lablynxone_api" in ps


def test_never_ready_ends_and_names_the_checks():
    eng = Engine([])
    eng.answers = [_R(1, out='{"ok": false, "checks": {"migrations": "behind: at 0044, newest file 0046"}}')] * 1000
    d, slept = _driver(eng, timeout=900)
    ok, why = d.health("api")
    assert not ok
    assert sum(slept) < 300 and len([c for c in eng.calls if c[0] == "exec"]) == 60, "ends within 300 s of waiting"
    assert "behind: at 0044" in why
