# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The sample application's versions (task 776): 1.2.0 and 1.2.1 answer their health check, 1.2.2 never starts, on
purpose. Runs the real oap/host/sample/server/app.py on the loopback; touches nothing else."""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "host", "sample", "server", "app.py")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def start(version, tmp_path):
    port = free_port()
    env = dict(os.environ, OAP_API_BASE="http://127.0.0.1:9/api/v2", OAP_API_KEY="k", OAP_APP_PORT=str(port),
               OAP_APP_HEALTH="/healthz", OAP_APP_DATA=str(tmp_path), OAP_APP_VERSION=version)
    return port, subprocess.Popen([sys.executable, "-I", APP], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


@pytest.mark.parametrize("version", ["1.2.0", "1.2.1"])
def test_a_healthy_version_answers_its_health_check(version, tmp_path):
    port, proc = start(version, tmp_path)
    try:
        until = time.monotonic() + 10
        while True:
            try:
                with urllib.request.urlopen("http://127.0.0.1:%d/healthz" % port, timeout=2) as r:
                    assert r.status == 200 and json.load(r) == {"ok": True}
                    break
            except OSError:
                assert proc.poll() is None, "sample-app %s stopped" % version
                assert time.monotonic() < until, "sample-app %s never answered /healthz" % version
                time.sleep(0.1)
    finally:
        proc.kill()
        proc.wait()


def test_1_2_2_never_starts(tmp_path):
    port, proc = start("1.2.2", tmp_path)
    out, _ = proc.communicate(timeout=10)
    assert proc.returncode == 3
    assert b"will not start, on purpose" in out
    with pytest.raises(OSError):
        urllib.request.urlopen("http://127.0.0.1:%d/healthz" % port, timeout=1)
