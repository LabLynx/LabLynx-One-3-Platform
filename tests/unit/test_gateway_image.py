# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A unit's gateway (build/gateway/gateway.py): the fixed list, and nothing else.

The gateway's own program is started on a loopback address of its own, with stand-in targets on the loopback address,
and stopped. No container runs: the gateway as Swarm holds it, on a unit's network and its application's, is proved on a
test server, not here. The subprocess is started with its signals at their defaults (default_signals), so
the tests pass under a parent that ignores SIGHUP, as the ship's hook does.
"""
import importlib.util
import os
import random
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
# The Platform root is three folders up; a checkout that nests it one level deeper is also read.
_ROOTS = [os.path.dirname(os.path.dirname(HERE)), os.path.dirname(os.path.dirname(os.path.dirname(HERE)))]
REPO = next((r for r in _ROOTS if os.path.exists(os.path.join(r, "build", "gateway", "gateway.py"))), _ROOTS[0])
GATEWAY = os.path.join(REPO, "build", "gateway", "gateway.py")
_spec = importlib.util.spec_from_file_location("lablynx_gateway", GATEWAY)
G = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(G)


def default_signals():
    """HUP, TERM, QUIT and INT at their defaults, as a container's entry point gets them, whatever the parent ignores."""
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGQUIT, signal.SIGINT):
        signal.signal(sig, signal.SIG_DFL)


def echo_server(tag):
    """A stand-in target on 127.0.0.1 that answers each connection with its tag and what it was sent."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)

    def serve():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            data = c.recv(100)
            c.sendall(tag + b":" + data)
            c.close()
    threading.Thread(target=serve, daemon=True).start()
    return s, s.getsockname()[1]


def ask(host, port, text=b"hello"):
    with socket.create_connection((host, port), timeout=5) as c:
        c.sendall(text)
        return c.recv(200)




CALLER = "sample-app--team-12-run"
KEY = "9f" * 32


def key_file(tmp_path, text=KEY):
    path = tmp_path / "oap_gateway_key"
    path.write_text(text + "\n")
    return str(path)


def gateway_env(listed, host=None, key=None, caller=CALLER):
    env = dict(os.environ, OAP_GATEWAY_FORWARD=listed)
    for name, value in (("OAP_GATEWAY_LISTEN", host), ("OAP_GATEWAY_KEY_FILE", key), ("OAP_GATEWAY_CALLER", caller)):
        env.pop(name, None)
        if value is not None:
            env[name] = value
    return env


def start(env_list, host, key):
    return subprocess.Popen([sys.executable, GATEWAY], env=gateway_env(env_list, host, key), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, preexec_fn=default_signals)


def line_server():
    """A stand-in relay that keeps everything each connection sent until it ends, and answers nothing."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    got = []

    def serve():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            data = b""
            c.settimeout(5)
            try:
                while True:
                    part = c.recv(4096)
                    if not part:
                        break
                    data += part
            except OSError:
                pass
            got.append(data)
            c.close()
    threading.Thread(target=serve, daemon=True).start()
    return s, s.getsockname()[1], got


def sent(host, port, text):
    with socket.create_connection((host, port), timeout=5) as c:
        c.sendall(text)
        c.shutdown(socket.SHUT_WR)
        time.sleep(0.2)


def test_the_gateway_carries_the_four_entries_and_answers_nothing_else(tmp_path):
    import host_stand_in  # noqa: F401  (puts LabLynx OAP Host on the path)
    from oap_host.relay import GATEWAY_LINE, gateway_mac
    targets = {name: echo_server(name.encode()) for name in ("api", "app", "unit")}
    relay, relay_port, got = line_server()
    host = "127.77.%d.%d" % (random.randint(1, 250), random.randint(1, 250))       # a loopback address of its own
    unit_port = targets["unit"][1]          # the unit's entry listens on the unit's own port, on the gateway's address
    listed = "7001=127.0.0.1:%d 7002=127.0.0.1:%d 7003=127.0.0.1:%d %d=127.0.0.1:%d" % (
        targets["api"][1], relay_port, targets["app"][1], unit_port, unit_port)
    p = start(listed, host, key_file(tmp_path))
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                socket.create_connection((host, 7003), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.05)
        assert ask(host, 7001) == b"api:hello" and ask(host, 7003) == b"app:hello"
        assert ask(host, targets["unit"][1]) == b"unit:hello"
        socket.create_connection((host, 7002), timeout=2).close()      # a connection that sends nothing reaches nothing
        connect = b"CONNECT api.outside.test:443 HTTP/1.1\r\nProxy-Authorization: Basic eDp5\r\n\r\n\x16\x03\x01"
        sent(host, 7002, connect)
        sent(host, 7002, connect)
        deadline = time.monotonic() + 5
        while len(got) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert len(got) == 2, "only the two connections that sent something reached the relay"
        nonces = []
        for data in got:
            first, _sep, after = data.partition(b"\r\n")
            assert after == connect, "the unit's own bytes follow the line, unread"
            m = GATEWAY_LINE.match(first.decode("ascii"))
            assert m and m.group("caller") == CALLER and abs(int(m.group("at")) - time.time()) < 30
            assert m.group("mac") == gateway_mac(KEY, CALLER, m.group("at"), m.group("nonce")), "signed with the unit's gateway key"
            nonces.append(m.group("nonce"))
        assert nonces[0] != nonces[1], "each connection has a nonce of its own"
        for port in (7000, 7004, 22, 5432):
            with pytest.raises(OSError):
                socket.create_connection((host, port), timeout=1).close()
        health = subprocess.run([sys.executable, GATEWAY, "health"], env=gateway_env(listed, host, key_file(tmp_path)),
                                capture_output=True, preexec_fn=default_signals, timeout=30)
        assert health.returncode == 0
        p.send_signal(signal.SIGTERM)
        assert p.wait(timeout=10) == 0, "a stop signal ends it"
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        for s, _port in targets.values():
            s.close()
        relay.close()


@pytest.mark.parametrize("what, caller, key, words", [
    ("no caller", None, KEY, "OAP_GATEWAY_CALLER"),
    ("an application, not a unit", "sample-app", KEY, "OAP_GATEWAY_CALLER"),
    ("no key file", CALLER, None, "cannot be read"),
    ("a short key", CALLER, "abc", "too short"),
])
def test_the_gateway_will_not_start_without_its_units_key_and_caller(tmp_path, what, caller, key, words):
    listed = "7001=api:8000 7002=relay:8080 7003=app:18200 18300=unit:18300"
    path = key_file(tmp_path, key) if key else str(tmp_path / "missing")
    r = subprocess.run([sys.executable, GATEWAY], env=gateway_env(listed, key=path, caller=caller), capture_output=True, text=True,
                       preexec_fn=default_signals, timeout=30)
    assert r.returncode == 2 and "refused" in r.stderr and words in r.stderr, what
    h = subprocess.run([sys.executable, GATEWAY, "health"], env=gateway_env(listed, key=path, caller=caller), capture_output=True,
                       preexec_fn=default_signals, timeout=30)
    assert h.returncode == 1, "its health check fails too"


@pytest.mark.parametrize("listed, words", [
    ("", "exactly four"),
    ("7001=api:8000 7002=relay:8080 7003=app:18200", "exactly four"),
    ("7001=api:8000 7002=relay:8080 7003=app:18200 18300=unit:18300 7004=db:5432", "exactly four"),
    ("7001=db:5432 7002=relay:8080 7003=app:18200 18300=unit:18300", None),
    ("7009=api:8000 7002=relay:8080 7003=app:18200 18300=unit:18300", "listens on 7009"),
    ("7001=api:8000 7002=relay:8080 7003=app:18200 7001=unit:7001", "unit's own entry"),
    ("7001=api:8000 7002=relay:8080 7003=app:18200 18300=unit:18301", "unit's own entry"),
    ("7001=api 7002=relay:8080 7003=app:18200 18300=unit:18300", "LISTEN=HOST:PORT"),
])
def test_the_gateway_refuses_any_other_list(listed, words):
    if words is None:       # the gateway checks the shape; which service each role is, the provisioning service checks
        assert len(G.forwards(listed)) == 4
        return
    with pytest.raises(ValueError) as e:
        G.forwards(listed)
    assert words in str(e.value)
    r = subprocess.run([sys.executable, GATEWAY], env=gateway_env(listed), capture_output=True, text=True,
                       preexec_fn=default_signals, timeout=30)
    assert r.returncode == 2 and "refused" in r.stderr
