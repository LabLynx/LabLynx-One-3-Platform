# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A team's editor through the application's own address: the units sample's forwarding.

A unit has no address of its own. A person reaches a team's editor only through the application's own service, which hands
the person's ticket to the running edit unit of that team; the unit redeems it with its own key, so the platform refuses a
person outside the team, and the application's service refuses them too. Then the service forwards the editor's requests
and its websocket to that unit, both ways, and the unit receives no Cookie, no Authorization and no session header of the
person's. A session opened for one team reaches no other team's unit.

Here the real application service (oap/host/sample-units/server/app.py) and a real edit unit (server/edit.py) run as
processes on free loopback ports, and a stand-in for the platform's API answers the two calls they make: the units list and
the ticket redemption, which refuses a person outside team 12 as the platform does. Nothing here reaches a live installation.
"""
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "host", "sample-units")
APP_KEY, UNIT_KEY = "the-applications-key", "the-units-key"
INSIDE, OUTSIDE = "ticket-for-a-person-in-team-12", "ticket-for-a-person-in-team-13"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class StandIn(BaseHTTPRequestHandler):
    """The platform's two answers: the application's units, and a ticket redeemed by the unit's own key."""
    unit_port = None
    seen = []

    def answer(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        StandIn.seen.append(("GET", self.path, self.headers.get("Authorization")))
        if self.path == "/api/v2/oap/units" and self.headers.get("Authorization") == APP_KEY:
            self.answer(200, [{"kind": "edit", "name": "t12", "teams": [12], "state": "running",
                               "reported": {"state": "running", "address": "127.0.0.1:%d" % StandIn.unit_port}},
                              {"kind": "edit", "name": "t14", "teams": [14], "state": "stopped", "reported": {"state": "stopped"}}])
        else:
            self.answer(403, {"message": "no"})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(size) or b"{}")
        StandIn.seen.append(("POST", self.path, self.headers.get("Authorization")))
        if self.path != "/api/v2/oap/application-tickets/redeem" or self.headers.get("Authorization") != UNIT_KEY:
            self.answer(403, {"message": "That key cannot redeem a ticket."})
        elif body.get("ticket") == INSIDE and body.get("state") == "s":
            self.answer(200, {"userid": 7, "email": "a@example.com", "firstname": "A", "lastname": "Person", "app_session": "x" * 32})
        else:
            self.answer(403, {"message": "That person is not in this unit's team."})

    def log_message(self, *_a):
        pass


def wait_for(port):
    end = time.time() + 15
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.1)
    raise AssertionError("nothing answered on port %d" % port)


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("units-forwarding")
    api_port, app_port, unit_port = free_port(), free_port(), free_port()
    StandIn.unit_port = unit_port
    api = ThreadingHTTPServer(("127.0.0.1", api_port), StandIn)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d/api/v2" % api_port
    (tmp / "app").mkdir()
    (tmp / "unit").mkdir()
    (tmp / "secret").write_text("s" * 64)
    common = dict(os.environ, OAP_API_BASE=base, OAP_APP="sample-units", OAP_APP_VERSION="1.0.0", PYTHONDONTWRITEBYTECODE="1")
    app = subprocess.Popen([sys.executable, os.path.join(SAMPLE, "server", "app.py")],
                           env=dict(common, OAP_API_KEY=APP_KEY, OAP_APP_PORT=str(app_port), OAP_APP_DATA=str(tmp / "app")),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    unit = subprocess.Popen([sys.executable, os.path.join(SAMPLE, "server", "edit.py")],
                            env=dict(common, OAP_API_KEY=UNIT_KEY, OAP_UNIT="t12", OAP_UNIT_KIND="edit", OAP_UNIT_TEAMS="12",
                                     OAP_UNIT_PORT=str(unit_port), OAP_APP_DATA=str(tmp / "unit"),
                                     OAP_UNIT_SECRET_FILE=str(tmp / "secret"), PYTHONPATH=os.path.join(SAMPLE, "server", "lib")),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_for(app_port)
        wait_for(unit_port)
        yield {"app": app_port, "unit": unit_port}
    finally:
        for p in (app, unit):
            p.terminate()
            p.wait(timeout=10)
        api.shutdown()


def call(port, method, path, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=data, method=method,
                                 headers=dict({"Content-Type": "application/json"}, **(headers or {})))
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def through_the_front(headers=None):
    """What the web front adds on the way to the application's own address."""
    return dict({"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https"}, **(headers or {}))


def session(world, ticket=INSIDE, team=12):
    return call(world["app"], "POST", "/api/team/%d/session" % team, {"ticket": ticket, "state": "s"}, through_the_front())


def websocket(port, path, headers):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    key = base64.b64encode(os.urandom(16)).decode()
    lines = ["GET %s HTTP/1.1" % path, "Host: demo-sample-units.example.test", "Upgrade: websocket", "Connection: Upgrade",
             "Sec-WebSocket-Key: %s" % key, "Sec-WebSocket-Version: 13"] + ["%s: %s" % kv for kv in headers.items()]
    s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    head = b""
    while b"\r\n\r\n" not in head:
        got = s.recv(1)
        if not got:
            break
        head += got
    return s, head.decode("latin-1")


def ws_send(s, text):
    data, mask = text.encode(), os.urandom(4)
    s.sendall(bytes([0x81, 0x80 | len(data)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))


def ws_recv(s):
    def exactly(n):
        out = b""
        while len(out) < n:
            got = s.recv(n - len(out))
            if not got:
                raise AssertionError("the websocket closed")
            out += got
        return out
    head = exactly(2)
    size = head[1] & 0x7F
    if size == 126:
        size = struct.unpack("!H", exactly(2))[0]
    return exactly(size).decode()


def test_a_person_in_the_team_opens_its_editor_through_the_applications_address(world):
    status, got = session(world)
    assert status == 200 and got["team"] == 12 and got["session"], got
    status, seen = call(world["app"], "GET", "/api/team/12/editor", headers=through_the_front(
        {"X-Sample-Session": got["session"], "Cookie": "PHPSESSID=the-persons-session", "Authorization": "Bearer the-persons-token"}))
    assert status == 200, seen
    assert (seen["unit"], seen["userid"]) == ("t12", 7)
    assert seen["saw_cookie"] is False and seen["saw_authorization"] is False, "a Cookie or Authorization reached the unit"
    assert ("POST", "/api/v2/oap/application-tickets/redeem", UNIT_KEY) in StandIn.seen, "the unit, not the service, redeemed it"
    assert ("POST", "/api/v2/oap/application-tickets/redeem", APP_KEY) not in StandIn.seen


def test_the_editors_websocket_carries_both_ways_and_no_cookie_reaches_the_unit(world):
    _status, got = session(world)
    s, head = websocket(world["app"], "/api/team/12/editor/ws", through_the_front(
        {"X-Sample-Session": got["session"], "Cookie": "PHPSESSID=the-persons-session", "Authorization": "Bearer t"}))
    try:
        assert head.startswith("HTTP/1.1 101") or head.startswith("HTTP/1.0 101"), head
        opened = json.loads(ws_recv(s))
        assert opened["opened"] and opened["unit"] == "t12" and not opened["saw_cookie"] and not opened["saw_authorization"]
        ws_send(s, "hello from the browser")
        assert ws_recv(s) == "t12 heard: hello from the browser"
        ws_send(s, "and again")
        assert ws_recv(s) == "t12 heard: and again"
    finally:
        s.close()


def test_a_person_outside_the_team_is_refused_by_the_applications_service(world):
    status, got = session(world, ticket=OUTSIDE)
    assert status == 403 and "not in team 12" in got["message"]


def test_no_session_or_another_teams_session_reaches_no_unit(world):
    status, _got = call(world["app"], "GET", "/api/team/12/editor", headers=through_the_front())
    assert status == 401
    status, _got = call(world["app"], "GET", "/api/team/12/editor", headers=through_the_front({"X-Sample-Session": "made-up"}))
    assert status == 401
    _status, got = session(world)
    status, said = call(world["app"], "GET", "/api/team/14/editor", headers=through_the_front({"X-Sample-Session": got["session"]}))
    assert status == 403 and "team 12" in said["message"]


def test_a_team_with_no_editor_running_gets_none(world):
    status, got = session(world, team=14)
    assert status == 404 and "no editor running" in got["message"]


def test_the_unit_answers_only_its_application_on_the_loopback(world):
    """No host or path reaches a unit directly: it listens on the loopback alone, opens a session only for a caller that
    came through no proxy, and opens its editor only with a session its application opened."""
    status, _got = call(world["unit"], "POST", "/session", {"ticket": INSIDE, "state": "s"}, through_the_front())
    assert status == 403
    status, _got = call(world["unit"], "GET", "/editor")
    assert status == 401
    with open(os.path.join(SAMPLE, "server", "lib", "sample_unit.py"), encoding="utf-8") as fh:
        assert 'ThreadingHTTPServer(("127.0.0.1", int(env("OAP_UNIT_PORT")))' in fh.read()


def test_the_manifest_asks_for_what_the_editor_needs():
    with open(os.path.join(SAMPLE, "manifest.json"), encoding="utf-8") as fh:
        m = json.load(fh)
    edit = next(u for u in m["units"] if u["kind"] == "edit")
    assert edit.get("key") == {"act_for": "team"} and "api:identity.read" in m["permissions"]
    assert (m.get("route") or {}).get("websockets") is True
