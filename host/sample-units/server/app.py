# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The units sample's application service: a package that runs more than one service.

It declares two unit kinds, run and edit, and asks LabLynx OAP for its units with its own key, as any application does.
It exists so units can be proved on a real server. It is not a template for a product.

Its routes, all on the loopback port the Host gives it:
  GET  /healthz                    the Host's health check
  PUT  /ask/<kind>/<name>          {"teams": [..], "state": "running"|"stopped"}: asked of LabLynx OAP with this application's key
  DELETE /ask/<kind>/<name>        the unit removed (its folder is kept)
  GET  /units                      this application's units, as LabLynx OAP holds them
  GET  /probe?peer=<instance>      from inside this service: whether it can read a unit's credential and open the units' folders
  GET  /quiesce-log                when the Host asked this service to pause, and when it was stopped
  POST /oap/quiesce                NEVER ANSWERS, on purpose: the Host must give up after 30 seconds and stop it for the copy
  POST /oap/resume                 answers 200

A person reaches a team's editor unit only through these, at the application's own address (its route asks for websockets):
  POST /api/team/<team>/session    {ticket, state} from the page: the service picks the running edit unit of that team and
                                   hands the ticket to it; the unit redeems it with its own key, so the platform refuses a
                                   person outside the team, and this service refuses them too. The answer is this service's
                                   own session, which the page sends as X-Sample-Session.
  GET  /api/team/<team>/editor     forwarded to that unit, with no Cookie, Authorization or session header of the person's
  GET  /api/team/<team>/editor/ws  the same, as a websocket, carried both ways
A session opened for one team reaches no other team's unit. A unit has no address of its own.

The /ask, /units and /probe routes answer only a caller on this server's loopback that came through no proxy: a request
carrying any forwarding header, or a Host header other than the loopback, is refused. Their only power is asking for this
application's own units, inside the ceilings a site administrator approved.
"""
import json
import os
import secrets
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API = os.environ["OAP_API_BASE"]
KEY = os.environ["OAP_API_KEY"]
PORT = int(os.environ["OAP_APP_PORT"])
HEALTH = os.environ.get("OAP_APP_HEALTH", "/healthz")
DATA = os.environ["OAP_APP_DATA"]
VERSION = os.environ.get("OAP_APP_VERSION", "")
LOG = os.path.join(DATA, "quiesce.log")
FORWARDED = ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "via")
MAX_BODY = 4096


def note(what):
    """One line in the data folder: what happened and when (epoch seconds), so the next version can read it back."""
    try:
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": time.time(), "what": what, "version": VERSION}) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass


def stopped(_sig, _frame):
    note("stopped")
    sys.exit(0)


signal.signal(signal.SIGTERM, stopped)


def api(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(API + path, data=data, method=method,
                                 headers={"Authorization": KEY, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"null")
        except ValueError:
            return e.code, None


def try_read(path):
    try:
        with open(path, "rb") as fh:
            fh.read(1)
        return "read"
    except PermissionError:
        return "refused"
    except FileNotFoundError:
        return "missing"
    except OSError as e:
        return "refused: %s" % e.__class__.__name__


def try_list(path):
    try:
        os.listdir(path)
        return "listed"
    except PermissionError:
        return "refused"
    except FileNotFoundError:
        return "missing"
    except OSError as e:
        return "refused: %s" % e.__class__.__name__


def probe(query):
    """What this service, the application's own, can reach of its units: never a unit's credential or folder."""
    peers = [p for p in query.get("peer", []) if p and "/" not in p and ".." not in p]
    out = {"service": "application", "version": VERSION, "user": os.getuid(), "credentials": {}, "folders": {}}
    for inst in peers:
        out["credentials"][inst] = try_read("/run/credentials/oap-unit@%s.service/unit-secret" % inst)
        out["credentials"][inst + " (file)"] = try_read("/etc/oap-apps/%s.secret" % inst)
        unit = inst.split("--")[-1]
        out["folders"][unit] = try_list("/var/lib/oap-apps/%s--%s" % (os.environ.get("OAP_APP", "sample-units"), unit))
    out["own_data"] = try_list(DATA)
    return out


# ----------------------------------------------------------------------------------- a person, through to a team's unit
SESSIONS = {}          # this service's own session -> {team, address, token}
NOT_PASSED = ("cookie", "authorization", "x-sample-session", "host", "connection", "upgrade", "content-length") + FORWARDED


def team_path(path):
    """(team, rest) of /api/team/<team>/<rest>, or None."""
    bits = path.split("?")[0].split("/")
    if len(bits) >= 5 and bits[:3] == ["", "api", "team"] and bits[3].isdigit():
        return int(bits[3]), "/" + "/".join(bits[4:])
    return None


def editor_of(team):
    """The address of the running edit unit that serves this team, as the platform's record of units says, or None."""
    status, rows = api("GET", "/oap/units")
    for u in rows if status == 200 and isinstance(rows, list) else []:
        got = u.get("reported") or {}
        if u.get("kind") == "edit" and team in (u.get("teams") or []) and u.get("state") == "running" \
                and got.get("state") == "running" and got.get("address"):
            return got["address"]
    return None


def to_unit(address, method, path, headers, body=None):
    host, _, port = address.rpartition(":")
    conn = socket.create_connection((host or "127.0.0.1", int(port)), timeout=15)
    lines = ["%s %s HTTP/1.1" % (method, path), "Host: 127.0.0.1", "Connection: %s" % ("Upgrade" if "Upgrade" in headers else "close")]
    lines += ["%s: %s" % (k, v) for k, v in headers.items()]
    if body is not None:
        lines.append("Content-Length: %d" % len(body))
    conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + (body or b""))
    return conn


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class Handler(BaseHTTPRequestHandler):
    def answer(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def local(self):
        """Only a caller on this server's loopback, through no proxy."""
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
        if any(self.headers.get(h) for h in FORWARDED) or host not in ("127.0.0.1", "localhost"):
            self.answer(403, {"message": "Only a caller on this server's loopback may ask that."})
            return False
        return True

    def body(self):
        try:
            size = int(self.headers.get("Content-Length") or 0)
            got = json.loads(self.rfile.read(size)) if 0 < size <= MAX_BODY else None
        except ValueError:
            got = None
        return got if isinstance(got, dict) else None

    def unit_path(self):
        bits = self.path.split("?")[0].strip("/").split("/")
        return bits[1:] if len(bits) == 3 and bits[0] == "ask" else None

    def passed_on(self):
        """The person's request headers the unit may see: never a Cookie, an Authorization, this service's session or a
        forwarding header."""
        return {k: v for k, v in self.headers.items() if k.lower() not in NOT_PASSED}

    def to_editor(self, team, rest):
        """GET /api/team/<team>/editor and its websocket, forwarded to that team's unit for a session opened for that team."""
        held = SESSIONS.get(self.headers.get("X-Sample-Session") or "")
        if held is None:
            self.answer(401, {"message": "Open a session for this team first."})
            return
        if held["team"] != team:
            self.answer(403, {"message": "This session was opened for team %d, not team %d." % (held["team"], team)})
            return
        headers = dict(self.passed_on(), **{"X-Unit-Session": held["token"]})
        websocket = (self.headers.get("Upgrade") or "").lower() == "websocket"
        if websocket:
            headers["Upgrade"] = "websocket"
        try:
            conn = to_unit(held["address"], "GET", rest, headers)
        except OSError:
            self.answer(502, {"message": "The editor for team %d is not answering." % team})
            return
        self.close_connection = True
        if not websocket:
            with conn:
                answer = b""
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    answer += data
            self.connection.sendall(answer)
            return
        conn.settimeout(None)
        back = threading.Thread(target=pipe, args=(conn, self.connection), daemon=True)
        back.start()
        pipe(self.connection, conn)
        back.join(timeout=5)

    def open_session(self, team):
        asked = self.body()
        if asked is None or not isinstance(asked.get("ticket"), str) or not isinstance(asked.get("state"), str):
            self.answer(400, {"message": "Send the person's ticket and its state."})
            return
        address = editor_of(team)
        if address is None:
            self.answer(404, {"message": "Team %d has no editor running." % team})
            return
        body = json.dumps({"ticket": asked["ticket"], "state": asked["state"]}).encode()
        try:
            conn = to_unit(address, "POST", "/session", {"Content-Type": "application/json"}, body)
            with conn:
                raw = b""
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    raw += data
            head, _, rest = raw.partition(b"\r\n\r\n")
            status = int(head.split()[1])
            said = json.loads(rest or b"null")
        except (OSError, ValueError, IndexError):
            self.answer(502, {"message": "The editor for team %d is not answering." % team})
            return
        if status != 200 or not isinstance(said, dict) or not said.get("token"):
            self.answer(403, {"message": "You are not in team %d, so its editor does not open for you." % team})
            return
        mine = secrets.token_hex(24)
        SESSIONS[mine] = {"team": team, "address": address, "token": said["token"]}
        self.answer(200, {"session": mine, "team": team})

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        through = team_path(url.path)
        if through and through[1] in ("/editor", "/editor/ws"):
            self.to_editor(*through)
            return
        if url.path == HEALTH:
            self.answer(200, {"ok": True, "app": os.environ.get("OAP_APP", "sample-units"), "service": "application", "version": VERSION})
        elif url.path == "/quiesce-log":
            if not self.local():
                return
            try:
                with open(LOG, encoding="utf-8") as fh:
                    self.answer(200, [json.loads(x) for x in fh if x.strip()])
            except FileNotFoundError:
                self.answer(200, [])
        elif url.path == "/units":
            if self.local():
                self.answer(*api("GET", "/oap/units"))
        elif url.path == "/probe":
            if self.local():
                self.answer(200, probe(urllib.parse.parse_qs(url.query)))
        else:
            self.answer(404, {"message": "Not found"})

    def do_PUT(self):
        where = self.unit_path()
        if where is None:
            self.answer(404, {"message": "Not found"})
            return
        if not self.local():
            return
        asked = self.body()
        if asked is None:
            self.answer(400, {"message": "Send the unit's teams and state."})
            return
        self.answer(*api("PUT", "/oap/units/%s/%s" % tuple(where), asked))

    def do_DELETE(self):
        where = self.unit_path()
        if where is None:
            self.answer(404, {"message": "Not found"})
            return
        if self.local():
            self.answer(*api("DELETE", "/oap/units/%s/%s" % tuple(where)))

    def do_POST(self):
        through = team_path(self.path)
        if through and through[1] == "/session":
            self.open_session(through[0])
            return
        if self.path == "/oap/quiesce":
            note("quiesce asked")
            while True:          # never answers: the Host's 30-second limit is what is being proved
                time.sleep(3600)
        elif self.path == "/oap/resume":
            note("resume asked")
            self.answer(200, {"ok": True})
        else:
            self.answer(404, {"message": "Not found"})

    def log_message(self, *_args):
        pass


note("started")
ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
