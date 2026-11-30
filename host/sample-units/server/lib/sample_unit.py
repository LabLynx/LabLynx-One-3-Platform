# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""One unit of the units sample, of either kind (run.py and edit.py start it). Standard library only.

What the Host gives a unit, and what this reads: OAP_UNIT, OAP_UNIT_KIND, OAP_UNIT_PORT, OAP_UNIT_HEALTH, OAP_APP,
OAP_APP_VERSION, OAP_API_BASE, OAP_APP_SERVICE (its application's address), OAP_RELAY_URL when its application asks for
outside addresses, OAP_APP_DATA (its own folder) and OAP_UNIT_SECRET_FILE (its secret, as a file; never in the environment).

At start it keeps one file in its folder, kept.json, at mode 0600: which version first wrote it and every version that has
read it since. So a later version shows it read what an earlier one wrote.

Version 1.0.2 of the run kind will not start, on purpose: the update to it must put every unit folder back and start the
units again on the version before.

The edit kind is a team's editor, reached only through its application's own service (it has no address of its own):
  POST /session {ticket, state}   from its application's service on the loopback: the unit redeems the person's ticket with
                                  its own key, so the platform itself refuses a person outside the unit's team, and answers a
                                  token for that person's session in this unit, or the platform's 403
  GET  /editor                    with X-Unit-Session: who the editor is open for, and whether a Cookie or an Authorization
                                  header reached the unit (neither ever should)
  GET  /editor/ws                 the same, as a websocket that answers each message it is sent, so both ways are proved

GET /probe answers what this unit can reach FROM INSIDE: its own folder and the others', the API, the relay, its
application's port and any port named in ?port=, its secret's file, and whether the secret is in its environment or a
child's. It never answers the secret itself, only the first 12 hex digits of its SHA-256, so two answers can be compared.
"""
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FORWARDED = ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "via")


def env(name, default=""):
    return os.environ.get(name, default)


def host_port(address):
    host, _, port = address.rpartition(":")
    return host or "127.0.0.1", int(port)


def reach(host, port, timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return "open"
    except socket.timeout:
        return "refused (no answer)"
    except OSError as e:
        return "refused (%s)" % (e.strerror or e.__class__.__name__)
    finally:
        s.close()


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


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def secret():
    with open(env("OAP_UNIT_SECRET_FILE"), "rb") as fh:
        return fh.read().strip()


def keep(data, version):
    """kept.json, 0600: the version that first wrote it and each version that read it since."""
    path = os.path.join(data, "kept.json")
    try:
        with open(path, encoding="utf-8") as fh:
            held = json.load(fh)
        held["read_by"] = sorted(set(held.get("read_by", [])) | {version})
    except (OSError, ValueError):
        held = {"written_by": version, "read_by": [version], "unit": env("OAP_UNIT")}
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(held, fh)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    return held


def probe(query):
    data = env("OAP_APP_DATA")
    app, unit = env("OAP_APP"), env("OAP_UNIT")
    out = {"unit": unit, "kind": env("OAP_UNIT_KIND"), "version": env("OAP_APP_VERSION"), "user": os.getuid()}
    # Folders: its own opens, writes and reads; the application's and every other unit's do not.
    try:
        own = os.path.join(data, "probe.txt")
        with open(own, "w", encoding="utf-8") as fh:
            fh.write("x")
        with open(own, encoding="utf-8") as fh:
            out["own_folder"] = "written and read" if fh.read() == "x" else "read back wrong"
        os.unlink(own)
    except OSError as e:
        out["own_folder"] = "refused: %s" % e.__class__.__name__
    try:
        st = os.stat(os.path.join(data, "kept.json"))
        with open(os.path.join(data, "kept.json"), encoding="utf-8") as fh:
            out["kept"] = dict(json.load(fh), mode="%o" % (st.st_mode & 0o777))
    except (OSError, ValueError) as e:
        out["kept"] = {"error": e.__class__.__name__}
    others = {"application": "/var/lib/oap-apps/%s" % app, "all applications": "/var/lib/oap-apps"}
    for peer in query.get("peer_unit", []):
        if peer and "/" not in peer and ".." not in peer:
            others["unit " + peer] = "/var/lib/oap-apps/%s--%s" % (app, peer)
    out["other_folders"] = {name: try_list(path) for name, path in others.items()}
    # Reach: the API, the relay and its application's service, and whatever ports the asker names.
    ports = {}
    api = urllib.parse.urlsplit(env("OAP_API_BASE"))
    ports["api"] = reach(api.hostname or "127.0.0.1", api.port or (443 if api.scheme == "https" else 80))
    relay = urllib.parse.urlsplit(env("OAP_RELAY_URL")) if env("OAP_RELAY_URL") else None
    relay_port = relay.port if relay else int((query.get("relay") or ["0"])[0] or 0)
    if relay_port:
        ports["relay"] = reach("127.0.0.1", relay_port)
    if env("OAP_APP_SERVICE"):
        ports["application"] = reach(*host_port(env("OAP_APP_SERVICE")))
    for spec in query.get("port", []):
        name, _, number = spec.partition("=")
        if number.isdigit():
            ports[name] = reach("127.0.0.1", int(number))
    out["reach"] = ports
    # The secret: a file this unit reads, never in its environment or a child's.
    try:
        s = secret()
        st = os.stat(env("OAP_UNIT_SECRET_FILE"))
        out["secret"] = {"file": env("OAP_UNIT_SECRET_FILE"), "mode": "%o" % (st.st_mode & 0o777), "sha12": hashlib.sha256(s).hexdigest()[:12],
                         "in_environ": any(s.decode() in v for v in os.environ.values()),
                         "in_proc_environ": s in _read("/proc/self/environ")}
        child = subprocess.run([sys.executable, "-c", "import os,sys;sys.stdout.write(open('/proc/self/environ','rb').read().hex())"],
                               capture_output=True, text=True, timeout=10)
        out["secret"]["in_child_environ"] = s in bytes.fromhex(child.stdout or "")
        out["secret"]["in_unit_env_name"] = "OAP_UNIT_SECRET" in os.environ
    except OSError as e:
        out["secret"] = {"error": "%s: %s" % (e.__class__.__name__, e)}
    peers = {}
    for inst in query.get("peer", []):
        if inst and "/" not in inst and ".." not in inst:
            peers[inst] = {"credential": try_read("/run/credentials/oap-unit@%s.service/unit-secret" % inst),
                           "file": try_read("/etc/oap-apps/%s.secret" % inst)}
    out["peer_secrets"] = peers
    return out


# ------------------------------------------------------------------------------------- the editor (the edit kind)
import base64          # noqa: E402
import secrets         # noqa: E402
import struct          # noqa: E402
import urllib.error    # noqa: E402
import urllib.request  # noqa: E402

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SESSIONS = {}          # the unit's own token -> {userid, app_session}


def own_key():
    keys = [k.split(":", 1)[1] for k in env("OAP_UNIT_KEYS").split(",") if ":" in k]
    return env("OAP_API_KEY") or (keys[0] if keys else "")


def redeem(ticket, state):
    """The person's ticket redeemed with this unit's own key: (status, answer). The platform refuses a person outside the
    unit's team, so the unit never decides that itself."""
    data = json.dumps({"ticket": ticket, "state": state}).encode()
    req = urllib.request.Request(env("OAP_API_BASE") + "/oap/application-tickets/redeem", data=data, method="POST",
                                 headers={"Authorization": own_key(), "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"null")
        except ValueError:
            return e.code, None


def ws_read(rfile):
    """One text frame from a client (masked), or None when the socket closes or sends a close frame."""
    head = rfile.read(2)
    if len(head) < 2:
        return None
    opcode, size = head[0] & 0x0F, head[1] & 0x7F
    if size == 126:
        size = struct.unpack("!H", rfile.read(2))[0]
    elif size == 127:
        size = struct.unpack("!Q", rfile.read(8))[0]
    mask = rfile.read(4) if head[1] & 0x80 else b"\0\0\0\0"
    data = bytes(b ^ mask[i % 4] for i, b in enumerate(rfile.read(size)))
    return None if opcode == 8 else data.decode("utf-8", "replace")


def ws_frame(text):
    data = text.encode()
    if len(data) < 126:
        return bytes([0x81, len(data)]) + data
    if len(data) < 65536:
        return bytes([0x81, 126]) + struct.pack("!H", len(data)) + data
    return bytes([0x81, 127]) + struct.pack("!Q", len(data)) + data


def main(kind):
    version = env("OAP_APP_VERSION")
    if kind == "run" and version == "1.0.2":
        print("the run unit of 1.0.2 will not start, on purpose", flush=True)
        sys.exit(3)
    data = env("OAP_APP_DATA")
    kept = keep(data, version)
    started = time.time()
    health = env("OAP_UNIT_HEALTH", "/healthz")

    class Handler(BaseHTTPRequestHandler):
        def answer(self, code, body):
            raw = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            if url.path == health:
                self.answer(200, {"ok": True, "unit": env("OAP_UNIT"), "kind": kind, "version": version, "started": started,
                                  "kept": kept})
            elif kind == "edit" and url.path in ("/editor", "/editor/ws"):
                self.editor(url.path)
            elif url.path == "/probe":
                host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
                if any(self.headers.get(h) for h in FORWARDED) or host not in ("127.0.0.1", "localhost"):
                    self.answer(403, {"message": "Only a caller on this server's loopback may ask that."})
                else:
                    self.answer(200, probe(urllib.parse.parse_qs(url.query)))
            else:
                self.answer(404, {"message": "Not found"})

        def from_its_application(self):
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            return not any(self.headers.get(h) for h in FORWARDED) and host in ("127.0.0.1", "localhost")

        def do_POST(self):
            if kind != "edit" or self.path != "/session":
                self.answer(404, {"message": "Not found"})
                return
            if not self.from_its_application():
                self.answer(403, {"message": "Only this unit's application, on the loopback, may open a session."})
                return
            try:
                size = int(self.headers.get("Content-Length") or 0)
                asked = json.loads(self.rfile.read(size)) if 0 < size <= 4096 else None
            except ValueError:
                asked = None
            if not isinstance(asked, dict) or not isinstance(asked.get("ticket"), str) or not isinstance(asked.get("state"), str):
                self.answer(400, {"message": "Send the person's ticket and its state."})
                return
            status, who = redeem(asked["ticket"], asked["state"])
            if status != 200 or not isinstance(who, dict):
                self.answer(403 if status in (401, 403) else 502, {"message": "The platform did not open a session here for that person.",
                                                                   "platform": status})
                return
            token = secrets.token_hex(24)
            SESSIONS[token] = {"userid": who.get("userid"), "app_session": who.get("app_session")}
            self.answer(200, {"token": token, "userid": who.get("userid")})

        def editor(self, path):
            who = SESSIONS.get(self.headers.get("X-Unit-Session") or "")
            if who is None:
                self.answer(401, {"message": "No session for this editor."})
                return
            seen = {"unit": env("OAP_UNIT"), "teams": env("OAP_UNIT_TEAMS"), "userid": who["userid"],
                    "saw_cookie": "Cookie" in self.headers, "saw_authorization": "Authorization" in self.headers}
            if path == "/editor":
                self.answer(200, seen)
                return
            key = self.headers.get("Sec-WebSocket-Key") or ""
            if (self.headers.get("Upgrade") or "").lower() != "websocket" or not key:
                self.answer(400, {"message": "This address is a websocket."})
                return
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.write(ws_frame(json.dumps(dict(seen, opened=True))))
            self.wfile.flush()
            while True:
                text = ws_read(self.rfile)
                if text is None:
                    break
                self.wfile.write(ws_frame("%s heard: %s" % (env("OAP_UNIT"), text)))
                self.wfile.flush()
            self.close_connection = True

        def log_message(self, *_args):
            pass

    ThreadingHTTPServer(("127.0.0.1", int(env("OAP_UNIT_PORT"))), Handler).serve_forever()
