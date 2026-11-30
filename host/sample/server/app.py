# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The sample application's server side, written with the Python standard library only.

It is a separate program. It runs as its own service, reaches LabLynx OAP only through the published API
with its own key, and reads everything it needs from its environment:
    OAP_API_BASE     the address of the API
    OAP_API_KEY      this application's own key, limited to what an administrator approved
    OAP_APP_PORT     the local port to listen on
    OAP_APP_HEALTH   the path the Host checks, as named in the manifest
    OAP_APP_DATA     the one folder it may write in

POST /redeem shows the last step of learning who is signed in (docs/application-guide.md, "Who is signed in"): the
browser comes back from LabLynx OAP with a one-use ticket in the address's fragment, the screen hands the ticket and its
state to this server, and this server presents them to LabLynx OAP with its own key. It answers only whether the ticket
was accepted and, if so, the person's user id. It keeps nothing, and it never passes on the application session LabLynx
OAP opens for a key with a scope. A real application also ties the state to its own visitor before it trusts the answer.
"""
import json
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# 1.2.2 exists to prove a failed update: it never starts, so it never answers its health check, on purpose (as the units
# sample's 1.0.2 does). Every other version runs the same code. See docs/README.md, "Versions".
if os.environ.get("OAP_APP_VERSION") == "1.2.2":
    print("sample-app 1.2.2 will not start, on purpose", flush=True)
    sys.exit(3)

API = os.environ["OAP_API_BASE"]
KEY = os.environ["OAP_API_KEY"]
PORT = int(os.environ["OAP_APP_PORT"])
HEALTH = os.environ.get("OAP_APP_HEALTH", "/healthz")


def team_count():
    """How many teams this application's key can read, through the API like any other caller. A key on its own reads no
    record: records are read for a person who is signed in, as docs/application-guide.md says."""
    req = urllib.request.Request(API + "/teams", headers={"Authorization": KEY})
    with urllib.request.urlopen(req, timeout=10) as answer:
        return len(json.load(answer))


MAX_BODY = 4096


def redeem(ticket, state):
    """(status, answer) for presenting one ticket with this application's own key. A ticket is good once, so a second
    try at the same ticket is refused by LabLynx OAP."""
    body = json.dumps({"ticket": ticket, "state": state}).encode()
    req = urllib.request.Request(API + "/oap/application-tickets/redeem", data=body, method="POST",
                                 headers={"Authorization": KEY, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as answer:
            return 200, {"accepted": True, "userid": json.load(answer).get("userid")}
    except urllib.error.HTTPError as e:
        if e.code == 403:
            return 403, {"accepted": False, "message": "LabLynx OAP refused that ticket."}
        return 502, {"accepted": False, "message": "LabLynx OAP answered %d." % e.code}


class Handler(BaseHTTPRequestHandler):
    def answer(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == HEALTH:
            self.answer(200, {"ok": True})
        elif self.path == "/count":
            try:
                self.answer(200, {"teams": team_count()})
            except (OSError, ValueError, urllib.error.URLError):
                self.answer(502, {"message": "LabLynx OAP did not answer."})
        else:
            self.answer(404, {"message": "Not found"})

    def do_POST(self):
        if self.path != "/redeem":
            self.answer(404, {"message": "Not found"})
            return
        try:
            size = int(self.headers.get("Content-Length") or 0)
            asked = json.loads(self.rfile.read(size)) if 0 < size <= MAX_BODY else None
        except ValueError:
            asked = None
        if not isinstance(asked, dict) or not isinstance(asked.get("ticket"), str) or not isinstance(asked.get("state"), str):
            self.answer(400, {"message": "Send the ticket and its state."})
            return
        try:
            self.answer(*redeem(asked["ticket"], asked["state"]))
        except (OSError, ValueError, urllib.error.URLError):
            self.answer(502, {"message": "LabLynx OAP did not answer."})

    def log_message(self, *_args):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
