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
"""
import json
import os
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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

    def log_message(self, *_args):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
