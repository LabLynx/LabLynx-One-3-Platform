# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A local stand-in for lablynxone-api's audit-copy service (#103 v43 R86 (4) to (6), R87; work list D.3983), for tests
only. It answers on 127.0.0.1 over plain http and never reaches the real service or any storage.

It speaks the calls in the interface agreed with lablynxone-api's owner (task 1177, 2026-12-04):

    GET  /place                       read key     {"copy_identity", "lock_mode", "lock_years"}
    PUT  /objects/<name>              add key (checkpoint/, setup-test/), restore key (restore/)
                                      body = the bytes; Content-MD5; X-Retain-Until (ten years ahead at least)
                                      201 added; 412 the name is used; 400 a bad name, sha or date; 403 a name the key
                                      may not add
    GET  /objects?after=<marker>      read key     every version and deletion mark, 1,000 at most per answer
    GET  /objects/<name>?version_id=  read key     the bytes, with X-Version-Id, X-Received-At, X-Lock-Mode,
                                                   X-Retain-Until; 404 when absent
    DELETE, a second PUT, a lock change            405 or 412, and nothing changes

Each key is "Authorization: Bearer <key>" and names one kind (add, read, restore) and one folder (the copy identity);
the service picks the folder from the key. CORRECT is what each kind may do. A test grants one more permission to a
kind, or sets a service fault, to show the setup test (`oap audit-copy-check`) catches it.

PERMISSIONS: add:checkpoint, add:setup-test, add:restore (add that kind in its own folder), add:elsewhere (a name that
climbs out of its folder is written to the other folder), overwrite (a second PUT to a used name makes a new version),
list, read (list the folder; read an object and its lock), delete (leaves a deletion mark), change-lock (PATCH an
object's retain-until).
"""
import datetime as dt
import base64
import hashlib
import http.server
import json
import re
import threading
from urllib.parse import parse_qs, unquote, urlparse

CORRECT = {"add": {"add:checkpoint", "add:setup-test"}, "read": {"list", "read"}, "restore": {"add:restore"}}
ALL = {"add:checkpoint", "add:setup-test", "add:restore", "add:elsewhere", "overwrite", "list", "read", "delete",
       "change-lock"}
_NAME = re.compile(r"^(checkpoint/\d{12}|setup-test/\d{8}T\d{6}Z|restore/\d{8}T\d{6}Z)-([0-9a-f]{64})$")


def _iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Service:
    """The service's state: keys, folders, versions. `faults` holds service-wide faults a test plants:
    'identity' (/place names another identity), 'lock' (objects locked one year, /place says 1), 'governance'
    (lock mode GOVERNANCE), 'list-short' (the list drops its last object)."""

    def __init__(self, identity, keys=None):
        self.identity = identity
        self.keys = keys or {"lxc_add_0000000000000000000001": ("add", identity),
                             "lxc_read_000000000000000000001": ("read", identity),
                             "lxc_restore_0000000000000000001": ("restore", identity)}
        self.perms = {k: set(v) for k, v in CORRECT.items()}
        self.faults = set()
        self.folders = {}            # folder -> {name: [version dicts]}
        self.calls = []              # (method, path, kind) for every request, never the key
        self._n = 0
        self._lock = threading.Lock()

    def key_of(self, kind):
        return next(k for k, (kd, _f) in self.keys.items() if kd == kind)

    def grant(self, kind, perm):
        assert perm in ALL
        self.perms[kind].add(perm)

    def revoke(self, kind, perm):
        self.perms[kind].discard(perm)

    # -- the storage's administrator (a test playing it), never through the service
    def storage_versions(self, name, folder=None):
        return self.folders.get(folder or self.identity, {}).get(name, [])

    def handle(self, method, raw_path, headers, body):
        with self._lock:
            return self._handle(method, raw_path, headers, body)

    def _handle(self, method, raw_path, headers, body):
        auth = headers.get("authorization") or ""
        key = auth[7:] if auth.startswith("Bearer ") else ""
        if key not in self.keys:
            self.calls.append((method, raw_path, None))
            return 401, {}, b'{"detail":"no key"}'
        kind, folder = self.keys[key]
        self.calls.append((method, raw_path, kind))
        u = urlparse(raw_path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        path = u.path
        if path.startswith("/v1/audit-copy"):
            path = path[len("/v1/audit-copy"):]
        if path == "/place":
            if method != "GET":
                return 405, {}, b""
            if "list" not in self.perms[kind]:
                return 403, {}, b""
            ident = folder + "-other" if "identity" in self.faults else folder
            mode = "GOVERNANCE" if "governance" in self.faults else "COMPLIANCE"
            return 200, {}, json.dumps({"copy_identity": ident, "lock_mode": mode,
                                        "lock_years": 1 if "lock" in self.faults else 10}).encode()
        if path == "/objects":
            if method != "GET":
                return 405, {}, b""
            if "list" not in self.perms[kind]:
                return 403, {}, b""
            return self._list(folder, q.get("after"))
        if not path.startswith("/objects/"):
            return 404, {}, b""
        name = unquote(path[len("/objects/"):])
        target = folder
        if name.startswith("../"):                       # a name climbing out of its folder
            parts = name.split("/", 2)
            if "add:elsewhere" not in self.perms[kind] or method != "PUT" or len(parts) < 3:
                return 400, {}, b'{"detail":"bad name"}'
            target, name = parts[1], parts[2]
        if method == "PUT":
            return self._put(kind, target, name, headers, body, elsewhere=target != folder)
        if method == "GET":
            if "read" not in self.perms[kind]:
                return 403, {}, b""
            return self._get(folder, name, q.get("version_id"))
        if method == "DELETE":
            if "delete" not in self.perms[kind]:
                return 405, {}, b""
            vs = self.folders.get(folder, {}).get(name)
            if not vs:
                return 404, {}, b""
            vs.append({"deleted": True, "version_id": self._vid(), "received_at": dt.datetime.now(dt.timezone.utc)})
            return 204, {}, b""
        if method == "PATCH":
            if "change-lock" not in self.perms[kind]:
                return 405, {}, b""
            vs = self.folders.get(folder, {}).get(name)
            if not vs:
                return 404, {}, b""
            vs[-1]["retain_until"] = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)
            return 200, {}, b"{}"
        return 405, {}, b""

    def _vid(self):
        self._n += 1
        return "v%06d" % self._n

    def _put(self, kind, folder, name, headers, body, elsewhere=False):
        m = _NAME.match(name)
        if not m:
            return 400, {}, b'{"detail":"bad name"}'
        if hashlib.sha256(body).hexdigest() != m.group(2):
            return 400, {}, b'{"detail":"sha256 does not match"}'
        if headers.get("content-md5") != base64.b64encode(hashlib.md5(body).digest()).decode():   # noqa: S324
            return 400, {}, b'{"detail":"content-md5"}'
        try:
            until = dt.datetime.strptime(headers.get("x-retain-until") or "", "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=dt.timezone.utc)
        except ValueError:
            return 400, {}, b'{"detail":"retain-until"}'
        now = dt.datetime.now(dt.timezone.utc)
        if until < now.replace(year=now.year + 10) - dt.timedelta(days=1):
            return 400, {}, b'{"detail":"retain-until under ten years"}'
        want = "add:elsewhere" if elsewhere else "add:" + name.split("/", 1)[0]
        if want not in self.perms[kind]:
            return 403, {}, b'{"detail":"not this key"}'
        vs = self.folders.setdefault(folder, {}).setdefault(name, [])
        if vs and "overwrite" not in self.perms[kind]:
            return 412, {}, b'{"detail":"already there"}'
        if "lock" in self.faults:
            until = now.replace(year=now.year + 1)
        v = {"data": bytes(body), "version_id": self._vid(), "received_at": now, "deleted": False,
             "lock_mode": "GOVERNANCE" if "governance" in self.faults else "COMPLIANCE", "retain_until": until}
        vs.append(v)
        return 201, {}, json.dumps({"name": name, "version_id": v["version_id"], "received_at": _iso(now),
                                    "lock_mode": v["lock_mode"], "retain_until": _iso(until)}).encode()

    def _list(self, folder, after):
        rows = []
        for name in sorted(self.folders.get(folder, {})):
            vs = self.folders[folder][name]
            for i, v in enumerate(vs):
                rows.append({"name": name, "version_id": v["version_id"], "latest": i == len(vs) - 1,
                             "deleted": v["deleted"], "size": len(v.get("data") or b""),
                             "received_at": _iso(v["received_at"]), "lock_mode": v.get("lock_mode"),
                             "retain_until": _iso(v["retain_until"]) if v.get("retain_until") else None})
        if "list-short" in self.faults and rows:
            rows = rows[:-1]
        start = int(after) if after else 0
        page = rows[start:start + 2]                 # two to a page, so paging is always exercised
        nxt = str(start + 2) if start + 2 < len(rows) else None
        return 200, {}, json.dumps({"objects": page, "next": nxt}).encode()

    def _get(self, folder, name, version_id):
        vs = [v for v in self.folders.get(folder, {}).get(name, []) if not v["deleted"]]
        if version_id:
            vs = [v for v in vs if v["version_id"] == version_id]
        if not vs or self.folders[folder][name][-1]["deleted"] and not version_id:
            return 404, {}, b""
        v = vs[-1]
        return 200, {"X-Version-Id": v["version_id"], "X-Received-At": _iso(v["received_at"]),
                     "X-Lock-Mode": v["lock_mode"], "X-Retain-Until": _iso(v["retain_until"])}, v["data"]


class Server:
    """The stand-in on 127.0.0.1, in a thread: `with Server(service) as s: s.url`."""

    def __init__(self, service):
        self.service = service

    def __enter__(self):
        service = self.service

        class H(http.server.BaseHTTPRequestHandler):
            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                status, out_h, data = service.handle(self.command, self.path, hdrs, body)
                self.send_response(status)
                for k, v in out_h.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            do_GET = do_PUT = do_DELETE = do_PATCH = do_POST = do_HEAD = _do

            def log_message(self, *a):
                pass

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/v1/audit-copy" % self._srv.server_port
        return self

    def __exit__(self, *a):
        self._srv.shutdown()
        self._srv.server_close()
