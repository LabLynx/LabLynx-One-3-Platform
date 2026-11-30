# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A pretend server for LabLynx OAP Host's tests: the real Host, in a temporary folder, with stand-ins for what it runs.

Packages here are sealed by hand from the package format, not by the sealing command, so a test can state a manifest the
command would refuse today. Nothing is started and no network is used. The stand-in commands keep their state in memory:
self.running holds the units a service manager would hold, self.ran holds every command in order, and data_backup and
data_restore really copy the application's data folder, because that is what the tests look at. unit_backup and unit_restore
copy a unit's folder the same way, and a unit is healthy (health and unit_alive with a unit) while its service runs, unless
<app>--<unit> is in self.unhealthy.
"""
import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# OAP_TEST_HOST_DIR: another copy of the Host to judge, as a check's --prove plants a fault in a scratch copy.
HOST_DIR = os.environ.get("OAP_TEST_HOST_DIR") or os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "host")
if HOST_DIR not in sys.path:
    sys.path.insert(0, HOST_DIR)

from oap_host.host import Host  # noqa: E402

APP = "sample-app"
SERVER_FILES = {"server/app.py": b"print('hello')\n", "browser/index.html": b"<p>hello</p>\n"}


class Package:
    def __init__(self, sha, path, manifest):
        self.sha, self.path, self.manifest = sha, path, manifest


class Server:
    def __init__(self, tmp_path, validated=False, web=None, **conf):
        self.root = str(tmp_path)
        self.sk = Ed25519PrivateKey.generate()
        raw = self.sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.key_id = hashlib.sha256(raw).hexdigest()[:16]
        os.makedirs(self.path("etc/oap-host"))
        with open(self.path("etc/oap-host/publishers.json"), "w", encoding="utf-8") as fh:
            json.dump({"publishers": [{"name": "Test Publisher", "key_id": self.key_id, "public_key": base64.b64encode(raw).decode()}]}, fh)
        with open(self.path("etc/oap-host/host.key"), "w", encoding="utf-8") as fh:
            fh.write("the-hosts-key")
        if web is not None:
            with open(self.path("etc/oap-host/web.json"), "w", encoding="utf-8") as fh:
                json.dump(web, fh)
            conf["web_settings"] = "etc/oap-host/web.json"
        with open(self.path("etc/oap-host/host.json"), "w", encoding="utf-8") as fh:
            json.dump(dict({"api_base": "http://nowhere.invalid", "key_file": "etc/oap-host/host.key", "publishers_file": "etc/oap-host/publishers.json",
                            "validated": validated, "commands": {}}, **conf), fh)
        self.ran, self.running, self.unhealthy, self.failing, self.together = [], set(), set(), set(), False
        self.backup_folder_found = []     # at each backup, whether its folder was already there (the Host must not make it)
        self.running_at_restore = None

    def path(self, rel):
        return os.path.join(self.root, rel)

    def host(self):
        """A Host as a new process would read it from disk."""
        h = Host(self.root)
        h.run = self.run
        return h

    def data(self, app=APP):
        return self.path("var/lib/oap-apps/" + app)

    def run(self, name, *args):
        self.ran.append((name,) + args)
        if name in self.failing or (name == "service" and args[:2] in self.failing):
            return subprocess.CompletedProcess(args, 1, "", "it was told to fail")
        if name == "service" and args[0] == "is-active":       # active while it runs, as the service manager says
            return subprocess.CompletedProcess(args, 0 if args[1] in self.running else 3, "", "")
        if name == "service":
            self._service(args[0], args[1])
        elif name in ("health", "unit_alive") and len(args) == 3:       # a unit: healthy while it runs, unless told otherwise
            whole = "%s--%s" % (args[0], args[2])
            alive = any(u.endswith("@%s--%s--%s.service" % (args[0], args[1], args[2])) for u in self.running)
            if whole in self.unhealthy or "--".join(args) in self.unhealthy or not alive:
                return subprocess.CompletedProcess(args, 1, "", "not healthy")
        elif name == "health" and args[1] in self.unhealthy:
            return subprocess.CompletedProcess(args, 1, "", "not healthy")
        elif name == "unit_backup":
            self.backup_folder_found.append(os.path.isdir(os.path.dirname(args[1])))   # made by the Host?
            os.makedirs(os.path.dirname(args[1]), exist_ok=True)       # the root step makes the folder
            with tarfile.open(args[1], "w:gz") as tar:
                tar.add(self.path("var/lib/oap-apps/" + args[0]), arcname=".")
        elif name == "unit_restore":
            folder = self.path("var/lib/oap-apps/" + args[0])
            for each in os.listdir(folder):
                os.unlink(os.path.join(folder, each))
            with tarfile.open(args[1], "r:gz") as tar:
                tar.extractall(folder, filter="data")
        elif name == "data_backup":
            self.backup_folder_found.append(os.path.isdir(os.path.dirname(args[1])))   # made by the Host?
            os.makedirs(os.path.dirname(args[1]), exist_ok=True)       # the root step makes the folder
            with tarfile.open(args[1], "w:gz") as tar:
                tar.add(self.data(args[0]), arcname=".")
        elif name == "data_restore":
            self.running_at_restore = set(self.running)
            for folder, _dirs, names in os.walk(self.data(args[0])):
                for each in names:
                    os.unlink(os.path.join(folder, each))
            with tarfile.open(args[1], "r:gz") as tar:
                tar.extractall(self.data(args[0]), filter="data")
        return subprocess.CompletedProcess(args, 0, "", "")

    def _service(self, verb, unit):
        if verb in ("start", "restart"):
            self.running.add(unit)
            if len(self.running) > 1:
                self.together = True
        elif verb == "stop":
            self.running.discard(unit)

    def seal(self, version="1.0.0", app=APP, files=None, **keys):
        """A sealed package, already in the Host's own folder, so the Host never asks the API for it."""
        files = SERVER_FILES if files is None else files
        manifest = {"format": 1, "kind": "application", "name": app, "version": version, "publisher": "Test Publisher",
                    "requires": {"oap": ">=0.0.1"}, "depends": [], "permissions": [], "health": "/healthz",
                    "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}}
        manifest.update(keys)
        raw = json.dumps(manifest, sort_keys=True).encode()
        seal = {"format": 1, "publisher": manifest["publisher"], "key_id": self.key_id, "algorithm": "ed25519",
                "signature": base64.b64encode(self.sk.sign(raw)).decode()}
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as tar:
            for name, data in [("manifest.json", raw), ("seal.json", json.dumps(seal).encode())] + [("files/" + n, d) for n, d in sorted(files.items())]:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        data = out.getvalue()
        sha = hashlib.sha256(data).hexdigest()
        path = self.path("var/lib/oap-host/packages/%s.oappkg" % sha)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return Package(sha, path, manifest)

    def entry(self, package, **more):
        """A row of the record as the Host reads it, approving everything the package asks for unless a test says otherwise. The
        record names the running platform's version, as it always does now."""
        m = package.manifest
        return dict({"app": m["name"], "package_id": 1, "version": m["version"], "sha256": package.sha, "action": "install",
                     "permissions": m["permissions"], "approved_permissions": m["permissions"],
                     "approval": {"by": "A. Admin", "by_id": 1, "at": "2026-11-01", "sha256": package.sha},
                     "requested_at": "2026-11-01", "platform_version": "1.0.0"}, **more)

    def install(self, package, **more):
        """A first install. A pass over the record is what hands the Host a new application's key, so it is handed over here."""
        h = self.host()
        h.keys[package.manifest["name"]] = "the-applications-key"
        h.consider(self.entry(package, **more))
        return h

    def env(self, app=APP, version="1.0.0"):
        with open(self.path("etc/oap-apps/%s--%s.env" % (app, version)), encoding="utf-8") as fh:
            return dict(line.rstrip("\n").split("=", 1) for line in fh if "=" in line)

    def route(self, app=APP):
        with open(self.path("etc/oap-host/routes/%s.json" % app), encoding="utf-8") as fh:
            return json.load(fh)

    def first(self, *front):
        """The position in self.ran of the first command starting with these words, or None."""
        return next((i for i, row in enumerate(self.ran) if row[:len(front)] == front), None)
