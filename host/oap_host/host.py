# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Host's work: read the record, do what it says, report back, and finish or undo anything in flight.

The Host starts every connection and listens on nothing. It never imports LabLynx OAP and reaches it only
through the published API, and everything that must survive a crash is on disk before the step that needs
it runs, so a repeat of any step is safe. Every step of every procedure is journaled, and the list of steps
below is what a real run must walk. A procedure's service and web-server work goes through the commands
named in host.json, so what the Host may do is what the server's own rule lets those commands do.

Two things the record cannot do. It cannot add a publisher: the publisher file is on the server and no API
route reaches it. And it cannot turn off the validated mark, which is in host.json for the same reason.
"""
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import urllib.error
import urllib.request

from . import package as pkg
from .package import Refused, parts

PROCEDURES = {
    "install": ["fetch", "seal", "permissions", "unpack", "start", "health", "open", "report"],
    "update": ["fetch", "seal", "permissions", "unpack", "start", "health", "open", "stop_old", "report"],
    "remove": ["close", "stop", "clear", "report"],
    "platform_update": ["fetch", "seal", "supported", "read_only", "backup", "unpack", "switch", "restart", "health", "reopen", "report"],
    "platform_rollback": ["stop", "switch_back", "restore", "restart", "health", "reopen", "report"],
    "host_update": ["seal", "unpack", "switch", "start", "health", "report"],
    "rollback": ["seal", "unpack", "start", "health", "open", "stop_old", "report"],
    "key": ["restart", "report"],
}
PLATFORM = "lablynx-oap"
HOST_NAME = "oap-host"
RESERVED = (PLATFORM, HOST_NAME, "oap-api", "oap-web-apply")
ACTION_OF = {"install": "install", "update": "update", "remove": "remove", "platform_update": "update", "rollback": "rollback"}
PORT_FIRST = 18200
COMMAND_LIMIT = 3600
WEB_SETTINGS = "usr/local/lib/oap/oap-web.json"
WEB_CLOSED = 3          # the web step's exit when the server's settings do not hold and everything is closed
HELD_STATUSES = (401, 403, 429)


class Failed(Refused):
    """It was tried and did not work, as opposed to being refused."""


class Away(Exception):
    """The API cannot be reached, or will not answer yet. What needs it waits."""


class Stuck(Exception):
    """An undo could not finish. Writes stay closed and a person is told: never reopen on a half-undone platform."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a, **_k):
        return None                     # the Host's key goes to the address in host.json and nowhere else


class Host:
    def __init__(self, root):
        self.root = root
        with open(self.path("etc/oap-host/host.json"), encoding="utf-8") as fh:
            self.conf = json.load(fh)
        self.state_file = self.path("var/lib/oap-host/state.json")
        self.journal = self.path("var/lib/oap-host/journal.jsonl")
        os.makedirs(os.path.dirname(self.state_file), exist_ok=True)
        self.state = {"apps": {}, "job": None, "pending": [], "settled": {}, "seen": {}, "highest": {}, "platform": {}, "ports": {}, "key_failed": {}, "key_restart": {}}
        try:
            with open(self.state_file, encoding="utf-8") as fh:
                self.state.update(json.load(fh))
        except FileNotFoundError:
            pass
        self.keys = {}
        self.opener = urllib.request.build_opener(NoRedirect)

    def path(self, rel):
        return os.path.join(self.root, rel)

    def save(self):
        tmp = self.state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.state, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.state_file)
        pkg.fsync_dir(os.path.dirname(self.state_file))

    @staticmethod
    def crash(proc, step, when):
        if os.environ.get("OAP_HOST_CRASH_AT") == "%s/%s/%s" % (proc, step, when):
            os.kill(os.getpid(), signal.SIGKILL)

    def note(self, proc, step, phase):
        with open(self.journal, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"procedure": proc, "step": step, "phase": phase}) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def enter(self, proc, step):
        self.crash(proc, step, "before")
        self.note(proc, step, "begin")

    def leave(self, proc, step):
        self.note(proc, step, "done")
        self.crash(proc, step, "after")

    def run(self, name, *args):
        try:
            return subprocess.run(self.conf["commands"][name] + list(args), capture_output=True, text=True,
                                  stdin=subprocess.DEVNULL, timeout=COMMAND_LIMIT)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(args, 124, "", "the command did not finish")
        except OSError as e:
            return subprocess.CompletedProcess(args, 127, "", "the command could not be run: %s" % e.strerror)

    def service(self, verb, unit):
        return self.run("service", verb, unit).returncode == 0

    # ------------------------------------------------------------------------------ the record
    def call(self, method, route, body=None):
        with open(self.path(self.conf["key_file"]), encoding="utf-8") as fh:
            key = fh.read().strip()
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.conf["api_base"] + route, method=method, data=data,
                                     headers={"Content-Type": "application/json", "Authorization": key})
        try:
            return self.opener.open(req, timeout=30)
        except urllib.error.HTTPError as e:
            if e.code >= 500 or e.code in HELD_STATUSES:
                raise Away("the API answered %d" % e.code)
            raise
        except (OSError, ValueError) as e:
            raise Away(str(e))

    def report(self, **row):
        """Into the state, and so onto disk with the change it describes. The caller saves."""
        self.state["pending"].append(row)

    def flush(self):
        while self.state["pending"]:
            try:
                self.call("POST", "/oap/reports", self.state["pending"][0]).close()
            except Away:
                return          # kept: read-only and an API that is down both end
            except urllib.error.HTTPError as e:
                print("a report the API will not take (%d): %s" % (e.code, self.state["pending"][0].get("app")), file=sys.stderr)
            self.state["pending"].pop(0)
            self.save()

    @staticmethod
    def fingerprint(entry):
        """What makes a row of the record a new request. The same row is acted on once, and an approval given
        later, or the same request made again, is new."""
        text = json.dumps([entry.get(k) for k in ("app", "sha256", "action", "approval", "approved_permissions", "requested_at")], sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()

    # ---------------------------------------------------------------------------------- the seal
    def publishers(self):
        with open(self.path(self.conf["publishers_file"]), encoding="utf-8") as fh:
            return {p["key_id"]: p for p in json.load(fh)["publishers"]}

    def web_settings(self):
        """The server's web settings, or {} where there are none. A file on the server counts whether or not host.json
        names it, because it may be what closes a shared site. Named and unreadable is a refusal, for the same reason."""
        named = self.conf.get("web_settings")
        if not named and not os.path.exists(self.path(WEB_SETTINGS)):
            return {}
        try:
            with open(self.path(named or WEB_SETTINGS), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            raise Refused("seal", "the server's web settings cannot be read, so nothing is installed")

    def verify(self, path):
        web, publishers = self.web_settings(), self.publishers()
        own = web.get("own_publishers") or []
        if web.get("other_organizations") and (not web.get("lablynx_publisher") or own != [web["lablynx_publisher"]]):
            raise Refused("seal", "this domain carries another organization's installation, so the own list must be LabLynx's publisher key and no other")
        if web.get("shared_site") and set(publishers) - set(own):
            raise Refused("seal", "this site shares its domain with the platform, and a publisher on file is not one of the installation's own")
        m = pkg.verify(path, publishers)
        named = web.get("own_host_application") or {}
        if named.get("app") == m.get("name"):       # the same seal, judged again against the installation's own alone
            return pkg.verify(path, {k: v for k, v in publishers.items() if k in own})
        return m

    def fetch(self, entry):
        path = self.path("var/lib/oap-host/packages/%s.oappkg" % entry["sha256"])
        if os.path.exists(path):
            return path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            answer = self.call("GET", "/oap/packages/%d/archive" % entry["package_id"])
        except urllib.error.HTTPError as e:
            raise Failed("fetch", "the platform did not give the package (%d)" % e.code)
        h = hashlib.sha256()
        with answer, open(path + ".tmp", "wb") as fh:
            try:
                while True:
                    chunk = answer.read(pkg.CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
                    fh.write(chunk)
            except OSError as e:
                raise Away(str(e))
            fh.flush()
            os.fsync(fh.fileno())
        if h.hexdigest() != entry["sha256"]:
            os.unlink(path + ".tmp")
            raise Refused("fetch", "the stored package is not the one on the record")
        os.replace(path + ".tmp", path)
        return path

    def forget_package(self, entry):
        """A refused package does not stay on the server."""
        try:
            os.unlink(self.path("var/lib/oap-host/packages/%s.oappkg" % entry.get("sha256")))
        except OSError:
            pass

    @staticmethod
    def well_formed(m):
        """A sealed manifest is still only text until these hold: its version names folders and services."""
        if not pkg.VERSION.match(str(m.get("version"))) or not pkg.NAME.match(str(m.get("name"))):
            raise Refused("seal", "the name or version in this package is not valid")
        if not pkg.HEALTH.match(str(m.get("health"))):
            raise Refused("seal", "the health path in this package is not valid")

    def permissions(self, entry, m):
        beyond = pkg.beyond_api(m)
        if beyond:
            raise Refused("permissions", "this package asks for more than API access: " + ", ".join(beyond))
        more = sorted(set(m["permissions"]) - set(entry.get("approved_permissions") or []))
        if more:
            raise Refused("permissions", "nobody approved: " + ", ".join(more))
        self.validated(entry)

    def validated(self, entry):
        if self.conf.get("validated") is False:
            return
        approval = entry.get("approval")
        if not approval or (entry.get("action") != "remove" and approval.get("sha256") != entry.get("sha256")):
            raise Refused("approval", "this installation is validated and this change has no approval on record")

    def not_older(self, app, version, sha):
        top = self.state["highest"].get(app)
        if top and parts(version) < parts(top):
            raise Refused("version", "version %s is older than %s, and only a rollback approved on the server can go back" % (version, top))
        have = self.state["apps"].get(app)
        if have and have["version"] == version and have["sha256"] != sha:
            raise Refused("version", "version %s is already running with other contents" % version)

    def raise_mark(self, app, version):
        top = self.state["highest"].get(app)
        if top is None or parts(version) > parts(top):
            self.state["highest"][app] = version

    @staticmethod
    def supports(spec, version):
        """Whether a range such as >=1.0,<3 takes this version. A range nobody can read supports nothing."""
        for term in (spec or "").split(","):
            term = term.strip()
            if not term:
                continue
            op = next((o for o in (">=", "<=", "==", "<", ">") if term.startswith(o)), None)
            try:
                a, b = parts(version), parts(term[len(op):].strip())
            except (TypeError, ValueError):
                return False
            if not {">=": a >= b, "<=": a <= b, "==": a == b, "<": a < b, ">": a > b}[op]:
                return False
        return True

    def supported_here(self, m):
        now = self.platform_current()
        wants = (m.get("requires") or {}).get("oap") if isinstance(m.get("requires"), dict) else None
        if now and not self.supports(wants, now):
            raise Refused("supported", "this package needs LabLynx OAP %s, and %s is running" % (wants, now))
        for need in m.get("depends") or []:
            have = self.state["apps"].get(need.get("name"))
            if not have or not self.supports(need.get("version"), have["version"]):
                raise Refused("supported", "this package needs %s %s" % (need.get("name"), need.get("version") or ""))

    # -------------------------------------------------------------------------------- applications
    @staticmethod
    def instance(app, version):
        return "%s--%s" % (app, version)

    def unit(self, app, version):
        return "oap-app@%s.service" % self.instance(app, version)

    def route_file(self, app):
        return self.path("etc/oap-host/routes/%s.json" % app)

    def code_dir(self, app, version):
        return self.path("opt/lablynx/apps/%s/%s" % (app, version))

    def port(self, name):
        ports = self.state["ports"]
        if name not in ports:
            used = set(ports.values())
            ports[name] = next(p for p in range(PORT_FIRST, 65000) if p not in used)
        return ports[name]

    def key_text(self, entry):
        """OAP_API_KEY=... : from the record the first time, and from the server after that."""
        app = entry["app"]
        key = self.keys.get(app) or entry.get("app_key")
        if key:
            return "OAP_API_KEY=%s\n" % key
        try:
            with open(self.path("etc/oap-apps/%s/app.env" % app), encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            raise Refused("key", "the application has no API key yet")

    def runs_a_service(self, app):
        """A browser-only application's route names no port, and it has no service to restart."""
        try:
            with open(self.route_file(app), encoding="utf-8") as fh:
                return json.load(fh).get("port") is not None
        except (OSError, ValueError, AttributeError):
            return True

    def take_new_key(self, entry):
        """A sealed key for the version that is running, including when the record names another version, as it does after
        a rollback or a refused update. An update about to run carries the key itself. The record offers a key until a
        report of success naming its sealing clears it, so this also answers for a first key on the look after the install.
        The file the service reads comes first, then a restart, and only then the application's own env file. A key counts
        as held only when the service is on it: the running version's file holds it and no restart is owed, because an
        update writes the application's file before its new version starts, and one that fails leaves the old version running
        on the old key. An application with no service has only its own file. Anything that fails is reported once and tried
        on the next look, and is never reported as success. A key the service already took restarts nothing."""
        app, key = entry.get("app"), entry.get("app_key")
        have = self.state["apps"].get(app)
        if not key or not have or entry.get("action") == "remove":
            return
        if have["sha256"] != entry.get("sha256") and self.state["settled"].get(app) != self.fingerprint(entry):
            return
        text, kept = "OAP_API_KEY=%s\n" % key, self.path("etc/oap-apps/%s/app.env" % app)
        ref, version = entry.get("app_key_ref"), have["version"]
        report = {"app": app, "version": version, "sha256": have["sha256"], "action": "update", "step": "key", "left_behind": [], "app_key_ref": ref}
        try:
            with open(kept, encoding="utf-8") as fh:
                held = fh.read()
        except (OSError, ValueError):
            held = None
        holds = self.service_holds(app, version, text)
        if held == text and not self.state["key_restart"].get(app) and (holds or (holds is None and not self.runs_a_service(app))):
            self.state["key_failed"].pop(app, None)
            if not any(r.get("app") == app for r in self.state["pending"]):      # stopped after the file, or the install wrote it
                self.report(result="ok", reason="the application holds its new key", **report)
                self.save()
            return
        self.enter("key", "restart")
        try:
            restarted = self.put_key(app, version, text)
            if restarted:
                self.write_secret(kept, text)
        except (OSError, ValueError) as e:
            restarted = False
            print("%s: its new key could not be written: %s" % (app, e), file=sys.stderr)
        if not restarted:
            if self.state["key_failed"].get(app) != str(ref):
                self.state["key_failed"][app] = str(ref)
                self.report(result="failed", reason="the application could not take its new key", **report)
                self.save()
            return
        self.leave("key", "restart")
        self.state["key_failed"].pop(app, None)
        self.report(result="ok", reason="the application took a new key", **report)
        self.save()

    def service_env(self, app, version):
        return self.path("etc/oap-apps/%s.env" % self.instance(app, version))

    def service_holds(self, app, version, text):
        """Whether the file the running version's service reads holds this key: None when there is no such file."""
        try:
            with open(self.service_env(app, version), encoding="utf-8") as fh:
                return text in fh.readlines()
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return False

    def put_key(self, app, version, text):
        """The key into the file the service reads, keeping what else is there, and a restart. Whether the service is on the
        key. With no such file a running service cannot take the key, so that fails here, in the open() that raises. A
        restart still owed is on disk before the file changes, so a Host that stops between the two still makes it, and a
        service that restarted on this key is not restarted again."""
        path, service = self.service_env(app, version), self.runs_a_service(app)
        if not service and not os.path.exists(path):
            return True
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()
        if text not in lines:
            self.state["key_restart"][app] = True
            self.save()
            self.write_secret(path, text + "".join(line for line in lines if not line.startswith("OAP_API_KEY=")))
        if not service or not self.state["key_restart"].get(app):
            self.state["key_restart"].pop(app, None)
            return True
        if not self.service("restart", self.unit(app, version)):
            return False
        self.state["key_restart"].pop(app)
        self.save()
        return True

    def write_secret(self, path, text):
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    def place(self, entry, app, version, path, m):
        """The application on disk, with what its one service needs: the template names a folder and an
        env file by the instance, and those are all that differ between two applications."""
        pkg.unpack(path, m, self.code_dir(app, version))
        data = self.path("var/lib/oap-apps/" + app)
        os.makedirs(data, exist_ok=True)
        os.chmod(data, 0o777)       # each version has its own account; the folder above is closed to everyone else
        key = self.key_text(entry)
        self.write_secret(self.path("etc/oap-apps/%s/app.env" % app), key)
        name = self.instance(app, version)
        extra = {"OAP_APP": app, "OAP_APP_VERSION": version, "OAP_APP_PORT": self.port(name), "OAP_APP_HEALTH": m.get("health") or "/healthz",
                 "OAP_API_BASE": self.conf.get("app_api_base") or self.conf["api_base"]}
        self.write_secret(self.path("etc/oap-apps/%s.env" % name), key + "".join("%s=%s\n" % kv for kv in extra.items()))
        links = self.path("var/lib/oap-host/instances/" + name)
        os.makedirs(links, exist_ok=True)
        for link, target in (("app", self.code_dir(app, version)), ("data", data)):
            if not os.path.lexists(os.path.join(links, link)):
                os.symlink(target, os.path.join(links, link))
        self.save()

    def discard(self, app, version):
        """A version that will not serve: off the server, leaving the application's data alone."""
        shutil.rmtree(self.code_dir(app, version), ignore_errors=True)
        name = self.instance(app, version)
        shutil.rmtree(self.path("var/lib/oap-host/instances/" + name), ignore_errors=True)
        try:
            os.unlink(self.path("etc/oap-apps/%s.env" % name))
        except OSError:
            pass
        self.state["ports"].pop(name, None)

    @staticmethod
    def has_server(m):
        return any(n.startswith("server/") for n in m["files"])

    def start_and_check(self, proc, app, version, m):
        """The two steps that decide whether a version may be opened. A browser-only package has no service."""
        self.enter(proc, "start")
        if self.has_server(m) and not self.service("start", self.unit(app, version)):
            self.leave_failed(app, version, m)
            raise Failed("start", "the new version would not start")
        self.leave(proc, "start")
        self.enter(proc, "health")
        if self.has_server(m) and self.run("health", app, version).returncode != 0:
            self.leave_failed(app, version, m)
            raise Failed("health", "the new version did not become healthy")
        self.leave(proc, "health")

    def leave_failed(self, app, version, m):
        if self.has_server(m):
            self.service("stop", self.unit(app, version))
        self.discard(app, version)

    def open_route(self, job, app, version, m):
        path = self.route_file(app)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if "old_route" not in job:
            try:
                with open(path, encoding="utf-8") as fh:
                    job["old_route"] = fh.read()
            except FileNotFoundError:
                job["old_route"] = None
            self.save()
        route = {"app": app, "version": version, "unit": self.unit(app, version), "path": "/",
                 "port": self.state["ports"].get(self.instance(app, version)) if self.has_server(m) else None,
                 "folder": "opt/lablynx/apps/%s/%s/browser" % (app, version) if any(n.startswith("browser/") for n in m["files"]) else None}
        self.put_route(path, json.dumps(route))
        if self.run("web_reload").returncode != 0:
            if job["old_route"] is None:
                os.unlink(path)
            else:
                self.put_route(path, job["old_route"])
            self.run("web_reload")
            self.leave_failed(app, version, m)
            raise Failed("open", "the web server refused the new route")

    def put_route(self, path, text):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    def stop_old(self, app, old, version):
        if old and old != version:
            self.service("stop", self.unit(app, old))
            self.discard(app, old)

    def application(self, entry):
        job = self.state["job"]
        proc, app, version, sha = job["procedure"], entry["app"], entry["version"], entry["sha256"]
        old = job.get("old")
        try:
            self.enter(proc, "fetch")
            path = self.fetch(entry)
            self.leave(proc, "fetch")
            self.enter(proc, "seal")
            m = self.verify(path)
            self.well_formed(m)
            if (m.get("name"), m.get("version")) != (app, version):
                raise Refused("seal", "the record names another package")
            if m.get("kind") != "application":
                raise Refused("seal", "this is not an application package")
            self.not_older(app, version, sha)
            self.leave(proc, "seal")
            self.enter(proc, "permissions")
            self.permissions(entry, m)
            self.supported_here(m)
            self.leave(proc, "permissions")
            self.enter(proc, "unpack")
            self.place(entry, app, version, path, m)
            self.leave(proc, "unpack")
            self.start_and_check(proc, app, version, m)
            self.enter(proc, "open")
            self.open_route(job, app, version, m)
            self.state["apps"][app] = {"version": version, "sha256": sha, "requires": m.get("requires", {})}
            self.raise_mark(app, version)
            self.save()
            self.leave(proc, "open")
            if proc == "update":
                self.enter(proc, "stop_old")
                self.stop_old(app, old, version)
                self.leave(proc, "stop_old")
            self.enter(proc, "report")
            self.state["settled"][app] = self.fingerprint(entry)
            self.report(app=app, version=version, sha256=sha, action=proc, result="ok", step="open", reason="", left_behind=[])
            self.state["job"] = None
            self.save()
            self.leave(proc, "report")
        except Refused as e:
            self.forget_package(entry)
            self.settle(entry, proc, "failed" if isinstance(e, Failed) else "refused", e)
        except Away:
            return              # the API is away and the package is not here yet: the job waits
        except OSError as e:
            self.settle(entry, proc, "failed", Failed("unpack", "the server could not write the application: %s" % e.strerror))

    def settle(self, entry, proc, result, e):
        """The end of a request that did not happen: remembered, so the same request is not tried over and over."""
        self.state["settled"][entry.get("app")] = self.fingerprint(entry)
        self.state["job"] = None
        self.report(app=entry.get("app"), version=entry.get("version"), sha256=entry.get("sha256"), action=ACTION_OF.get(proc, "update"),
                    result=result, step=e.step, reason=e.reason, left_behind=[])
        self.save()

    def web_closed(self, result):
        """Whether the web step closed everything, which for a removal means the address is closed. Under systemd the
        command answers 1 for any failed unit, so web_status asks what the step itself exited with."""
        if result.returncode == WEB_CLOSED:
            return True
        return "web_status" in self.conf.get("commands", {}) and self.run("web_status").stdout.strip() == str(WEB_CLOSED)

    def remove(self, entry):
        app, proc = entry["app"], "remove"
        have = self.state["apps"].get(app)
        self.enter(proc, "close")
        path = self.route_file(app)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                old = fh.read()
            os.unlink(path)
            done = self.run("web_reload")
            if done.returncode != 0 and not self.web_closed(done):
                self.put_route(path, old)
                self.run("web_reload")
                self.settle(entry, proc, "failed", Failed("close", "the web server refused to close the address"))
                return
        self.leave(proc, "close")
        self.enter(proc, "stop")
        if have:
            self.service("stop", self.unit(app, have["version"]))
        self.leave(proc, "stop")
        self.enter(proc, "clear")
        shutil.rmtree(self.path("opt/lablynx/apps/" + app), ignore_errors=True)
        shutil.rmtree(self.path("etc/oap-apps/" + app), ignore_errors=True)     # its key died with the removal
        if have:
            self.discard(app, have["version"])
        self.leave(proc, "clear")
        self.enter(proc, "report")
        self.state["apps"].pop(app, None)
        kept = "var/lib/oap-apps/" + app
        self.state["settled"][app] = self.fingerprint(entry)
        self.report(app=app, version=have["version"] if have else entry.get("version"), sha256=have["sha256"] if have else entry.get("sha256"),
                    action=proc, result="ok", step="clear", reason="", left_behind=[kept] if os.path.isdir(self.path(kept)) else [])
        self.state["job"] = None
        self.save()
        self.leave(proc, "report")

    # ----------------------------------------------------------------------- an approved rollback
    def rollback_view(self, path):
        m = self.verify(path)
        self.well_formed(m)
        app, version = m.get("name"), m.get("version")
        have = self.state["apps"].get(app)
        if m.get("kind") != "application" or not have:
            raise Refused("seal", "that application is not installed")
        if parts(version) >= parts(have["version"]):
            raise Refused("version", "version %s is not older than %s, which is running" % (version, have["version"]))
        with open(path, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        view = {"app": app, "from_version": have["version"], "to_version": version}
        return dict(view, token=hashlib.sha256(json.dumps([view, sha]).encode()).hexdigest()[:16]), m, sha

    def rollback(self, path, confirm, by):
        """Going back, on a person's word at the server. This is not an API route, because a stolen administrator
        key must not be able to do it. The seal is still checked, and the token ties this run to what the
        preview showed. Reported with both versions and who said so."""
        view, m, sha = self.rollback_view(path)
        if confirm != view["token"] or not by:
            raise Refused("confirm", "run rollback --preview and pass its token to --confirm, with --by")
        job = {"procedure": "rollback", "path": path, "by": by, "app": view["app"], "version": view["to_version"],
               "old": view["from_version"], "sha256": sha, "requires": m.get("requires", {})}
        self.state["job"] = job
        self.save()
        return self.continue_app_rollback(job)

    def continue_app_rollback(self, job):
        proc, app, version, old = "rollback", job["app"], job["version"], job["old"]
        path = job["path"]
        try:
            self.enter(proc, "seal")
            m = self.verify(path)
            self.leave(proc, "seal")
            self.enter(proc, "unpack")
            self.place({"app": app}, app, version, path, m)
            self.leave(proc, "unpack")
            self.start_and_check(proc, app, version, m)
            self.enter(proc, "open")
            self.open_route(job, app, version, m)
            self.state["apps"][app] = {"version": version, "sha256": job["sha256"], "requires": job["requires"]}
            if app in self.state["seen"]:
                self.state["settled"][app] = self.state["seen"][app]     # the record may still name what was left
            self.save()
            self.leave(proc, "open")
            self.enter(proc, "stop_old")
            self.stop_old(app, old, version)
            self.leave(proc, "stop_old")
            self.enter(proc, "report")
            self.report(app=app, version=version, sha256=job["sha256"], action="rollback", result="ok", step="open", reason="", left_behind=[],
                        from_version=old, to_version=version, server_approval={"by": job["by"]})
            self.state["job"] = None
            self.save()
            self.leave(proc, "report")
            return 0
        except Refused as e:
            self.report(app=app, version=version, sha256=job["sha256"], action="rollback", result="failed", step=e.step, reason=e.reason,
                        left_behind=[], from_version=old, to_version=version, server_approval={"by": job["by"]})
            self.state["job"] = None
            self.save()
            print(e.reason)
            return 1

    # --------------------------------------------------------------------------- the platform itself
    def platform_current(self):
        link = self.path("opt/lablynx/oap-current")
        return os.path.basename(os.readlink(link)) if os.path.lexists(link) else None

    def switch(self, version):
        link, tmp = self.path("opt/lablynx/oap-current"), self.path("opt/lablynx/oap-current.tmp")
        if os.path.lexists(tmp):
            os.unlink(tmp)
        os.symlink("oap-releases/" + version, tmp)
        os.replace(tmp, link)
        pkg.fsync_dir(os.path.dirname(link))

    def counts(self):
        r = self.run("db_counts")
        if r.returncode != 0:
            raise Failed("backup", "the record counts could not be read")
        return json.loads(r.stdout)

    def check_support(self, version):
        for app, row in self.state["apps"].items():
            wants = (row.get("requires") or {}).get("oap")
            if not self.supports(wants, version):
                raise Refused("supported", "the installed application %s does not support version %s (it needs %s)" % (app, version, wants))

    def platform_update(self, entry):
        proc, version = "platform_update", entry["version"]
        try:
            self.enter(proc, "fetch")
            path = self.fetch(entry)
            self.leave(proc, "fetch")
            self.enter(proc, "seal")
            m = self.verify(path)
            self.well_formed(m)
            if m.get("kind") != "platform" or (m.get("name"), m.get("version")) != (PLATFORM, version):
                raise Refused("seal", "this is not the platform package the record names")
            now = self.platform_current()
            if now and parts(version) <= parts(now):
                raise Refused("version", "version %s is older than or the same as %s, which is running" % (version, now))
            self.leave(proc, "seal")
            self.enter(proc, "supported")
            self.permissions(entry, m)
            self.check_support(version)
            self.leave(proc, "supported")
        except Refused as e:
            self.forget_package(entry)
            self.settle(entry, proc, "failed" if isinstance(e, Failed) else "refused", e)
            return
        except Away:
            return
        job = {"procedure": proc, "entry": entry, "path": path, "done": [], "from": self.platform_current(), "fp": self.fingerprint(entry)}
        self.state["job"] = job
        self.save()
        self.continue_platform(job)

    def stage(self, job, proc, name, fn):
        if name in job["done"]:
            return
        self.enter(proc, name)
        fn()
        job["done"].append(name)
        self.save()
        self.leave(proc, name)

    def abandon_update(self, job, step, reason):
        """It failed before anything users see changed: only writes need reopening."""
        self.run("read_only", "off")
        self.settle(job["entry"], "platform_update", "failed", Failed(step, reason))

    def continue_platform(self, job):
        proc, entry = job["procedure"], job["entry"]
        version = entry["version"]

        def closed():
            if self.run("read_only", "on").returncode != 0:
                raise Failed("read_only", "LabLynx OAP could not be set read-only")

        def backup():
            job["counts"] = self.counts()
            job["backup"] = self.path("var/lib/oap-host/backup-%s.db" % version)
            if self.run("db_backup", job["backup"]).returncode != 0:
                raise Failed("backup", "the database could not be backed up")

        def unpack():
            m = self.verify(job["path"])
            pkg.unpack(job["path"], m, self.path("opt/lablynx/oap-releases/" + version))

        try:
            self.stage(job, proc, "read_only", closed)
            self.stage(job, proc, "backup", backup)
            self.stage(job, proc, "unpack", unpack)
        except Refused as e:
            self.abandon_update(job, e.step, e.reason)
            return
        except OSError as e:
            self.abandon_update(job, "unpack", "the server could not write the new version: %s" % e.strerror)
            return
        self.stage(job, proc, "switch", lambda: self.switch(version))

        def restart():
            job["restarted"] = self.service("restart", "oap-api.service")

        self.stage(job, proc, "restart", restart)
        if "health" not in job["done"]:
            self.enter(proc, "health")
            if not job.get("restarted") or self.run("health", PLATFORM, version).returncode != 0:
                self.state["job"] = dict(job, procedure="platform_rollback", done=[], why="the new version failed its health check")
                self.save()
                self.continue_rollback(self.state["job"])
                return
            job["done"].append("health")
            self.save()
            self.leave(proc, "health")

        def reopen():
            if self.run("read_only", "off").returncode != 0:
                raise Stuck("the new version is running, and writes could not be reopened")
            self.state["platform"] = {"version": version, "previous": job["from"], "backup": job["backup"], "counts": job["counts"], "fp": job["fp"],
                                      "sha256": entry["sha256"]}

        try:
            self.stage(job, proc, "reopen", reopen)
        except Stuck as e:
            self.stuck(job, entry.get("sha256"), version, str(e))
            return
        self.enter(proc, "report")
        self.state["settled"][PLATFORM] = job["fp"]
        self.raise_mark(PLATFORM, version)
        self.report(app=PLATFORM, version=version, sha256=entry["sha256"], action="update", result="ok", step="reopen", reason="", left_behind=[])
        self.state["job"] = None
        self.save()
        self.leave(proc, "report")

    def stuck(self, job, sha, version, reason):
        """Said once, and tried again on every pass. run-once does nothing else meanwhile."""
        if job.get("stuck") != reason:
            job["stuck"] = reason
            self.report(app=PLATFORM, version=version, sha256=sha, action="rollback", result="failed", step="restore", reason=reason, left_behind=[])
            self.save()

    def continue_rollback(self, job):
        proc = "platform_rollback"
        entry = job["entry"]

        def must(ok, what):
            if not ok:
                raise Stuck("%s, so writes stay closed until someone at the server fixes this" % what)

        def health():
            must(self.run("health", PLATFORM, job["from"]).returncode == 0, "the previous version did not come back healthy")

        try:
            self.stage(job, proc, "stop", lambda: must(self.service("stop", "oap-api.service"), "LabLynx OAP would not stop"))
            self.stage(job, proc, "switch_back", lambda: self.switch(job["from"]))
            self.stage(job, proc, "restore", lambda: must(self.run("db_restore", job["backup"]).returncode == 0, "the backup could not be restored"))
            self.stage(job, proc, "restart", lambda: must(self.service("start", "oap-api.service"), "the previous version would not start"))
            self.stage(job, proc, "health", health)
            self.stage(job, proc, "reopen", lambda: must(self.run("read_only", "off").returncode == 0, "writes could not be reopened"))
        except Stuck as e:
            self.stuck(job, entry.get("sha256"), job["from"], str(e))
            return
        self.enter(proc, "report")
        if job.get("fp"):
            self.state["settled"][PLATFORM] = job["fp"]
        self.state["platform"] = {}
        extra = {"server_approval": {"by": job["by"]}} if job.get("by") else {}
        self.report(app=PLATFORM, version=job["from"], sha256=entry.get("sha256"), action="rollback", result="ok" if job.get("by") else "rolled_back",
                    step="health", reason=job.get("why", ""), left_behind=[], from_version=entry.get("version"), to_version=job["from"], **extra)
        self.state["job"] = None
        self.save()
        self.leave(proc, "report")

    # ---------------------------------------------------------------------------- restoring by choice
    def preview(self):
        p = self.state["platform"]
        if not p.get("previous"):
            raise Refused("restore", "there is no previous version to restore")
        now, then = self.counts(), p["counts"]
        lose = {k: now.get(k, 0) - then.get(k, 0) for k in sorted(now) if now.get(k, 0) != then.get(k, 0)}
        body = {"to_version": p["previous"], "would_lose": lose}
        return dict(body, token=hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16])

    def restore(self, confirm, by):
        """After writes reopened this is the only way back, and it is a person's choice: a token from a preview that
        still states the loss. More work since that preview means a new preview."""
        body = self.preview()
        if confirm != body["token"]:
            raise Refused("confirm", "run restore --preview and pass its token to --confirm")
        p = self.state["platform"]
        job = {"procedure": "platform_rollback", "entry": {"sha256": p.get("sha256"), "version": p["version"]}, "backup": p["backup"],
               "from": p["previous"], "done": [], "why": "an administrator chose to restore", "by": by, "fp": p.get("fp")}
        self.state["job"] = job
        self.save()
        self.run("read_only", "on")
        self.continue_rollback(job)
        return 0

    # ------------------------------------------------------------------------------- the Host itself
    def host_current(self):
        return os.path.basename(os.readlink(self.path("opt/lablynx/oap-host-current")))

    def host_switch(self, version):
        link, tmp = self.path("opt/lablynx/oap-host-current"), self.path("opt/lablynx/oap-host-current.tmp")
        if os.path.lexists(tmp):
            os.unlink(tmp)
        os.symlink("oap-host-releases/" + version, tmp)
        os.replace(tmp, link)
        pkg.fsync_dir(os.path.dirname(link))

    def self_update(self, path, by):
        proc = "host_update"
        self.enter(proc, "seal")
        m = self.verify(path)
        self.well_formed(m)
        if m.get("kind") != "host" or m.get("name") != HOST_NAME:
            raise Refused("seal", "this is not a package of LabLynx OAP Host")
        if parts(m["version"]) <= parts(self.host_current()):
            raise Refused("version", "version %s is older than or the same as %s" % (m["version"], self.host_current()))
        if self.conf.get("validated") is not False and not by:
            raise Refused("approval", "this installation is validated, so name who approved this update with --by")
        self.leave(proc, "seal")
        with open(path, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        self.state["job"] = {"procedure": proc, "path": path, "version": m["version"], "from": self.host_current(), "done": [], "sha256": sha, "by": by}
        self.save()
        return self.continue_host(self.state["job"])

    def continue_host(self, job):
        proc, version = "host_update", job["version"]

        def unpack():
            pkg.unpack(job["path"], self.verify(job["path"]), self.path("opt/lablynx/oap-host-releases/" + version))

        self.stage(job, proc, "unpack", unpack)
        self.stage(job, proc, "switch", lambda: self.host_switch(version))
        # When the Host's own service resumes this, the restart ends the process doing it. So each decision is on
        # disk before the restart that follows it, or the new process would restart itself for ever.
        if "start" not in job["done"]:
            self.enter(proc, "start")
            job["done"].append("start")
            self.save()
            self.service("restart", "oap-host.service")
            self.leave(proc, "start")
        self.enter(proc, "health")
        if "good" not in job:
            job["good"] = self.run("health", HOST_NAME, version).returncode == 0
            self.save()
        good = job["good"]
        if not good and self.host_current() != job["from"]:
            self.host_switch(job["from"])
            self.service("restart", "oap-host.service")
        self.leave(proc, "health")
        self.enter(proc, "report")
        self.report(app=HOST_NAME, version=version if good else job["from"], sha256=job.get("sha256"), action="update",
                    result="ok" if good else "rolled_back", step="health", reason="" if good else "the new Host did not start", left_behind=[])
        self.state["job"] = None
        self.save()
        self.leave(proc, "report")
        print("LabLynx OAP Host is at %s" % (version if good else job["from"]))
        return 0

    # ---------------------------------------------------------------------------------- one pass
    def resume(self):
        job = self.state["job"]
        if not job:
            return
        proc = job["procedure"]
        if proc == "platform_update":
            self.continue_platform(job)
        elif proc == "platform_rollback":
            self.continue_rollback(job)
        elif proc == "host_update":
            self.continue_host(job)
        elif proc == "rollback":
            self.continue_app_rollback(job)
        elif proc in ("install", "update"):
            self.application(job["entry"])
        elif proc == "remove":
            self.remove(job["entry"])

    def name_ok(self, app):
        return app == PLATFORM or (isinstance(app, str) and pkg.NAME.match(app) and len(app) <= 64 and app not in RESERVED and not app.endswith("service"))

    @staticmethod
    def stored(entry):
        """A row as it may rest on disk: the application's key is never in the Host's state."""
        return {k: v for k, v in entry.items() if k != "app_key"}

    def consider(self, entry):
        self.take_new_key(entry)
        app = entry.get("app")
        fp = self.fingerprint(entry)
        if self.state["settled"].get(app) == fp:
            return
        if not self.name_ok(app):
            self.settle(entry, "install", "refused", Refused("name", "that is not an application name"))
            return
        if not pkg.SHA256.match(str(entry.get("sha256"))) or not pkg.VERSION.match(str(entry.get("version"))):
            self.settle(entry, "install", "refused", Refused("record", "that row of the record names no valid package"))
            return
        self.state["seen"][app] = fp
        have = self.state["apps"].get(app)
        if entry.get("action") == "remove":
            try:
                if app == PLATFORM:
                    raise Refused("name", "LabLynx OAP cannot be removed")
                self.validated(entry)
            except Refused as e:
                self.settle(entry, "remove", "refused", e)
                return
            self.state["job"] = {"procedure": "remove", "entry": self.stored(entry)}
            self.save()
            self.remove(self.state["job"]["entry"])
            return
        if have and have["sha256"] == entry.get("sha256"):
            return
        if app == PLATFORM:
            self.platform_update(self.stored(entry))
            return
        self.state["job"] = {"procedure": "update" if have else "install", "entry": self.stored(entry), "old": have["version"] if have else None}
        self.save()
        self.application(self.state["job"]["entry"])

    def once(self):
        wanted = None
        try:
            with self.call("GET", "/oap/wanted") as answer:
                wanted = json.loads(answer.read())
            self.keys = {e["app"]: e["app_key"] for e in wanted if isinstance(e, dict) and e.get("app_key")}
        except (Away, urllib.error.HTTPError, ValueError, TypeError) as e:
            print("the record could not be read: %s" % e, file=sys.stderr)
        try:
            self.resume()
        except (KeyError, TypeError, AttributeError, ValueError, OSError) as e:
            print("the work in flight could not continue: %s" % e, file=sys.stderr)
        job = self.state["job"]
        if not (job and job.get("stuck")):
            for entry in wanted or []:
                try:
                    self.consider(entry)
                except (KeyError, TypeError, AttributeError, ValueError, OSError) as e:
                    self.settle(entry if isinstance(entry, dict) else {}, "install", "failed", Failed("record", "a row of the record could not be read: %s" % e))
        self.flush()
        return 0

    def status(self):
        s = self.state
        platform = dict(s["platform"], version=self.platform_current()) if self.platform_current() else {}
        return {"job": s["job"], "apps": s["apps"], "platform": platform, "pending_reports": len(s["pending"])}
