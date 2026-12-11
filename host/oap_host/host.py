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

ONE INSTALLER, TWO DRIVERS. "driver" in host.json, which no API route reaches, says how this server starts, updates and
stops an application: "service" (the default) runs the commands in host.json, which on a server without containers
start system services from the application template; "swarm" answers the same command names by asking the server's
provisioning service (swarm.py, provisioner.py). Everything else here is the same code under both, and a row of the
record that names a driver changes nothing.

THE RELAY'S LIST. On every pass, whether or not a version changed, the Host writes the relay's
list (relay_list in host.json, etc/oap-host/relay.json by default) from what the record approves and what the sealed
package asked: an address is written only when the installed package's sealed manifest names it, or declares the purpose
it was approved under, so a stolen administrator key opens nothing a sealed package did not ask for. Anything else is left
out and reported once (result refused, step relay). An installation marked validated also leaves out a row with no approval
on record. Each caller's token is derived from a secret of the Host's own (relay.secret, mode 0600), so it is the same for
every version, is in no report and is not in the Host's state. Under the service driver each caller is named with its
account, and the relay refuses a connection that account does not own; under the Swarm driver with its network. A unit is
a caller of its own (<app>--<unit>), with its own token, account and addresses. Under the Swarm driver a unit is named with
its application's network and its gateway key, derived from the same secret for that unit alone, which the unit's gateway
receives as a Swarm secret and signs each relay connection with (relay.py); the unit itself never receives it.

UNITS (units.py). An application asks the platform for its units, and the wanted row carries them. On every pass the Host
starts, stops, removes and health-checks them against the package it sealed itself, the ceiling on the record and the
installation's total for units. An update stops each unit, backs up its folder and starts it on the new version.

THE LONG-HELD READ. With long_poll_seconds in host.json (at most 25), the Host asks the record to answer as soon as it
changes, and otherwise when that wait is over, so a unit starts within seconds of the ask. The Host still opens every
connection.
"""
import fcntl
import hashlib
import hmac
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from . import files_check as files_mod
from . import package as pkg
from . import provisioner as prov
from . import store as store_mod
from . import sealed_list as sealed_mod
from . import units as units_mod
from .package import Refused, parts
from .swarm import NO_BACKUP_V1, Swarm

PROCEDURES = {
    "install": ["fetch", "seal", "permissions", "unpack", "start", "health", "open", "report"],
    "update": ["fetch", "seal", "permissions", "unpack", "data_backup", "start", "health", "open", "stop_old", "report"],
    "remove": ["close", "stop", "clear", "report"],
    "platform_update": ["fetch", "seal", "supported", "read_only", "backup", "unpack", "switch", "restart", "health", "reopen", "report"],
    "platform_rollback": ["stop", "switch_back", "restore", "restart", "health", "reopen", "report"],
    "host_update": ["seal", "unpack", "switch", "start", "health", "report"],
    "rollback": ["seal", "unpack", "stop_old", "data_restore", "start", "health", "open", "report"],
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
# The service template each runtime runs under. They differ only where the runtime must: oap-app-node@.service runs
# server/app.js under node and lets it map memory that is both writable and executable, which node needs.
TEMPLATES = {"python": "oap-app", "node": "oap-app-node"}
ENTRY_POINTS = {"python": "server/app.py", "node": "server/app.js"}
# What the template holds an application to when host.json sets no limits of its own: the ceiling, and what an application
# that states one of the two limits gets for the other.
TEMPLATE_LIMITS = {"memory_mb": 512, "tasks": 128}
ROUTE_KEYS = ("streaming", "upload_mb", "read_timeout_seconds", "websockets")
ACCOUNT_LIMIT = 32          # the longest account name the server's tools make
STOPS_OLD = "stops_old"
DRIVERS = ("service", "swarm")
RELAY_LIST = "etc/oap-host/relay.json"
RELAY_SECRET = "var/lib/oap-host/relay.secret"
RELAY_HOST = prov.RELAY_LOCAL_HOST       # under both drivers: under Swarm the runner image's forwarder listens there
LONG_POLL_MOST = 25
QUIESCE_SECONDS = 30
# Task 776: how long an install or update may wait on the provisioning service once its service has been asked for,
# before the Host takes the new version down and reports the failure (host.json job_wait_seconds). Nothing waits silently.
JOB_WAIT = 300
STARTED_STEPS = ("start", "health", "open")
# The only applications whose highest-version mark `forget` clears: the test samples the live checks install.
FORGET_PREFIX = "sample-"
# THE STACK'S OWN SITE. In the lablynxone stack the front serves one application, LabLynx.One, on the
# stack's own site, and the platform on that same site at /oap/ (build/front/lablynxone-front.conf). Where that site is
# is the stack's to say, because its own Traefik rule decides it (<site><teams suffix>.<domain>), so the stack file sets
# these two in the Host's environment (build/stack/lablynxone-stack.yml, host). That application is then given the site
# as its address (OAP_APP_ADDRESS) and the platform there as its public base (OAP_PUBLIC_BASE), one site, which LabLynx.One's
# own guard requires; no address record is asked for it, since the site is the stack's, never an application's.
# Unset (every server but a lablynxone stack's), nothing changes.
SITE_APP_ENV = "LABLYNXONE_SITE_APP"            # the application the stack's front serves on its own site
SITE_ADDRESS_ENV = "LABLYNXONE_SITE_ADDRESS"    # https://<that site>, with no path
SITE_PLATFORM_PATH = "/oap"                     # where the front serves the platform on the same site
SITE_COOKIE_ENV = "OAP_SESSION_COOKIE_HOST_PREFIX"  # read only __Host-oap_session
# THE INSTALLATION'S ID (work list D.4032). The installation ID is the one in its approved setup record (#103 R93), which
# LabLynx's licensing knows it by (LabLynx.One's #10 R76). On a stack the setup record is a secret of the platform's, and the
# stack file gives the Host the same secret read-only and names it here. The Host then gives every application it places
# the record's "installation" as OAP_INSTALLATION_ID, and nothing else from the record. Unset (a server with no setup
# record), nothing changes. Named but unreadable, or with no usable ID, is refused, never ignored: an application started
# without the ID would check in with one it made itself, which LabLynx has not registered.
SETUP_RECORD_ENV = "OAP_HOST_SETUP_RECORD_FILE"
INSTALLATION_ID_ENV = "OAP_INSTALLATION_ID"
INSTALLATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,79}$")
# The web settings with which the Platform refuses to start without that prefix (oap/oap/settings.py _cookie_rules), so
# where either is set every application the Host places is told to read only __Host-oap_session.
PREFIX_WEB_SETTINGS = ("shared_site", "own_host_application")


class Failed(Refused):
    """It was tried and did not work, as opposed to being refused."""


# The API, or under the Swarm driver the provisioning service, cannot be reached or will not answer yet. What needs it waits.
Away = prov.Away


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
        self.state = {"apps": {}, "job": None, "pending": [], "settled": {}, "seen": {}, "highest": {}, "platform": {}, "ports": {}, "key_failed": {}, "key_restart": {},
                      "runtimes": {}, "backups": {}}
        try:
            with open(self.state_file, encoding="utf-8") as fh:
                self.state.update(json.load(fh))
        except FileNotFoundError:
            pass
        self.keys = {}
        self.opener = urllib.request.build_opener(NoRedirect)
        self.driver = self.conf.get("driver") or "service"
        self.swarm = Swarm(self) if self.driver == "swarm" else None
        self.units = units_mod.Units(self)
        self.files = files_mod.Files(self)       # the installed files checked after installation
        self.sealed = sealed_mod.SealedList(self)   # the checked list of the two sealed records (#111 R67 (1) (c))
        self.at = None          # the step being worked, for a reason that names it
        self.store_opener = None    # how the store is reached: urllib's own opener (store.py), or a check's stand-in

    def path(self, rel):
        return os.path.join(self.root, rel)

    def store_configured(self):
        """Whether host.json names a package store (its own "store", or the Swarm driver's api_base and key_file)."""
        st = self.conf.get("store") if isinstance(self.conf.get("store"), dict) else {}
        sw = self.conf.get("swarm") if isinstance(self.conf.get("swarm"), dict) else {}
        return bool((st.get("api_base") or sw.get("api_base")) and (st.get("key_file") or sw.get("key_file")))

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
        self.at = step
        self.crash(proc, step, "before")
        self.note(proc, step, "begin")

    def leave(self, proc, step):
        self.note(proc, step, "done")
        self.crash(proc, step, "after")

    def run(self, name, *args):
        if self.swarm is not None and self.swarm.handles(name):
            return self.swarm.run(name, *args)
        if name not in self.conf.get("commands", {}):
            return subprocess.CompletedProcess(args, 127, "", "host.json names no command %s, so this server cannot do that" % name)
        try:
            return subprocess.run(self.conf["commands"][name] + list(args), capture_output=True, text=True,
                                  stdin=subprocess.DEVNULL, timeout=COMMAND_LIMIT)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(args, 124, "", "the command did not finish")
        except OSError as e:
            return subprocess.CompletedProcess(args, 127, "", "the command could not be run: %s" % e.strerror)

    def service(self, verb, unit):
        return self.run("service", verb, unit).returncode == 0

    def has_command(self, name):
        return (self.swarm is not None and self.swarm.handles(name)) or name in self.conf.get("commands", {})

    def driver_ready(self):
        """Refuses, before anything changes, on a server whose driver setting cannot be acted on."""
        if self.driver not in DRIVERS:
            raise Refused("driver", "host.json names the driver %s, and the Host has %s" % (self.driver, " and ".join(DRIVERS)))
        problem = self.swarm.settings_problem() if self.swarm is not None else None
        if problem:
            raise Refused("driver", problem)

    def because(self):
        """The provisioning service's own reason for its last refusal, where there was one."""
        said = self.swarm.last_refusal if self.swarm is not None else ""
        return ": " + said if said else ""

    def runner_note(self, app, version):
        """Under the Swarm driver, the runner image a version runs from, for the report and so the audit log."""
        if self.swarm is None:
            return ""
        runner = self.swarm.mine["images"].get(self.instance(app, version)) or {}
        return "runner image %s %s %s" % (runner.get("language"), runner.get("version"), runner.get("image")) if runner else ""

    # ------------------------------------------------------------------------------ the record
    def call(self, method, route, body=None, raw=None, timeout=30):
        """raw: a file open for reading, sent as the body as it is (a package handed in from the store)."""
        with open(self.path(self.conf["key_file"]), encoding="utf-8") as fh:
            key = fh.read().strip()
        data = raw if raw is not None else None if body is None else json.dumps(body).encode()
        kind = "application/octet-stream" if raw is not None else "application/json"
        headers = {"Content-Type": kind, "Authorization": key}
        if raw is not None:
            headers["Content-Length"] = str(os.fstat(raw.fileno()).st_size)
        req = urllib.request.Request(self.conf["api_base"] + route, method=method, data=data, headers=headers)
        try:
            return self.opener.open(req, timeout=timeout)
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
        fields = [entry.get(k) for k in ("app", "sha256", "action", "approval", "approved_permissions", "requested_at")]
        if entry.get("approved_asks"):      # left out when empty, so a row from before asks keeps the fingerprint it had
            fields.append(entry["approved_asks"])
        text = json.dumps(fields, sort_keys=True)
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
        # What the sealed manifest asks beyond its permissions, judged by the Host's own reading, never by the record's.
        more = sorted(set(pkg.asks(m)) - set(entry.get("approved_asks") or []))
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

    def forget(self, app, by, lock_fd):
        """Clears a REMOVED test application's highest-version mark, so a check that starts from an older version can run
        again on the same server. Only a sample-* application, only on an installation that is not validated (Charter 14.1),
        only while the caller holds the Host's lock, with no job running, and only once the Host's record of what should run
        holds neither the application nor any unit of it. Clears that one mark and nothing else, and writes who cleared what
        to the Host's journal. Answers the version it cleared, or None when there was no mark."""
        if self.conf.get("validated") is not False:
            raise Refused("forget", "this installation is validated, and a version mark is never cleared on one (Charter 14.1)")
        if not (isinstance(app, str) and app.startswith(FORGET_PREFIX) and self.name_ok(app)):
            raise Refused("forget", "only a test application's mark can be cleared (a name starting %s), and %r is not one" % (FORGET_PREFIX, app))
        self.held_alone(lock_fd, "forget", "nothing is cleared")
        if app in self.state["apps"]:
            raise Refused("forget", "%s is installed (%s); remove it first" % (app, (self.state["apps"][app] or {}).get("version")))
        left = sorted(((self.state.get("units") or {}).get(app) or {}))
        if left:
            raise Refused("forget", "units of %s are still on the Host's record (%s); remove the application first" % (app, ", ".join(left)))
        top = self.state["highest"].pop(app, None)
        if top is None:
            return None
        self.save()
        with open(self.journal, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"procedure": "forget", "app": app, "cleared": top, "by": by,
                                 "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return top

    def held_alone(self, lock_fd, verb, nothing):
        """Refuses a server command unless its caller holds the Host's lock and no job is running."""
        try:
            same = os.path.samestat(os.fstat(lock_fd), os.stat(self.path("var/lib/oap-host/lock")))
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)        # a lock this descriptor already holds is taken again at once
        except (OSError, TypeError, ValueError):
            same = False
        if not same:
            raise Refused(verb, "the Host's lock is not held, so a pass could be working at the same time")
        job = self.state.get("job")
        if job:
            raise Refused(verb, "a job is running (%s of %s), so %s until it finishes" % (
                job.get("procedure"), (job.get("entry") or {}).get("app"), nothing))

    def release_unit(self, app, unit, by, lock_fd, backup=None, confirm=None, as_is=False):
        """The way back for a unit the Host holds stopped because its folder could not be put back (restore_failed). A person
        at the server runs it, under the Host's lock, with no job running, and names themselves. With a backup
        chosen from release-unit --preview and that preview's token, the folder is put back from it with the same root step the
        Host uses; with as_is the person says they put it back by hand, and nothing is restored. Either way the unit is started on
        its application's version and released only when it passes its health check; a restore or a health check that fails keeps
        it held, with the new reason, the backup tried and the command. Every attempt and its result is written to the Host's
        journal and reported, so it reaches the platform's audit log. Answers {app, unit, backup, restored, by}."""
        return self.release(app, unit, by, lock_fd, backup=backup, confirm=confirm, as_is=as_is)

    def release_app(self, app, by, lock_fd, backup=None, confirm=None, as_is=False):
        """The same way back for an application held stopped because its own data folder could not be put back, in an update
        that stops the old version or in a rollback: release-app --preview, then a chosen backup with its token, or as_is. The
        installed version is started and released only when it passes its health check."""
        return self.release(app, None, by, lock_fd, backup=backup, confirm=confirm, as_is=as_is)

    def release(self, app, unit, by, lock_fd, backup=None, confirm=None, as_is=False):
        self.held_alone(lock_fd, "release", "nothing is released")
        if not (isinstance(by, str) and by.strip()):
            raise Refused("release", "say who is releasing %s (--by NAME): the journal and the audit log record it"
                          % ("the unit" if unit else "the application"))
        attempt = {"procedure": "release_unit" if unit else "release_app", "app": app, "unit": unit, "backup": backup, "as_is": bool(as_is), "by": by}
        try:
            done = self.units.release(app, unit, by, backup=backup, confirm=confirm, as_is=as_is)
        except Refused as e:
            if e.step == "release":          # tried and still held; a refusal before anything was tried is no attempt
                self.write_journal(dict(attempt, result="held", reason=e.reason))
            raise
        self.write_journal(dict(attempt, backup=done["backup"], restored=done["restored"], result="released"))
        return done

    def write_journal(self, row):
        with open(self.journal, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(dict(row, at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    # PEP 440 version specifiers, as a package's requires.oap and depends write them:
    # comma-separated clauses, all of which must hold, each one of ~=, ==, !=, <=, >=, <, > and a release of numbers;
    # == and != also take a trailing .* (==0.3.*). Release segments are compared padded with zeros, so 0.3 == 0.3.0.
    # Pre-releases, post-releases, local versions and === are not used by LabLynx packages and read as unreadable.
    SPECIFIER = re.compile(r"^(~=|==|!=|<=|>=|<|>)\s*(\d+(?:\.\d+)*)(\.\*)?$")

    @staticmethod
    def supports(spec, version):
        """Whether a range such as >=0.2.0,<0.4.0 takes this version. A range nobody can read supports nothing."""
        # The running platform reports its build after a plus (0.1.0+91992014e229). The build is not part of the
        # version it is compared as: read whole, it made every range refuse sample-app 1.2.0 on demo (task 497).
        version = str(version or "").split("+", 1)[0]
        try:
            have = parts(version)
        except (TypeError, ValueError):
            return False

        def pad(a, b):
            width = max(len(a), len(b))
            return a + (0,) * (width - len(a)), b + (0,) * (width - len(b))

        for term in (spec or "").split(","):
            term = term.strip()
            if not term:
                continue
            m = Host.SPECIFIER.match(term)
            if not m:
                return False
            op, release, star = m.group(1), parts(m.group(2)), bool(m.group(3))
            if star:
                if op not in ("==", "!="):
                    return False
                hit = pad(have, release)[0][:len(release)] == release
                ok = hit if op == "==" else not hit
            elif op == "~=":
                if len(release) < 2:
                    return False                    # PEP 440: ~= needs at least two release segments
                a, b = pad(have, release)
                ok = a >= b and a[:len(release) - 1] == release[:-1]
            else:
                a, b = pad(have, release)
                ok = {">=": a >= b, "<=": a <= b, "==": a == b, "!=": a != b, "<": a < b, ">": a > b}[op]
            if not ok:
                return False
        return True

    def supported_here(self, m, entry=None):
        """The platform's version is the one this server runs, or, where the Host does not run the platform, the one the
        record says is running. Where neither is known, a package that requires a version is refused: never skipped."""
        now = self.platform_current() or (entry or {}).get("platform_version")
        wants = (m.get("requires") or {}).get("oap") if isinstance(m.get("requires"), dict) else None
        if wants and not now:
            raise Refused("supported", "this package needs LabLynx OAP %s, and this server cannot learn which version is running" % wants)
        if now and not self.supports(wants, now):
            raise Refused("supported", "this package needs LabLynx OAP %s, and %s is running" % (wants, now))
        for need in m.get("depends") or []:
            have = self.state["apps"].get(need.get("name"))
            if not have or not self.supports(need.get("version"), have["version"]):
                raise Refused("supported", "this package needs %s %s" % (need.get("name"), need.get("version") or ""))

    def limits_here(self):
        return dict(TEMPLATE_LIMITS, **{k: v for k, v in (self.conf.get("limits") or {}).items() if k in TEMPLATE_LIMITS})

    def runtime_here(self, m):
        """Refuses, before anything changes, a package this server cannot run, naming what it asked and what is here. A
        package that states no runtime is Python under the template's own limits, as every package was before."""
        stated = m.get("runtime") or {}
        language, wants = stated.get("language", "python"), stated.get("version")
        if self.swarm is not None:
            self.swarm.runner_for(m)        # the server's runner list, by digest, instead of the runtimes it has installed
        else:
            self.runtime_installed(language, wants)
        if self.has_server(m) and ENTRY_POINTS[language] not in m["files"]:
            raise Refused("runtime", "a %s package's server starts at %s, and this one has none" % (language, ENTRY_POINTS[language]))
        ceiling = self.limits_here()
        for name, words in (("memory_mb", "MB of memory"), ("tasks", "tasks")):
            if name in stated and stated[name] > ceiling[name]:
                raise Refused("runtime", "this package asks for %d %s, and this server allows %d" % (stated[name], words, ceiling[name]))

    def runtime_installed(self, language, wants):
        """Under the service driver: the runtimes host.json says this server has installed."""
        here = self.conf.get("runtimes") or {}
        if here and language not in here:
            raise Refused("runtime", "this package runs on %s, and this server runs %s" % (language, ", ".join(
                "%s %s" % (k, (v or {}).get("version", "")) for k, v in sorted(here.items()))))
        if not here and (language != "python" or wants):
            raise Refused("runtime", "this package asks for %s %s, and this server states no runtimes, so it cannot confirm one" % (
                language, wants or ""))
        have = (here.get(language) or {}).get("version")
        if wants and (not have or not self.supports(wants, have)):
            raise Refused("runtime", "this package needs %s %s, and this server has %s %s" % (language, wants, language, have or "no version it can name"))

    # -------------------------------------------------------------------------------- applications
    @staticmethod
    def account(app):
        """The account an application runs as: one for all its versions, so what one version writes the next can read, and
        one for each application. It outlives a removal, as the data folder does. The root step that makes it
        (oap/deploy/oap-app-step.py, account_of) names it the same way."""
        name = "oap-app-" + app
        if len(name) <= ACCOUNT_LIMIT:
            return name
        return "oap-app-%s-%s" % (app[:ACCOUNT_LIMIT - 17].rstrip("-"), hashlib.sha256(app.encode()).hexdigest()[:8])

    def public_base(self, app=None):
        """The platform's public address: public_base in host.json, or the API's address without its /api/v2. For the
        application the stack serves on its own site, the platform on that site (stack_site)."""
        site = self.stack_site()
        if app is not None and site and site[0] == app:
            return site[1] + SITE_PLATFORM_PATH
        said = self.conf.get("public_base") or self.conf["api_base"]
        return said[:-len("/api/v2")] if said.endswith("/api/v2") else said.rstrip("/")

    @staticmethod
    def stack_site():
        """(application, https://site) where the stack names the application its front serves on its own site, else None
        (SITE_APP_ENV, SITE_ADDRESS_ENV). One set without the other, or either malformed, is refused: falling back would
        give the application another site, which it refuses to start on."""
        app = (os.environ.get(SITE_APP_ENV) or "").strip()
        address = (os.environ.get(SITE_ADDRESS_ENV) or "").strip()
        if not app and not address:
            return None
        got = urllib.parse.urlsplit(address)
        if (not app or not pkg.NAME.match(app) or got.scheme != "https" or not got.hostname or got.path not in ("", "/")
                or got.query or got.fragment or got.username or got.password):
            raise Refused("settings", "the stack names its own site as %s=%r and %s=%r; both are needed, an application's "
                                      "name and https://<host> with no path" % (SITE_APP_ENV, app, SITE_ADDRESS_ENV, address))
        return app, "https://" + got.netloc.lower()

    @staticmethod
    def installation_id():
        """The installation ID from the setup record named by SETUP_RECORD_ENV, or None where none is named (D.4032)."""
        path = (os.environ.get(SETUP_RECORD_ENV) or "").strip()
        if not path:
            return None
        try:
            with open(path, encoding="utf-8") as fh:
                record = json.load(fh)
        except (OSError, ValueError):
            raise Refused("settings", "the setup record named by %s can't be read" % SETUP_RECORD_ENV)
        got = record.get("installation") if isinstance(record, dict) else None
        if not isinstance(got, str) or not INSTALLATION_ID.match(got.strip()):
            raise Refused("settings", "the setup record named by %s gives no usable installation ID" % SETUP_RECORD_ENV)
        return got.strip()

    def address_of(self, app):
        """https:// and the host this application answers at, worked out from the server's web settings as the web step
        works it out, or None where there are none. Never from the record or the manifest. The application the stack
        serves on its own site answers there (stack_site)."""
        site = self.stack_site()
        if site and site[0] == app:
            return site[1]
        web = self.web_settings()
        named = web.get("own_host_application") or {}
        if named.get("app") == app and web.get("platform_host"):
            return "https://" + web["platform_host"]
        site = (web.get("sites") or {}).get(app)
        if isinstance(site, dict) and site.get("host"):
            return "https://" + site["host"]
        if web.get("apps_domain"):
            return "https://%s%s.%s" % (web.get("host_prefix", ""), app, web["apps_domain"])
        return None

    def backup_file(self, app, version):
        """Where the backup of an application's data folder taken while this version ran is named."""
        return self.path("var/lib/oap-host/app-backups/%s--%s.tar.gz" % (app, version))

    def back_up(self, job, app, old, new):
        """The data folder as the running version left it, once per update, before the new version can touch it."""
        if job.get("backed_up"):
            return
        # The backup folder is root's: the step makes it and refuses one this account made (oap-app-step.py backups()).
        quiesced = (self.state["apps"].get(app) or {}).get("backup") == "quiesced"
        paused = quiesced and self.ask_app(app, old, "/oap/quiesce")
        stopped = quiesced and not paused and self.service("stop", self.unit(app, old))
        try:
            ok = self.run("data_backup", app, self.backup_file(app, old)).returncode == 0
        finally:
            if paused:
                self.ask_app(app, old, "/oap/resume")
            if stopped:
                self.service("start", self.unit(app, old))
        if not ok:
            raise Failed("data_backup", "the application's data folder could not be backed up, so the update stopped and %s keeps serving" % old)
        self.state["backups"].setdefault(app, {})[old] = {"file": self.backup_file(app, old), "before": new, "at": units_mod.now()}
        job["backed_up"] = True
        self.save()

    def ask_app(self, app, version, path):
        """A POST to the running version's own port (/oap/quiesce, then /oap/resume), within 30 seconds. Whether it
        answered 200. The application's address is never used: this is the Host on the loopback."""
        port = self.state["ports"].get(self.instance(app, version))
        if not port:
            return False
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), method="POST", data=b"{}", headers={"Content-Type": "application/json"})
        try:
            with self.opener.open(req, timeout=QUIESCE_SECONDS) as r:
                return r.status == 200
        except (OSError, ValueError, urllib.error.HTTPError):
            return False

    @staticmethod
    def instance(app, version):
        return "%s--%s" % (app, version)

    def unit(self, app, version):
        name = self.instance(app, version)
        return "%s@%s.service" % (TEMPLATES.get(self.state["runtimes"].get(name), TEMPLATES["python"]), name)

    def route_file(self, app):
        return self.path("etc/oap-host/routes/%s.json" % app)

    def code_dir(self, app, version):
        return self.path("opt/lablynx/apps/%s/%s" % (app, version))

    def port(self, name):
        ports = self.state["ports"]
        if name not in ports and self.swarm is not None and self.swarm.v1:
            # Under /v1 the application has one service, changed in place, and the front's route names it with this port.
            # A new port per version had the new task listen where the route did not point until the Host moved it after
            # the health wait: 38 s of 502 on every in-place update (seen in a test run). So every version of an
            # application keeps the port its running version has.
            app = name.rpartition("--")[0]
            current = self.swarm.mine.get("current", {}).get(app)
            same = ports.get(self.instance(app, current)) if current else None
            if same is None:
                same = min((p for n, p in ports.items() if n.rpartition("--")[0] == app), default=None)
            if same is not None:
                ports[name] = same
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
        if not key or not have or entry.get("action") == "remove" or have.get("restore_failed") or self.files.failed(app):
            return          # a held application is not restarted for its key: it takes it once released or reinstalled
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
        except Away:
            return              # the provisioning service is away: the key is taken on a later pass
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
        if self.has_command("app_account") and self.run("app_account", self.unit(app, version)).returncode != 0:
            return False            # an instance from before the one account is given it first, or the restart would not start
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

    def cookie_prefix_reason(self, app):
        """Why this application is told to read only __Host-oap_session, or None.
        Wherever the Platform names its session cookie __Host-oap_session, a plain oap_session can only have been planted
        by a neighboring host under the parent domain, so it must never be read as a session: on a stack's own site (the
        Platform refuses to start with OAP_SITE_* and no prefix), and on any server whose web settings have shared_site or
        own_host_application (the Platform refuses to start with either and no prefix). Elsewhere, nothing is said and the
        application reads either name as before."""
        site = self.stack_site()
        if site and site[0] == app:
            return "stack_site"
        web = self.web_settings()
        for name in PREFIX_WEB_SETTINGS:
            if web.get(name):
                return name
        return None

    def place(self, entry, app, version, path, m):
        """The application on disk, with what its one service needs: the template names a folder and an
        env file by the instance, and those are all that differ between two applications."""
        pkg.unpack(path, m, self.code_dir(app, version))
        data = self.path("var/lib/oap-apps/" + app)
        if self.swarm is not None:
            self.swarm.choose(app, version, m)      # the data folder is the application's own volume, which the provisioning service makes
        elif not os.path.isdir(data):
            # 6.2 review P62-08: the Host's own, 0700, never world-writable; the root account step gives it to the application's
            # one account (deploy/oap-app-step.py own_all, which sets 0700 again for that account)
            os.makedirs(data, mode=0o700)
            os.chmod(data, 0o700)
        key = self.key_text(entry)
        self.write_secret(self.path("etc/oap-apps/%s/app.env" % app), key)
        name = self.instance(app, version)
        self.state["runtimes"][name] = (m.get("runtime") or {}).get("language", "python")
        extra = {"OAP_APP": app, "OAP_APP_VERSION": version, "OAP_APP_PORT": self.port(name), "OAP_APP_HEALTH": m.get("health") or "/healthz",
                 "OAP_API_BASE": self.conf.get("app_api_base") or self.conf["api_base"], "OAP_PUBLIC_BASE": self.public_base(app)}
        address = self.address_of(app)
        if address:
            extra["OAP_APP_ADDRESS"] = address
        if self.cookie_prefix_reason(app):
            extra[SITE_COOKIE_ENV] = "1"
        installation = self.installation_id()
        if installation:
            extra[INSTALLATION_ID_ENV] = installation
        relay_url = self.relay_url(app) if self.asks_outside(m) else None
        if relay_url:
            extra["OAP_RELAY_URL"] = relay_url
        self.write_secret(self.path("etc/oap-apps/%s.env" % name), key + "".join("%s=%s\n" % kv for kv in extra.items()))
        if self.swarm is None:          # what the service template binds; a Swarm service mounts its code and volume instead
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
        self.state["runtimes"].pop(name, None)
        if self.swarm is not None:
            self.swarm.forget(app, version)

    @staticmethod
    def has_server(m):
        return any(n.startswith("server/") for n in m["files"])

    def start_and_check(self, proc, app, version, m, path=None, sha=None):
        """The two steps that decide whether a version may be opened. A browser-only package has no service."""
        self.enter(proc, "start")
        try:
            self.files.before_start(app, version, sha, path)
        except Refused as e:
            self.leave_failed(app, version, m)
            raise Failed(e.step, e.reason)
        stated = m.get("runtime") or {}
        if self.has_server(m) and self.has_command("app_account") and self.run("app_account", self.unit(app, version)).returncode != 0:
            self.leave_failed(app, version, m)
            raise Failed("start", "the application's account could not be made ready, so it was not started")
        if self.has_server(m) and ("memory_mb" in stated or "tasks" in stated):
            limits = dict(TEMPLATE_LIMITS, **{k: stated[k] for k in TEMPLATE_LIMITS if k in stated})
            if self.run("app_limits", self.unit(app, version), str(limits["memory_mb"]), str(limits["tasks"])).returncode != 0:
                self.leave_failed(app, version, m)
                raise Failed("start", "the application's memory and task limits could not be set, so it was not started")
        if self.has_server(m) and not self.service("start", self.unit(app, version)):
            why = self.because()
            self.leave_failed(app, version, m)
            raise Failed("start", "the new version would not start" + why)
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
        swarm = getattr(self, "swarm", None)     # a test may stand a plain object in for the Host here
        if swarm is not None and not swarm.address_ready(app, opened=job["old_route"] is not None):
            self.leave_failed(app, version, m)
            raise Failed("open", "the application's address is not ready (%s), so it was not opened"
                         % (getattr(swarm, "why_not", None) or "its record does not resolve yet"))
        route = {"app": app, "version": version, "unit": self.unit(app, version), "path": "/",
                 "port": self.state["ports"].get(self.instance(app, version)) if self.has_server(m) else None,
                 "folder": "opt/lablynx/apps/%s/%s/browser" % (app, version) if any(n.startswith("browser/") for n in m["files"]) else None}
        route.update({k: v for k, v in (m.get("route") or {}).items() if k in ROUTE_KEYS})     # the web step checks each again
        if swarm is not None and route["port"] is not None:    # the front reaches the service on the application's network
            service = (prov.v1_service_of(app) if getattr(swarm, "v1", False)       # /v1: one service, changed in place
                       else prov.service_name(swarm.server, self.instance(app, version)))
            route["upstream"] = "%s:%d" % (service, route["port"])
        self.put_route(path, json.dumps(route))
        answer = self.run("web_reload")
        if answer.returncode != 0:
            # The front's own reason goes into the report: without it a refusal on a server nobody can log in to says
            # nothing about why (task 776, lablynxone-test, 2026-11-07).
            why = " ".join(str(answer.stderr or answer.stdout or "").split())[:300]
            if job["old_route"] is None:
                os.unlink(path)
            else:
                self.put_route(path, job["old_route"])
            self.run("web_reload")
            self.leave_failed(app, version, m)
            raise Failed("open", "the web server refused the new route" + (": " + why if why else ""))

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
        m = None
        try:
            if proc == "update" and (self.state["apps"].get(app) or {}).get("restore_failed"):
                raise Refused("held", "%s It takes no update until it is released." % self.units.held_text(app))
            self.enter(proc, "fetch")
            path = self.fetch(entry)
            self.leave(proc, "fetch")
            if entry.get("sent"):       # a version LabLynx sent (#111 R74 (6)): the store must still list it for this installation
                store_mod.confirm_sent(self, app, version, opener=self.store_opener)
            self.enter(proc, "seal")
            m = self.verify(path)
            self.well_formed(m)
            if (m.get("name"), m.get("version")) != (app, version):
                raise Refused("seal", "the record names another package")
            if m.get("kind") != "application":
                raise Refused("seal", "this is not an application package")
            self.sealed.check_package(app, version, lambda: pkg.read_archive(path)[0])   # #111 R67 (1) (d), D.4152
            self.not_older(app, version, sha)
            self.leave(proc, "seal")
            self.enter(proc, "permissions")
            self.driver_ready()
            self.permissions(entry, m)
            self.supported_here(m, entry)
            self.runtime_here(m)
            self.units.kinds_here(m)
            self.leave(proc, "permissions")
            self.enter(proc, "unpack")
            self.place(entry, app, version, path, m)
            self.leave(proc, "unpack")
            stops_old = proc == "update" and old and old != version and m.get("data_change") == STOPS_OLD
            if stops_old:           # a change that cannot run beside the old version: users wait, and the two never share the folder
                self.enter(proc, "stop_old")
                if not self.service("stop", self.unit(app, old)) and self.swarm is not None:
                    raise Away("the old version is not stopped yet, so the update waits")
                self.leave(proc, "stop_old")
            if proc == "update" and old and old != version:
                self.enter(proc, "data_backup")
                try:
                    self.back_up(job, app, old, version)
                    self.units.stop_and_back_up(job, app, old)
                except (Failed, units_mod.UnitFailed):
                    self.leave_failed(app, version, m)
                    if stops_old:
                        self.service("start", self.unit(app, old))
                    self.units.start_again(app, old, job.get("units_were") or [])
                    raise
                self.leave(proc, "data_backup")
            try:
                self.start_and_check(proc, app, version, m, path, sha)
                started = self.units.start_on_new(job, app, old, version, m) if proc == "update" and old and old != version else []
            except (Failed, units_mod.UnitFailed) as e:
                if self.has_server(m) and self.state["ports"].get(self.instance(app, version)):
                    self.leave_failed(app, version, m)       # started and healthy, and a unit would not start on it
                held = False
                if stops_old:       # the data and the old version back, as they were; never the old version on a folder not put back
                    if self.run("data_restore", app, self.backup_file(app, old)).returncode != 0:
                        self.units.hold(app, None, self.backup_file(app, old), "its data %s could not be put back from its backup after "
                                        "the update to %s failed" % (self.units.word(), version), report=False)
                        held = True
                    else:
                        self.service("start", self.unit(app, old))
                self.units.start_again(app, old, job.get("units_were") or [])
                if held:
                    raise Failed("data_restore", "%s, so the update stopped. %s" % (e.reason, self.units.held_text(app)))
                if proc == "update" and old and old != version and self.swarm is not None and self.swarm.v1:
                    # Under /v1 no backup was taken, so going back to the old version restores no data; the
                    # report says so (it once said only that the new version did not become healthy).
                    e.reason = "%s; %s runs again and its data is not restored (%s)" % (e.reason, old, NO_BACKUP_V1)
                raise
            self.enter(proc, "open")
            self.open_route(job, app, version, m)
            self.state["apps"][app] = self.app_state(version, sha, m)
            self.raise_mark(app, version)
            self.save()
            self.leave(proc, "open")
            self.units.after_update(app, version, started)
            if proc == "update":
                self.enter(proc, "stop_old")
                self.stop_old(app, old, version)
                self.leave(proc, "stop_old")
            self.enter(proc, "report")
            self.state["settled"][app] = self.fingerprint(entry)
            self.report(app=app, version=version, sha256=sha, action=proc, result="ok", step="open", reason=self.runner_note(app, version), left_behind=[])
            self.state["job"] = None
            self.save()
            self.leave(proc, "report")
        except Refused as e:
            self.forget_package(entry)
            self.settle(entry, proc, "failed" if isinstance(e, (Failed, units_mod.UnitFailed)) else "refused", e)
        except Away as e:
            self.waits(job, entry, m, e)        # the API is away: the job waits, but not for ever once its service was asked for
        except prov.Refused as e:               # the provisioning service's refusal, outside a step that answers it itself
            step = self.at or "start"
            if m is not None and step in STARTED_STEPS:
                self.leave_failed(app, version, m)
            self.forget_package(entry)
            self.settle(entry, proc, "failed", Failed(step, "the provisioning service refused it: %s" % e))
        except OSError as e:
            self.settle(entry, proc, "failed", Failed("unpack", "the server could not write the application: %s" % e.strerror))

    def waits(self, job, entry, m, e):
        """An install or update that cannot reach the API or the provisioning service waits for the next pass. Before its
        service is asked for, nothing is half-made and it waits as long as it must. From the start step on it waits at
        most job_wait_seconds, counted from the first wait and kept across passes; then the new version is taken down and
        the failure reported, so a request is never left with no report (task 776)."""
        proc, app, version, step = job["procedure"], entry["app"], entry["version"], self.at
        print("%s of %s %s waits at step %s: %s" % (proc, app, version, step, e), file=sys.stderr)
        if step not in STARTED_STEPS:
            return
        now = time.time()
        since = job.setdefault("away_since", now)
        self.save()
        limit = float(self.conf.get("job_wait_seconds", JOB_WAIT))
        if now - since < limit:
            return
        if m is not None:
            self.leave_failed(app, version, m)      # its stop and removal wait in turn while the service is away
        self.forget_package(entry)
        self.settle(entry, proc, "failed", Failed(step, "the provisioning service did not answer for %d seconds, so the new "
                                                       "version was taken down: %s" % (limit, e)))

    def app_state(self, version, sha, m, requires=None):
        """What the Host keeps of a running version, by its own reading of the sealed manifest. A version newly in place was
        unpacked from its sealed package and checked before it started, so an older version's failed files check is over."""
        self.state.get("files", {}).pop(m.get("name"), None)
        return {"version": version, "sha256": sha, "requires": m.get("requires", {}) if requires is None else requires,
                "outside": self.outside_of(m), "unit_kinds": pkg.unit_kinds(m), "backup": m.get("backup")}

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
        return self.has_command("web_status") and self.run("web_status").stdout.strip() == str(WEB_CLOSED)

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
        units_left = self.units.removed_with(app)
        shutil.rmtree(self.path("opt/lablynx/apps/" + app), ignore_errors=True)
        shutil.rmtree(self.path("etc/oap-apps/" + app), ignore_errors=True)     # its key died with the removal
        if have:
            self.discard(app, have["version"])
        for name in sorted({n for n in list(self.state["ports"]) + list(self.state["runtimes"]) if n.rpartition("--")[0] == app}):
            self.discard(app, name.rpartition("--")[2])     # a version that never finished installing leaves these too
        if self.swarm is not None:
            self.swarm.remove_app(app)      # whatever the driver holds, even with no finished install on the Host's record
        self.leave(proc, "clear")
        self.enter(proc, "report")
        self.state["apps"].pop(app, None)
        self.state.get("files", {}).pop(app, None)
        kept = "var/lib/oap-apps/" + app
        left = self.swarm.removed(app) if self.swarm is not None else [kept] if os.path.isdir(self.path(kept)) else []
        left = left + units_left
        self.state["settled"][app] = self.fingerprint(entry)
        self.report(app=app, version=have["version"] if have else entry.get("version"), sha256=have["sha256"] if have else entry.get("sha256"),
                    action=proc, result="ok", step="clear", reason="", left_behind=left)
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
        if have.get("restore_failed"):
            raise Refused("held", "%s No rollback until it is released." % self.units.held_text(app))
        if parts(version) >= parts(have["version"]):
            raise Refused("version", "version %s is not older than %s, which is running" % (version, have["version"]))
        with open(path, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        kept = (self.state["backups"].get(app) or {}).get(version)
        if kept:
            lose = ("Everything %s wrote to its data folder since %s last ran is lost: the folder goes back to the backup taken "
                    "while %s was running, before the update to %s." % (app, version, version, kept.get("before")))
        else:
            lose = "No backup of the data folder was taken while %s was running, so the folder stays as %s leaves it." % (version, have["version"])
        view = {"app": app, "from_version": have["version"], "to_version": version, "would_lose": lose}
        folders = self.units.rollback_lines(app, version)
        if folders:
            view["would_lose_folders"] = dict({"var/lib/oap-apps/" + app: lose}, **folders)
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
            self.enter(proc, "stop_old")        # nothing runs on the folder while it is put back
            self.service("stop", self.unit(app, old))
            were = self.units.stop_for_rollback(job, app)
            self.leave(proc, "stop_old")
            self.enter(proc, "data_restore")
            kept = (self.state["backups"].get(app) or {}).get(version)
            if kept and not job.get("restored"):
                if self.run("data_restore", app, kept["file"]).returncode != 0:
                    self.units.hold(app, None, kept["file"], "its data %s could not be put back from the backup taken while %s ran, in "
                                    "the rollback from %s" % (self.units.word(), version, old), report=False)
                    raise Failed("data_restore", "the data %s could not be put back, so the rollback stopped and %s was not started "
                                                 "again. %s" % (self.units.word(), old, self.units.held_text(app)))
                job["restored"] = True
                self.save()
            try:
                self.units.restore_for_rollback(job, app, version)
            except units_mod.UnitFailed as e:
                self.service("start", self.unit(app, old))
                self.units.start_again(app, old, were)
                raise Failed(e.step, "%s, so %s was started again" % (e.reason, old))
            self.leave(proc, "data_restore")
            try:
                self.start_and_check(proc, app, version, m, path, job.get("sha256"))
            except Failed as e:
                self.service("start", self.unit(app, old))
                self.units.start_again(app, old, were)
                raise Failed(e.step, "%s, so %s was started again%s" % (
                    e.reason, old, ", on the data folder as the backup left it" if job.get("restored") else ""))
            self.enter(proc, "open")
            self.open_route(job, app, version, m)
            self.state["apps"][app] = self.app_state(version, job["sha256"], m, job["requires"])
            if app in self.state["seen"]:
                self.state["settled"][app] = self.state["seen"][app]     # the record may still name what was left
            self.save()
            self.leave(proc, "open")
            self.discard(app, old)
            self.units.start_again(app, version, were, pkg.unit_kinds(m))
            self.units.after_update(app, version, [n for n in were if (self.units.mine(app).get(n) or {}).get("running")])
            self.enter(proc, "report")
            self.report(app=app, version=version, sha256=job["sha256"], action="rollback", result="ok", step="open", reason=self.runner_note(app, version), left_behind=[],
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
        except Away as e:
            print("the rollback waits, and the next pass carries on: %s" % e)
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
        if self.swarm is not None:
            self.settle(entry, proc, "refused", Refused("driver", "under the Swarm driver the platform is updated by moving the stack's "
                                                                  "services to a release's image digests, which is not built "
                                                                  "in this Host yet"))
            return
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
        if self.swarm is not None:
            raise Refused("driver", "under the Swarm driver the Host is updated by moving its service to a release's image digest, "
                          "which is not built in this Host yet")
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
        """One row of the record, then its units, then the relay's list as that row leaves it."""
        self.consider_row(entry)
        self.units.pass_(entry)
        self.relay_pass(entry)

    # ------------------------------------------------------------------------------ the relay's list
    @staticmethod
    def asks_outside(m):
        return bool(m.get("outside") or m.get("outside_purposes"))

    @staticmethod
    def outside_of(m):
        """What a sealed manifest asked of the outside, kept with the running version: the Host's own reading, never the record's."""
        if pkg.outside_problems(m):
            return {"outside": [], "outside_purposes": []}
        return {"outside": [{"address": e["address"], "for": e.get("for") or []} for e in m.get("outside") or []],
                "outside_purposes": [{"purpose": e["purpose"], "for": e.get("for") or []} for e in m.get("outside_purposes") or []]}

    def relay_file(self):
        return self.path(self.conf.get("relay_list") or RELAY_LIST)

    def relay_secret(self):
        """The Host's own secret every relay token comes from, made once. Losing it changes every token, which the next pass
        writes again; nothing else depends on it."""
        path = self.path(RELAY_SECRET)
        try:
            with open(path, "rb") as fh:
                held = fh.read()
            if len(held) >= 32:
                return held
        except FileNotFoundError:
            pass
        held = os.urandom(32)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(held)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(path + ".tmp", path)
        return held

    def relay_token(self, caller):
        """A caller's token: an application, or one of its units as <app>--<unit>. The same for every version."""
        return hmac.new(self.relay_secret(), b"oap relay token\0" + caller.encode(), hashlib.sha256).hexdigest()

    def gateway_key(self, caller):
        """A unit's gateway key under the Swarm driver: its gateway signs each relay connection with it, and the relay checks
        the signature. Derived apart from every token, so neither one gives the other."""
        return hmac.new(self.relay_secret(), b"oap gateway key\0" + caller.encode(), hashlib.sha256).hexdigest()

    def unit_caller_entry(self, app, unit, account):
        """How the relay knows a unit beyond its token: its account under the service driver; under Swarm, its application's
        network, which its gateway is on, and its gateway's signature."""
        if self.swarm is not None:
            return {"source": self.swarm.caller_source(app), "gateway": self.gateway_key("%s--%s" % (app, unit))}
        return {"account": account}

    def relay_port(self):
        port = self.conf.get("relay_port")
        return port if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 else None

    def relay_url(self, app):
        """OAP_RELAY_URL: the relay on the loopback, with the application's name and token as its user and password."""
        port = self.relay_port()
        if not port:
            return None
        return "http://" + app + ":" + self.relay_token(app) + "@" + RELAY_HOST + ":" + str(port)

    @staticmethod
    def approved_rows(entry):
        """The rows of the record's approved_addresses, as data: what the record says, which the Host still judges."""
        out = []
        for r in entry.get("approved_addresses") or []:
            if isinstance(r, dict) and isinstance(r.get("address"), str):
                out.append({"address": r["address"], "purpose": r.get("purpose") if isinstance(r.get("purpose"), str) else None,
                            "unit": r.get("unit") if isinstance(r.get("unit"), str) and r.get("unit") else None,
                            "approved": isinstance(r.get("approval"), dict) and bool(r["approval"])})
        return out

    def judge_rows(self, app, asked, rows):
        """(addresses for the relay, refusals in words). An address the sealed manifest names, or one under a purpose it
        declares, and nothing else; on an installation marked validated, only with an approval on record."""
        named = {e["address"] for e in asked.get("outside") or []}
        purposes = {e["purpose"] for e in asked.get("outside_purposes") or []}
        validated = self.conf.get("validated") is not False
        kept, refused = {}, []
        for r in rows:
            address, purpose = r["address"], r["purpose"]
            if r["unit"]:
                continue        # a unit's row is the unit's own list (units.relay_callers)
            if purpose is None:
                why = None if address in named and pkg.named_address_ok(address) else \
                    "the record approves %s for %s, and the package it sealed does not name that address" % (address, app)
            else:
                why = None if purpose in purposes and pkg.installation_address_ok(address) else \
                    "the record approves %s for %s under the purpose %s, which the package it sealed does not declare, or the address is not one it may hold" % (
                        address, app, purpose)
            if why is None and validated and not r["approved"]:
                why = "this installation is validated and %s has no approval on record for %s" % (address, app)
            if why:
                refused.append(why)
            else:
                kept[address] = kept.get(address, False) or purpose is not None
        return [{"address": a, "private": p} for a, p in sorted(kept.items())], refused

    def relay_pass(self, entry):
        """What this row of the record says the relay's list holds for its application, then the list written."""
        app = entry.get("app") if isinstance(entry, dict) else None
        if not isinstance(app, str):
            return
        rows = self.state.setdefault("relay", {})
        if entry.get("action") == "remove" or app not in self.state["apps"]:
            rows.pop(app, None)
        elif "approved_addresses" in entry:
            rows[app] = self.approved_rows(entry)
        self.write_relay()

    def caller_entry(self, app):
        """How the relay knows this caller beyond its token: its account under the service driver, its network under Swarm."""
        if self.swarm is not None:
            source = self.swarm.caller_source(app)
            return {} if source is None else {"source": source}     # None: the token alone, for now
        return {"account": self.account(app)}

    def write_relay(self):
        """The relay's list, from the installed applications that asked for the outside, and each new refusal reported once.
        A server with no relay (no relay_port in host.json) gets no list. A list that cannot be written is said on the
        journal and stops nothing else: the relay then keeps the list it has, and the next pass tries again."""
        if self.relay_port() is None:
            return
        said = self.state.setdefault("relay_refused", {})
        apps = {}
        for app, have in sorted(self.state["apps"].items()):
            asked = have.get("outside") or {}
            if not (asked.get("outside") or asked.get("outside_purposes")):
                continue
            rows = (self.state.get("relay") or {}).get(app) or []
            addresses, refused = self.judge_rows(app, asked, rows)
            unit_callers, unit_refused = self.units.relay_callers(app, asked, rows, self.judge_rows)
            refused = refused + unit_refused
            apps[app] = dict({"token": self.relay_token(app), "addresses": addresses, "units": unit_callers}, **self.caller_entry(app))
            for why in sorted(set(refused) - set(said.get(app) or [])):
                self.report(app=app, version=have["version"], sha256=have["sha256"], action="update", result="refused", step="relay",
                            reason=why, left_behind=[])
            said[app] = sorted(set(refused))
        for app in [a for a in said if not said[a] or a not in apps]:
            said.pop(app)
        text = json.dumps({"apps": apps}, sort_keys=True, indent=1) + "\n"
        path = self.relay_file()
        try:
            with open(path, encoding="utf-8") as fh:
                same = fh.read() == text
        except OSError:
            same = False
        if not same:
            try:
                self.put_relay(path, text)
            except (OSError, KeyError) as e:
                print("the relay's list could not be written to %s: %s" % (path, e), file=sys.stderr)
        self.save()

    def put_relay(self, path, text):
        """The list beside its place, then renamed over it, so the relay never reads half a list."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        group = self.conf.get("relay_group")
        if group:               # the relay's account reads the list through this group; nobody else can
            import grp
            os.chown(path + ".tmp", -1, grp.getgrnam(group).gr_gid)
        os.chmod(path + ".tmp", 0o640)
        os.replace(path + ".tmp", path)

    def consider_row(self, entry):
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
        job = {"procedure": "update" if have else "install", "entry": self.stored(entry), "old": have["version"] if have else None}
        prior = self.state.get("job") or {}
        if prior.get("procedure") == job["procedure"] and self.fingerprint(prior.get("entry") or {}) == fp and "away_since" in prior:
            job["away_since"] = prior["away_since"]     # the same request, still waiting: its wait counts on
        self.state["job"] = job
        self.save()
        self.application(self.state["job"]["entry"])

    # ------------------------------------------------------------------------------ after a boot
    def services_here(self):
        """Every service the Host's record says should be running: (what, version, unit), each installed application with
        a server, then each of its units the record wants running. Removed and stopped units are not in it."""
        out = []
        for app, have in sorted(self.state["apps"].items()):
            if app == PLATFORM or not isinstance(have, dict) or not have.get("version") or self.files.failed(app):
                continue        # a version whose installed files fail the check is not started again
            if self.runs_a_service(app) and not have.get("restore_failed"):     # a held application stays stopped
                out.append((app, have["version"], self.unit(app, have["version"])))
            kinds = have.get("unit_kinds") or {}
            for name, u in sorted(((self.state.get("units") or {}).get(app) or {}).items()):
                kind = kinds.get(u.get("kind")) if isinstance(u, dict) else None
                if not kind or u.get("removed") or not u.get("running"):
                    continue
                out.append(("%s--%s" % (app, name), have["version"],
                            self.units.service_unit(app, have["version"], name, kind["runtime"]["language"])))
        return out

    def not_running(self):
        """What should be running and is not, as the service manager (or the provisioning service) says."""
        return [s for s in self.services_here() if self.run("service", "is-active", s[2]).returncode != 0]

    def revive(self):
        """Task 773: when the Host starts, after a boot or a restart of its own, every installed application and unit that
        should be running and is not is started again, checked for health and reported. Nothing is started for an
        application that is removed or a unit that is stopped. A unit also comes back on any later pass (keep_alive)."""
        if self.state.get("job"):
            return []
        done = []
        for what, version, unit in self.not_running():
            app, _, name = what.partition("--")
            started = self.service("start", unit)
            healthy = started and self.run("health", *((app, version, name) if name else (app, version))).returncode == 0
            reason = ("the service was not running when the Host started, so the Host started it again" if healthy else
                      "the service was not running when the Host started, and it %s" % ("did not become healthy" if started else "would not start"))
            if name:
                u = self.state["units"][app][name]
                u["running"] = healthy
                self.units.say(app, name, "running" if healthy else "failed", "ok" if healthy else "failed", reason)
            else:
                have = self.state["apps"][app]
                self.report(app=app, version=version, sha256=have.get("sha256"), action="update", result="ok" if healthy else "failed",
                            step="start", reason=reason, left_behind=[])
            self.save()
            done.append((what, healthy))
        return done

    def once(self, revive=False):
        wanted = None
        if self.swarm is not None:
            self.swarm.retry_waiting()
        try:
            with self.call("GET", "/oap/wanted" + self.long_poll()) as answer:
                wanted = json.loads(answer.read())
                said = getattr(answer, "headers", None)       # a platform from before the long-held read sends none
                self.state["wanted_stamp"] = (said.get("X-OAP-Wanted-Stamp") if said is not None else "") or ""
            self.keys = {e["app"]: e["app_key"] for e in wanted if isinstance(e, dict) and e.get("app_key")}
        except (Away, urllib.error.HTTPError, ValueError, TypeError) as e:
            self.state["wanted_stamp"] = ""         # the next read is a plain one, after the whole poll
            print("the record could not be read: %s" % e, file=sys.stderr)
        try:
            self.resume()
        except (KeyError, TypeError, AttributeError, ValueError, OSError) as e:
            print("the work in flight could not continue: %s" % e, file=sys.stderr)
        if revive and not self.state.get("job"):
            try:
                self.files.check_all("start")       # before anything is started again
            except (KeyError, TypeError, AttributeError, ValueError, OSError) as e:
                print("the installed files could not be checked when the Host started: %s" % e, file=sys.stderr)
        if revive:
            try:
                self.revive()
            except (KeyError, TypeError, AttributeError, ValueError, OSError) as e:
                print("the services could not be checked after the Host started: %s" % e, file=sys.stderr)
        job = self.state["job"]
        if not (job and job.get("stuck")):
            for entry in wanted or []:
                try:
                    self.consider(entry)
                except (KeyError, TypeError, AttributeError, ValueError, OSError) as e:
                    self.settle(entry if isinstance(entry, dict) else {}, "install", "failed", Failed("record", "a row of the record could not be read: %s" % e))
        if not self.state.get("job"):
            try:
                self.files.answer_asked()           # a site administrator's request on the record
                self.files.scheduled()              # and the schedule (host.json files_check_minutes)
            except (KeyError, TypeError, AttributeError, ValueError, OSError) as e:
                print("the installed files could not be checked: %s" % e, file=sys.stderr)
        try:
            self.sealed.report()                    # #111 R4, R67 (1) (c), R73 (4): the checked list, when it changes
        except (Away, KeyError, TypeError, AttributeError, ValueError, OSError) as e:
            print("the checked list of the sealed records could not be reported: %s" % e, file=sys.stderr)
        try:
            self.sealed.check_later()               # a later record handed in and approved: check, keep, report (D.4151)
        except (Away, KeyError, TypeError, AttributeError, ValueError, OSError) as e:
            print("the later sealed records could not be checked: %s" % e, file=sys.stderr)
        self.save()     # D.4889: the record's stamp and the sealed records' results are kept for the next pass, which
        #                 serve() builds from state.json; flush() saves only when a report is queued
        self.flush()
        if not (self.state["job"] and self.state["job"].get("stuck")):
            try:
                store_mod.serve(self, opener=self.store_opener)          # what an administrator asked of LabLynx's package store
            except (KeyError, TypeError, AttributeError, ValueError, OSError) as e:
                print("the requests to the package store could not be answered: %s" % e, file=sys.stderr)
            try:
                if self.store_configured():
                    store_mod.daily_read(self, opener=self.store_opener)     # #111 R74 (2): once a day, unasked
                store_mod.prune_sent(self)
            except (KeyError, TypeError, AttributeError, ValueError, OSError, urllib.error.HTTPError) as e:
                self.write_journal({"store": "daily", "result": "failed", "reason": str(e)})
        return 0

    def long_poll(self):
        """?wait=N&since=<stamp> once the Host has a stamp and nothing is in flight, so the record answers when it changes."""
        wait = self.conf.get("long_poll_seconds")
        stamp = self.state.get("wanted_stamp")
        if not isinstance(wait, int) or isinstance(wait, bool) or wait <= 0 or not stamp or self.state.get("job") or self.state["pending"]:
            return ""
        return "?wait=%d&since=%s" % (min(wait, LONG_POLL_MOST), urllib.parse.quote(stamp, safe=""))

    def status(self):
        s = self.state
        platform = dict(s["platform"], version=self.platform_current()) if self.platform_current() else {}
        out = {"job": s["job"], "apps": s["apps"], "platform": platform, "pending_reports": len(s["pending"]), "units": s.get("units") or {},
               "held": self.units.held(), "files": self.files.status(),
               "sealed_records": self.sealed.status()}
        if self.swarm is not None:
            out.update(driver="swarm", waiting=self.swarm.waiting())
        return out
