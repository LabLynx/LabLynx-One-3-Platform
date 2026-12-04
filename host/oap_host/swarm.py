# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Swarm driver: the second command table, for a client's server, beside the service driver's.

The Host has one installer. Approval, the seal check, versions, health checks, rollback and the audit log are written
once, in host.py. Only the step that starts, updates and stops an application differs, and the Host reaches that step
through the names in its commands table: service, app_account, app_limits, data_backup, data_restore and health. With
"driver": "swarm" in host.json those names are answered here, each by a request to the provisioning service
(provisioner.py), and never by a command on the server. web_reload and web_status stay commands on the server under
both drivers, because moving users from one version to another is a route change the Host makes itself: when the
provisioning service cannot be reached, a failed update still leaves the old version serving. Under this driver
web_reload is `python -m oap_host.front wait`, which waits for the web front's answer about the route files (front.py).

    service start|restart UNIT   make or change the version's service in the one allowed shape, with its key as a new
                                 secret when the key changed, then remove the version's older secrets; its env tells the
                                 runner's forwarder the relay service (provisioner.py, RELAY_ENV). Core's service
                                 (lablynx-one) alone also gets its write-lock secret, read-only (CORE_APP below)
    service stop UNIT            scale it to zero, keeping it, so a failed update can start it again
    app_account UNIT             make the application's own volume if it is missing; every version runs as one user
    app_limits UNIT MEMORY TASKS the service's memory and process limits; the CPU limit is the installation's
    data_backup APP FILE         back the volume up into the Host's backup store, under FILE's name
    data_restore APP FILE        put the volume back from that archive
    (a removal)                  once the application's services are gone, its network goes, with the front, the API and
                                 the relay taken off it (the service request names those three, provisioner.REACHED_BY)
    health APP VERSION           wait until the provisioning service reports the runner image's health check passing;
                                 under /v1: a task running with the service carrying the check of the application's own
                                 route, for the settle time with no task restarted (runs_version)

  and for units (units.py; provisioner.py, UNITS):

    unit_account UNIT_SERVICE    the unit's user id from swarm.unit_users (kept for every version and after removal),
                                 its own volume and its own internal network, each made if missing
    unit_limits UNIT_SERVICE M T the unit's memory and process limits, the kind's
    service start UNIT_SERVICE   its secret (derived from the master key in swarm.unit_master_key_file), its keys and its
                                 gateway key (which only its gateway receives, and signs its relay connections with) as
                                 Swarm secrets of its own, its service in UNIT_SERVICE's shape, then its gateway with the
                                 fixed list; older secrets go after. Its env tells the runner's forwarder its gateway's
                                 relay entry (provisioner.py, RELAY_ENV)
    service stop UNIT_SERVICE    its service and its gateway removed; its volume, network, user id and secrets stay
    unit_reach ...               nothing: under this driver a unit's reach is its network and its gateway
    unit_backup / unit_restore   back up or put back the unit's volume, as a one-off task of the provisioning service's
    unit_alive / health ... UNIT the provisioning service's report of the unit's health check
    (a unit removed)             its secrets and its network go once its service and gateway have; its volume is left behind

Starting, backing up and restoring wait while the provisioning service is away: the job stays in flight and the next
pass carries on. Stopping and removing are written down and retried on every pass (`python -m oap_host waiting` shows
them), so nothing the Host meant to stop is forgotten.

DECIDED ANSWERS. Four questions about the Swarm driver were open. Each is now decided as this build had taken it, and
each lives in one place:

  * Where the Host runs: inside the stack, as one of its services. Its settings reach it as read-only files from the
    server's provisioning (settings_problem), and the code it unpacks is on a volume each application mounts read-only
    at its own version's folder (the "code" mount in spec).
  * How the platform itself is updated: the Host sets read-only, asks the provisioning service for the stack
    backup service's backup of the database, then asks it to move the API, the worker, LabLynx OAP Admin and the Host
    to the release's image digests; a failed health check moves them back and restores that backup. Not built yet:
    under this driver a platform or Host update is refused with the reason (host.py, platform_update and
    self_update), so nothing half-works.
  * Where an application's CPU limit comes from: the installation's setting, swarm.cpus, one CPU unless it says
    otherwise (cpus).
  * Who backs up an application's volume: the provisioning service, through the same API, as a one-off task from
    the application's runner image, into the Host's backup store (data_backup). The Host never mounts an
    application's volume.
"""
import hashlib
import json
import os
import re
import subprocess
import time

from . import provisioner as prov
from .package import Refused, parts

COMMANDS = ("service", "app_account", "app_limits", "data_backup", "data_restore", "health",
            "unit_account", "unit_limits", "unit_reach", "unit_backup", "unit_restore", "unit_alive")
UNIT_TEMPLATES = ("oap-unit@", "oap-unit-node@")
PLATFORM_STEPS = ("read_only", "db_counts", "db_backup", "db_restore")
TEMPLATE_LIMITS = {"memory_mb": 512, "tasks": 128}
DEFAULT_CPUS = 1.0
DEFAULT_USER = "10001:10001"
HEALTH_WAIT = 120
HEALTH_SETTLE = 30      # /v1: how long the new version must keep showing as the one Swarm runs before it counts as healthy
# Swarm's update states while a change is not finished, or was undone because the new tasks failed (task 776, run 20)
UPDATE_NOT_DONE = ("updating", "paused", "rollback_started", "rollback_paused", "rollback_completed")
UNDONE = ("rollback_started", "rollback_paused", "rollback_completed")     # Swarm is undoing, or has undone, an update
# The health check every /v1 PUT carries (as lablynxone-api defines it): Swarm stops the old version only once the new
# one passes it, and undoes an update whose new version never does. Its timing, in lablynxone-api's names.
HEALTHCHECK_TIMING = {"interval_s": 10, "timeout_s": 5, "retries": 3, "start_period_s": 30}
# The command, by the runner's language, from a tool each runner image has (build/runner-python, build/runner-node): GET
# http://127.0.0.1:<OAP_APP_PORT><OAP_APP_HEALTH>, passing on 2xx, as the runner's own `health` does. Exec form, no shell,
# so no shell ever reads the health path.
HEALTH_PROBES = {
    "python": lambda url: ["CMD", "python3", "-c", "import sys, urllib.request as u; r = u.urlopen(%r, timeout=4); "
                                                   "sys.exit(0 if 200 <= r.status < 300 else 1)" % url],
    "node": lambda url: ["CMD", "node", "-e", "fetch(%s, {signal: AbortSignal.timeout(4000)})"
                                              ".then(r => process.exit(r.ok ? 0 : 1), () => process.exit(1))" % json.dumps(url)],
}
SHARED_WITH_FRONT = ("etc/oap-host/routes", "opt/lablynx/apps")     # mounted read-only by the front, which runs as nginx
DNS_WAIT = 1200     # past the zone's 900 s negative cache: a name made, removed and made again answers "no such name" that long
POLL = 2.0
# lablynxone-api's address contract since task 1025 (message 374): PUT .../dns answers routed: false and holds the front's
# route; GET .../dns puts the route on once Route53 reports the record INSYNC (or after 10 minutes anyway) and then answers
# routed: true. Only then does the front ask the certificate authority for the address's certificate, so the Host opens
# the address CERT_WAIT seconds after it is routed. A name whose last try failed is not asked for again within
# RETRY_AFTER seconds, because the certificate authority may still remember its "no such name" answer.
CERT_WAIT = 30
RETRY_AFTER = 900
KEY_TARGET = "oap_api_key"
# CORE'S WRITE-LOCK CREDENTIAL (#103 R93 (11), R115 (4); #111 R72 (1); John Jones, 2026-12-04). Under this driver the Host
# attaches it, as the service driver's LoadCredential does (deploy/oap-app-step.py, account_dropin): to the service of the
# application whose permanent ID is lablynx-one and to no other, as one existing Swarm secret, read-only (mode 0400, owned
# by the application's user), at /run/secrets/oap_write_lock, with OAP_WRITE_LOCK_CREDENTIAL_FILE naming that path. The
# secret is made on the server from the file `oap setup-write-lock-credential --to` wrote; the Host only names it, and
# never makes, reads, logs or removes it. Its name is swarm.core_write_lock_secret, by default <stack>_core_write_lock,
# where <stack> is swarm.stack (lablynxone when unset), as the stack names its other secrets (<stack>_unit_master_key).
CORE_APP = "lablynx-one"
WRITE_LOCK_TARGET = "oap_write_lock"
WRITE_LOCK_ENV = "OAP_WRITE_LOCK_CREDENTIAL_FILE"
WRITE_LOCK_MODE = 0o400
SECRET_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
BY_COMMIT = re.compile(r"^([a-z0-9][a-z0-9./_-]*)(?::([0-9a-f]{12}))?$")   # a runner by its repository, with or without its build's commit
COMMIT_TAG = re.compile(r"^[0-9a-f]{12}$")
CONTENT_TAG = re.compile(r"^ctx-[0-9a-f]{16}$")      # a runner's tag: a hash of its own files, so it is pushed only when they change
SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
TAG_ENV = "LABLYNXONE_TAG"      # the commit the stack's images were built from, set by the stack in the Host's environment
# Each runner's registry digest, recorded when lablynxone-build pushed it and baked into the Host's image at build time
# (task 789; build/host/runner-digests.json): {"images": {"<repository>": {"tag": "ctx-<16 hex>", "digest":
# "sha256:<64 hex>", "build": "<12-character commit>"}}}. The tag is the runner's content tag, unchanged across builds that
# did not change its files; "build" is the build whose Host this file was baked into. An entry from before content tags,
# {"tag": "<12-character commit>", "digest": ...}, is that build's. The repository's own copy records none, so a Host
# image the build program did not make sends no runner at all.
# The image puts the Host's code at <release>/server/oap_host/ and this file at <release>/runner-digests.json, so it is
# found from this module's own place. OAP_HOST_RUNNER_DIGESTS names another file. A checkout has none there, so a Host
# run from one sends no runner, as before.
RUNNER_DIGESTS = os.environ.get("OAP_HOST_RUNNER_DIGESTS") or os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "runner-digests.json"))
NO_UNITS_V1 = ("the provisioning service's /v1 API makes no units yet, so a package with units is refused under the Swarm "
               "driver, and nothing is asked of the provisioning service for it")
NO_BACKUP_V1 = ("no backup was taken: the provisioning service's /v1 API cannot back up an application's volume yet, so a rollback "
                "returns to the previous version without restoring data")


def done(out=""):
    return subprocess.CompletedProcess([], 0, out, "")


def failed(why):
    return subprocess.CompletedProcess([], 1, "", why)


def instance_of(unit):
    """A unit name, <template>@<app>--<version>.service, as (<app>--<version>, <app>, <version>)."""
    name = unit.removesuffix(".service").partition("@")[2]
    app, _, version = name.rpartition("--")
    return name, app, version


def is_unit_service(unit):
    return unit.startswith(UNIT_TEMPLATES)


def unit_instance_of(service):
    """A unit's service name, <template>@<app>--<version>--<unit>.service, as (<app>--<version>--<unit>, app, version, unit).
    Names have single hyphens only, so the two double hyphens are the separators."""
    name = service.removesuffix(".service").partition("@")[2]
    app, version, unit = name.split("--")
    return name, app, version, unit


def split_caller(caller):
    """<app>--<unit> as (app, unit)."""
    app, _, unit = caller.partition("--")
    return app, unit


def routed(said):
    """Whether lablynxone-api says the front's route for the address is on. An answer without "routed" comes from an API
    before task 1025, which routed the address when it made the record."""
    return said.get("routed", True) is not False


class Swarm:
    def __init__(self, host):
        self.host = host
        self.settings = host.conf.get("swarm") or {}
        self.mine = host.state.setdefault("swarm", {})
        for key in ("images", "limits", "secrets", "unit_users", "unit_secrets"):
            self.mine.setdefault(key, {})
        self.mine.setdefault("waiting", [])
        self.mine.setdefault("current", {})     # under /v1: the version each application's one service runs
        self.mine.setdefault("bodies", {})      # under /v1: a digest of the body that service was last made with
        self.mine.setdefault("replaced", {})    # under /v1: the version an update in progress replaced, to put back
        self.v1 = self.settings.get("api") == "v1"
        self.last_refusal = ""
        self.notices = self.mine.setdefault("notices", {})    # app: what the report must say about its last start
        self._client = None
        self.open_shared()

    def open_shared(self):
        """The two folders the front reads as its own user: the route files and the applications' code (its browser files).
        A volume keeps the mode it was first made with, so the Host, which owns them, opens them on every start; without
        this the front lists nothing and loads the empty set (task 776, lablynxone-test, 2026-11-07)."""
        for rel in SHARED_WITH_FRONT:
            try:
                os.chmod(self.host.path(rel), 0o755)
            except OSError:
                pass

    # --------------------------------------------------------------------------------- settings
    @property
    def server(self):
        return self.settings.get("server") or ""

    @property
    def client(self):
        if self._client is None:
            with open(self.host.path(self.settings["key_file"]), encoding="utf-8") as fh:
                credential = fh.read().strip()
            if self.v1:
                self._client = prov.ClientV1(self.settings["api_base"], credential)
            else:
                self._client = prov.Client(self.settings["api_base"], self.server, credential)
        return self._client

    def cpus(self):
        return float(self.settings.get("cpus") or DEFAULT_CPUS)

    # ------------------------------------------------------------- Core's write-lock credential
    def write_lock_secret(self):
        """The name of the Swarm secret that holds Core's write-lock credential. A name, never a value."""
        named = self.settings.get("core_write_lock_secret")
        if named:
            return str(named)
        return "%s_core_write_lock" % (self.settings.get("stack") or "lablynxone")

    def write_lock_ref(self, app):
        """The one extra secret Core's service gets, or None for every other application. The test is the permanent ID
        the Host installed the version under, exactly: the manifest's name, which the seal covers."""
        if app != CORE_APP:
            return None
        uid, _, gid = str(self.settings.get("app_user") or DEFAULT_USER).partition(":")
        return {"name": self.write_lock_secret(), "target": WRITE_LOCK_TARGET, "uid": uid, "gid": gid or uid,
                "mode": WRITE_LOCK_MODE}

    @staticmethod
    def write_lock_env(app, env, attached):
        """OAP_WRITE_LOCK_CREDENTIAL_FILE is set for Core when its secret is attached, and never for anything else, so no
        other application's environment can point at a credential it does not have."""
        env.pop(WRITE_LOCK_ENV, None)
        if attached and app == CORE_APP:
            env[WRITE_LOCK_ENV] = "/run/secrets/" + WRITE_LOCK_TARGET
        return env

    def missing_write_lock(self, refusal):
        """Whether the provisioning service refused Core's service because its write-lock secret does not exist. Swarm
        names a secret it cannot find, so the refusal names it."""
        return self.write_lock_secret() in str(refusal)

    def send_core_aware(self, app, build, send):
        """Send build(True); for Core, if the provisioning service says its write-lock secret is not on this server, say
        so in the report and send build(False): Core starts without a credential, cannot set the lock, and the site stays
        locked (#111 R72 (7)) until the secret is made and Core is started again. Returns the body that was sent."""
        body = build(True)
        try:
            send(body)
        except prov.Refused as e:
            if app != CORE_APP or not self.missing_write_lock(e):
                raise
            self.notices[app] = (
                "Core started WITHOUT its write-lock credential: the Swarm secret %s is not on this server, so the site "
                "stays locked. Make that secret from the file `oap setup-write-lock-credential --to` wrote, remove the "
                "file, then have the Host start Core again" % self.write_lock_secret())
            print("%s: %s" % (app, self.notices[app]))
            self.host.save()
            body = build(False)
            send(body)
            return body
        if self.notices.pop(app, None) is not None:
            self.host.save()
        return body

    def notice(self, app):
        return self.notices.get(app, "")

    def settings_problem(self):
        """What keeps this server from installing anything under the Swarm driver, or None. Its settings must reach the
        Host read-only from the server's provisioning, so that neither the Host's credential nor any API route can change
        the publisher file, the validated mark, the driver, the runner list, the limits or the web settings."""
        for key in ("server", "api_base", "key_file", "runners", "code_volume", "relay"):
            if not self.settings.get(key):
                return "the Swarm driver's settings name no %s" % key
        if not SECRET_NAME.match(self.write_lock_secret()):
            return "the Swarm driver's core_write_lock_secret (or stack) does not give a Swarm secret's name"
        named = [self.host.conf.get("publishers_file"), self.host.conf.get("web_settings"), "etc/oap-host/host.json"]
        for rel in [r for r in named if r]:
            if os.access(self.host.path(rel), os.W_OK):
                return "under the Swarm driver the server's settings reach the Host read-only, and %s can be written" % rel
        return None

    # ------------------------------------------------------------------------- the runner list
    @staticmethod
    def recorded_digests():
        """The runner digests baked into this Host's image, as {repository: (build, "sha256:...", tag)}; empty when the
        file is missing or unreadable. An entry without a build's 12-character commit, a commit or content tag and a sha256
        digest is left out."""
        try:
            with open(RUNNER_DIGESTS, encoding="utf-8") as fh:
                images = json.load(fh).get("images") or {}
        except (OSError, ValueError, AttributeError):
            return {}
        out = {}
        for repo, rec in images.items() if isinstance(images, dict) else ():
            if not isinstance(rec, dict):
                continue
            tag, build = str(rec.get("tag", "")), str(rec.get("build", rec.get("tag", "")))
            if (COMMIT_TAG.match(tag) or CONTENT_TAG.match(tag)) and COMMIT_TAG.match(build) and SHA256.match(str(rec.get("digest", ""))):
                out[str(repo)] = (build, rec["digest"], tag)
        return out

    @staticmethod
    def pin(image):
        """A runner image as the provisioning service is asked for it, as (name, None), or (None, why not). Always by
        registry digest, so the image that runs is exactly the one that was built. A name the runner list already gives as <repository>[:<tag>]@sha256:<64 hex> is sent
        unchanged. A repository named without a tag, or with its build's commit, is sent as
        <repository>:<runner tag>@sha256:<digest>: the build is the Host's LABLYNXONE_TAG where the list gives none, and
        the tag and digest are the ones lablynxone-build recorded for exactly that repository in exactly that build
        (RUNNER_DIGESTS). Never by a tag alone, and never by a moving tag."""
        image = str(image or "")
        if prov.DIGEST.match(image):
            return image, None
        m = BY_COMMIT.match(image)
        if not m:
            return None, "%r is named by neither its registry digest nor its build's commit" % image
        repo, tag = m.group(1), m.group(2) or os.environ.get(TAG_ENV, "")
        if not COMMIT_TAG.match(tag):
            return None, ("%s is named without a tag and the Host's %s is not a build's commit, so which build's image to "
                          "run is not known" % (repo, TAG_ENV))
        held = Swarm.recorded_digests().get(repo)
        if not held:
            return None, ("this Host's image records no registry digest for %s (%s), so it is not sent by its tag alone; "
                          "the Host image must come from a lablynxone-build build that pushed its runners"
                          % (repo, RUNNER_DIGESTS))
        if held[0] != tag:
            return None, "this Host's image records the digest of %s:%s, not of %s:%s, so it is not sent" % (repo, held[0], repo, tag)
        return "%s:%s@%s" % (repo, held[2], held[1]), None

    @staticmethod
    def named(image):
        """The name pin() gives, or None."""
        return Swarm.pin(image)[0]

    def units_problem(self):
        """Why no unit can run on this server, or None."""
        return NO_UNITS_V1 if self.v1 else None

    def runners(self):
        return [r for r in self.settings.get("runners") or [] if isinstance(r, dict) and not r.get("role")]   # the gateway is not a runner

    def runner_for(self, m):
        """The runner image of the manifest's language whose runtime version meets its range, the newest where more than one
        does. Refused, before anything changes, where none does, naming what was asked and what this server gives."""
        stated = m.get("runtime") or {}
        language, wants = stated.get("language", "python"), stated.get("version")
        listed = self.runners()
        offered = ", ".join("%s %s" % (r.get("language"), r.get("version")) for r in listed) or "nothing"
        same = [r for r in listed if r.get("language") == language]
        if not same:
            raise Refused("runtime", "this package runs on %s, and this server's runner images give %s" % (language, offered))
        fits = [r for r in same if not wants or self.host.supports(wants, str(r.get("version")))]
        if not fits:
            raise Refused("runtime", "this package needs %s %s, and this server's runner images give %s" % (language, wants, offered))
        pinned = [r for r in fits if self.named(r.get("image"))]
        if not pinned:
            raise Refused("runtime", "the runner image for %s has no registry digest, so nothing runs from it: %s"
                          % (language, "; ".join(self.pin(r.get("image"))[1] for r in fits)))
        best = max(pinned, key=lambda r: parts(str(r["version"])))
        return {"language": language, "version": str(best["version"]), "image": self.named(best["image"]),
                "code_path": best.get("code_path"), "data_path": best.get("data_path")}

    def choose(self, app, version, m):
        self.mine["images"][self.host.instance(app, version)] = self.runner_for(m)

    def image_of(self, app, version):
        return (self.mine["images"].get(self.host.instance(app, version)) or {}).get("image")

    # --------------------------------------------------------------------------- the table
    def handles(self, name):
        return name in COMMANDS or name in PLATFORM_STEPS

    def run(self, name, *args):
        """One command of the table, answered as a command would answer: an exit code and a reason. A provisioning
        service that is away raises prov.Away for the steps that must wait, and the job stays in flight."""
        self.last_refusal = ""
        if name in PLATFORM_STEPS:
            return failed("under the Swarm driver the platform's own steps are not the Host's yet")
        try:
            return getattr(self, "do_" + name)(*args)
        except prov.Refused as e:
            self.last_refusal = str(e)
            return failed(str(e))
        except (KeyError, ValueError, OSError) as e:
            return failed("the request could not be made: %s" % e)

    def do_service(self, verb, unit):
        if is_unit_service(unit):
            return self.unit_service(verb, unit)
        if self.v1:
            return self.service_v1(verb, unit)
        name, app, version = instance_of(unit)
        if verb in ("start", "restart"):
            return self.start(name, app, version)
        if verb == "stop":
            try:
                self.client.scale(app, name, 0)
            except prov.Away as e:
                self.wait_for({"do": "scale", "app": app, "instance": name, "replicas": 0})
                return failed("waiting: %s" % e)
            return done()
        if verb == "is-active":
            return done() if self.client.service_state(app, name) == "healthy" else failed("not healthy")
        return failed("the Swarm driver has no service verb %s" % verb)

    def do_app_account(self, unit):
        _name, app, _version = instance_of(unit)
        if self.v1:
            return done()       # the provisioning service makes the application's volume with its service
        self.client.make_volume(app)
        return done()

    def do_app_limits(self, unit, memory_mb, tasks):
        name, _app, _version = instance_of(unit)
        self.mine["limits"][name] = {"memory_mb": int(memory_mb), "tasks": int(tasks)}
        self.host.save()
        return done()

    def do_data_backup(self, app, path):
        if self.v1:
            print("%s: %s" % (app, NO_BACKUP_V1))
            return done(NO_BACKUP_V1)
        self.client.back_up(app, os.path.basename(path))
        return done()

    def do_data_restore(self, app, path):
        if self.v1:
            print("%s: data is not restored: the provisioning service's /v1 API cannot restore an application's volume yet" % app)
            return done()
        self.client.restore(app, os.path.basename(path))
        return done()

    def do_health(self, app, version, unit=None):
        name = self.host.instance(app, version)
        if unit:
            name = "%s--%s" % (name, unit)
        settle = 0.0
        last = {}
        if self.v1 and not unit:
            settle = float(self.settings.get("health_settle_seconds", HEALTH_SETTLE))
            if not self.health_checked(app, version):
                return failed("the version's service carries no health check of the application's own route, so nothing "
                              "would show the application answering, only its task running")

            def state():
                current = self.mine["current"].get(app) == version
                seen = self.client.view(app)
                if current and self.undone(seen, app, version):
                    return "undone"
                tasks = (((seen or {}).get("details") or {}).get("status") or {}).get("tasks") or {}
                total = tasks.get("total") if isinstance(tasks.get("total"), int) else None
                restarted = total is not None and last.get("total") is not None and total > last["total"]
                last.update(running=tasks.get("running"), total=total if total is not None else last.get("total"))
                if restarted:       # a task ended and Swarm started another: the settle time starts again
                    return ""
                return "healthy" if current and self.runs_version(seen, app, version) else ""
        else:
            state = (lambda: self.client.unit_state(app, unit, name)) if unit else (lambda: self.client.service_state(app, name))
        until = time.monotonic() + float(self.settings.get("health_wait_seconds", HEALTH_WAIT)) + settle
        since = None
        while True:
            try:
                said = state()
                if said == "healthy":
                    since = time.monotonic() if since is None else since
                    if time.monotonic() - since >= settle:
                        return done()
                elif said == "undone":      # Swarm put the old version back itself; nothing to wait for
                    return failed("the new version never passed its health check, so Swarm undid the update")
                else:
                    since = None
            except prov.Away:
                since = None    # the provisioning service is away: the version is not healthy until it says so
            if time.monotonic() >= until:
                seen = (" (last reading: %s of its tasks running, %s made)" % (last.get("running"), last.get("total"))
                        if last else "")
                return failed("the provisioning service did not report the new version healthy" + seen)
            time.sleep(float(self.settings.get("poll_seconds", POLL)))

    def runs_version(self, answer, app, version):
        """Whether /v1 shows Swarm running this version AND the application answering its own health route: at least one
        of its tasks running, its code mounted at this version's folder, the service carrying the health check the Host
        sent for this version, and no update in progress or undone.

        Why each. Under /v1 the one service is changed in place and the old task keeps running until the new one does, so
        "running" alone says nothing about the new version: in run 20 (task 776) sample-app 1.2.2, which exits at once, was
        reported healthy that way. The service's "state" is the service's, not a task's: lablynx-one 2.99.0 exited about
        every 10 s on lablynxone-test while /v1 said "running" and the Host reported it healthy, so the state is
        never read. The Host is not on the application's network and cannot ask its route itself; Swarm can, with the
        health check every PUT carries (healthcheck_v1), and Swarm counts a task running only once that check has passed.
        So a running task means the route answered only while the service carries that check, which is read here."""
        details = (answer or {}).get("details") or {}
        tasks = ((details.get("status") or {}).get("tasks") or {}).get("running")
        if isinstance(tasks, bool) or not isinstance(tasks, int) or tasks < 1:
            return False
        if not self.mounted(answer, app, version) or not self.checks_health(answer, app, version):
            return False
        return (details.get("status") or {}).get("update") not in UPDATE_NOT_DONE

    def health_checked(self, app, version):
        """The health check the Host sends with this version's PUT (healthcheck_v1), or None where it sends none."""
        try:
            return self.healthcheck_v1(app, version, self.env_of(app, version))
        except OSError:
            return None

    def checks_health(self, answer, app, version):
        """Whether /v1 shows the service carrying this version's health check: the command that asks the application's
        own health route on its own port, exactly as the Host sent it."""
        want = self.health_checked(app, version)
        check = ((answer or {}).get("details") or {}).get("healthcheck") or {}
        test = check.get("Test", check.get("test")) if isinstance(check, dict) else None
        return bool(want) and test == want["test"]

    def mounted(self, answer, app, version):
        """Whether /v1 shows this version's code folder mounted: what the service's spec runs, whatever Swarm's state."""
        details = (answer or {}).get("details") or {}
        runner = self.mine["images"].get(self.host.instance(app, version)) or {}
        want = "%s/%s/%s" % ((runner.get("code_path") or "").rstrip("/"), app, version)
        return any(isinstance(m, dict) and m.get("containerPath") == want for m in details.get("mounts") or [])

    def undone(self, answer, app, version):
        """Whether Swarm is undoing, or has undone, the update to this version: its rollback state with the spec no longer
        this version's. Swarm puts the previous spec back when it rolls back, so an earlier update's rollback state, still
        shown after this version's PUT, is not read as this one's: the spec is then this version's."""
        details = (answer or {}).get("details") or {}
        return (details.get("status") or {}).get("update") in UNDONE and not self.mounted(answer, app, version)

    def healthcheck_v1(self, app, version, env):
        """The health check sent with the version's PUT: the app's health route (the manifest's health, OAP_APP_HEALTH,
        /healthz by default) on its port, asked from inside its own container. None where the runner's language has no
        probe or the env names no port: the PUT then goes without one, as before."""
        runner = self.mine["images"].get(self.host.instance(app, version)) or {}
        probe = HEALTH_PROBES.get(runner.get("language"))
        port = str(env.get("OAP_APP_PORT") or "")
        if not probe or not port.isdigit():
            return None
        url = "http://127.0.0.1:%s%s" % (port, env.get("OAP_APP_HEALTH") or "/healthz")
        return dict({"test": probe(url)}, **HEALTHCHECK_TIMING)

    # --------------------------------------------------------------------- one version's service
    def env_of(self, app, version):
        with open(self.host.service_env(app, version), encoding="utf-8") as fh:
            pairs = [line.rstrip("\n").split("=", 1) for line in fh if "=" in line]
        return dict(pairs)

    def relay_env(self, env, target):
        """The runner's forwarder's two names (provisioner.py, RELAY_ENV): OAP_RELAY_LOCAL, the loopback address the service
        reaches the relay at under both drivers, and OAP_RELAY_TARGET, where the forwarder carries it and nowhere else. The
        runner starts its forwarder only when both are set, so both are set or neither: neither on a server with no relay.
        Where the env has OAP_RELAY_URL, OAP_RELAY_LOCAL is its address, so the two never disagree."""
        from urllib.parse import urlsplit
        env.pop(prov.RELAY_LOCAL, None)
        env.pop(prov.RELAY_TARGET, None)
        port = self.host.relay_port()
        if not port:
            return env
        local = "%s:%d" % (prov.RELAY_LOCAL_HOST, port)
        if env.get("OAP_RELAY_URL"):
            named = urlsplit(env["OAP_RELAY_URL"])
            local = "%s:%d" % (named.hostname, named.port)
        env[prov.RELAY_LOCAL], env[prov.RELAY_TARGET] = local, target
        return env

    def spec(self, app, version, secret, env, write_lock=True):
        """The one shape an application's version runs in. The provisioning service refuses any other. Core's alone also
        carries its write-lock secret (write_lock_ref), unless write_lock is False."""
        name = self.host.instance(app, version)
        runner = self.mine["images"].get(name)
        if not runner:
            raise Refused("start", "no runner image was chosen for %s" % name)
        limits = dict(TEMPLATE_LIMITS, **self.mine["limits"].get(name, {}))
        env = self.relay_env(dict(env), self.settings["relay"])     # the relay service, on the application's network
        lock = self.write_lock_ref(app) if write_lock else None
        env = self.write_lock_env(app, env, lock is not None)
        return {
            "app": app, "version": version, "image": runner["image"],
            "user": str(self.settings.get("app_user") or DEFAULT_USER),
            "read_only_root": True, "no_new_privileges": True, "cap_drop": ["ALL"], "cap_add": [], "ports": [],
            "networks": [prov.network_of(self.server, app)],
            "mounts": [{"kind": "code", "source": self.settings["code_volume"], "subpath": "%s/%s" % (app, version),
                        "target": runner.get("code_path"), "read_only": True},
                       {"kind": "data", "source": prov.volume_of(self.server, app), "target": runner.get("data_path"),
                        "read_only": False}],
            "secrets": [{"name": secret, "target": KEY_TARGET}] + ([lock] if lock else []),
            "env": env,
            "limits": {"memory_mb": limits["memory_mb"], "tasks": limits["tasks"], "cpus": self.cpus()},
            "health": {"path": env.get("OAP_APP_HEALTH") or "/healthz", "port": int(env["OAP_APP_PORT"])},
            "relay": self.settings["relay"],
            "reached_by": list(prov.REACHED_BY),
            "replicas": 1,
        }

    # ---------------------------------------------------------------------- under the /v1 API
    def body_v1(self, app, version, key, env, write_lock=True):
        """The only body the provisioning service's /v1 API takes (provisioner.py, APP_V1): the version's runner, its environment without
        the key, its memory and CPU limits and its key, which the service makes its one secret. Core's alone also names its
        write-lock secret in "secrets" (write_lock_ref), unless write_lock is False."""
        import base64
        name = self.host.instance(app, version)
        runner = self.mine["images"].get(name)
        if not runner:
            raise Refused("start", "no runner image was chosen for %s" % name)
        limits = dict(TEMPLATE_LIMITS, **self.mine["limits"].get(name, {}))
        env = self.relay_env(dict(env), self.settings["relay"])
        env.pop("OAP_API_KEY", None)
        env["OAP_RUNNER_CODE"] = "%s/%s/%s" % ((runner.get("code_path") or "").rstrip("/"), app, version)
        env["OAP_RUNNER_DATA"] = runner.get("data_path") or "/data"
        lock = self.write_lock_ref(app) if write_lock else None
        env = self.write_lock_env(app, env, lock is not None)
        body = {"version": version, "image": runner["image"], "env": env, "memory_mb": limits["memory_mb"],
                "cpus": self.cpus(), "replicas": 1, "api_key_base64": base64.b64encode(key.encode()).decode()}
        check = self.healthcheck_v1(app, version, env)
        if check:
            # Sent with every PUT, install or update: lablynxone-api applies it at the create too, so
            # no second PUT follows a create (the same body twice makes /v1 make the key's secret again, which fails).
            body["healthcheck"] = check
        if lock:
            body["secrets"] = [lock]
        return body

    def service_v1(self, verb, unit):
        """An application's one service under /v1, changed in place. Only the version it runs is stopped or removed: an
        older version's service no longer exists once the newer one replaced it."""
        name, app, version = instance_of(unit)
        if verb in ("start", "restart"):
            everything = self.env_of(app, version)
            key = everything.pop("OAP_API_KEY", "")
            if not key:
                return failed("the version has no key to run with")
            for step in [w for w in self.mine["waiting"] if w.get("app") == app and w.get("do") in ("v1_stop", "v1_remove")]:
                self.mine["waiting"].remove(step)     # a stop still waiting must not stop the version once it is started again
            if verb == "restart" and self.mine["current"].get(app) == version and app not in self.notices:
                # a Core that started without its write-lock secret is made again on a restart, so the secret is attached
                self.client.stop(app)
                self.client.start(app)
            else:
                body = self.body_v1(app, version, key, everything)
                digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
                # Task 776: a job that waited and resumes asks for its start again. The same body for the version already
                # running is not sent twice: /v1 makes the key's secret again for it, which it cannot, and answers as away.
                same = self.mine["current"].get(app) == version and self.mine["bodies"].get(app) == digest
                if not (same and self.client.state(app) == "running"):
                    body = self.send_core_aware(app, lambda lock: self.body_v1(app, version, key, everything, lock),
                                                lambda b: self.client.put_app(app, b))
                    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
                self.mine["bodies"][app] = digest
            was = self.mine["current"].get(app)
            if was and was != version:
                self.mine["replaced"][app] = was        # until the update settles, the version to put back
            self.mine["current"][app] = version
            self.host.save()
            return done()
        if verb == "stop":
            if self.mine["current"].get(app) != version:
                return done()       # replaced in place by a newer version: nothing of this one runs
            old = self.mine["replaced"].get(app)
            if old and old != version and os.path.exists(self.host.service_env(app, old)):
                return self.put_back(app, version, old)
            try:
                self.client.stop(app)
            except prov.Away as e:
                self.wait_for({"do": "v1_stop", "app": app, "version": version})
                return failed("waiting: %s" % e)
            return done()
        if verb == "is-active":
            ok = self.mine["current"].get(app) == version and self.client.state(app) == "running"
            return done() if ok else failed("not running")
        return failed("the Swarm driver has no service verb %s" % verb)

    def put_back(self, app, version, old):
        """A new version that failed is stopped by putting the version it replaced back on the one service, never by
        stopping that service: under /v1 they are the same service, so a stop would take the old version down too (task
        776, run 20's stand-in: a failed update stopped and removed sample-app)."""
        everything = self.env_of(app, old)
        key = everything.pop("OAP_API_KEY", "")
        body = self.body_v1(app, old, key, everything)
        try:
            seen = self.client.view(app)
        except prov.Away:
            seen = {}
        if self.undone(seen, app, version) and self.mounted(seen, app, old):
            # With the health check Swarm undoes the update itself and the old task never stopped. Putting the old
            # body again would only make /v1 make the old key's secret again; the Host records what Swarm already did.
            self.mine["bodies"][app] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
            self.mine["current"][app] = old
            self.mine["replaced"].pop(app, None)
            self.host.save()
            print("%s: %s did not take; Swarm undid the update itself and %s kept serving" % (app, version, old))
            return done()
        try:
            body = self.send_core_aware(app, lambda lock: self.body_v1(app, old, key, everything, lock),
                                        lambda b: self.client.put_app(app, b))
        except prov.Away as e:
            print("%s: %s could not be put back yet; Swarm runs it if it undid the update itself: %s" % (app, old, e))
            return failed("waiting: %s" % e)
        self.mine["bodies"][app] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        self.mine["current"][app] = old
        self.mine["replaced"].pop(app, None)
        self.host.save()
        print("%s: %s did not take, so %s was put back on its service" % (app, version, old))
        return done()

    def start(self, name, app, version):
        everything = self.env_of(app, version)
        key = everything.pop("OAP_API_KEY", "")
        if not key:
            return failed("the version has no key to run with")
        stale = [w for w in self.mine["waiting"] if w.get("do") == "scale" and w.get("instance") == name]
        for step in stale:             # a stop still waiting must not stop the version once it is started again
            self.mine["waiting"].remove(step)
        secret = prov.secret_of(name, key)
        held = self.mine["secrets"].setdefault(name, [])
        self.client.make_secret(app, secret, key)
        if secret not in held:
            held.append(secret)
            self.host.save()
        self.send_core_aware(app, lambda lock: self.spec(app, version, secret, everything, lock),
                             lambda s: self.client.put_service(app, name, s))
        for old in [s for s in held if s != secret]:
            self.remove_secret(app, name, old)
        return done()

    def remove_secret(self, app, name, secret):
        try:
            self.client.remove_secret(app, secret)
        except prov.Away:
            self.wait_for({"do": "remove_secret", "app": app, "instance": name, "secret": secret})
        held = self.mine["secrets"].get(name) or []
        if secret in held:
            held.remove(secret)
        self.host.save()

    def forget(self, app, version):
        """A version that will not serve again: its service and its secrets go, now or as soon as they can."""
        name = self.host.instance(app, version)
        if self.v1:
            if self.mine["replaced"].get(app) == version:
                self.mine["replaced"].pop(app, None)     # the update settled: the old version is gone for good
            if self.mine["current"].get(app) == version:
                try:
                    self.client.remove(app)
                except prov.Away:
                    self.wait_for({"do": "v1_remove", "app": app, "version": version})
                except prov.Refused as e:
                    print("%s: its service could not be removed: %s" % (name, e))
                self.mine["current"].pop(app, None)
                self.mine["bodies"].pop(app, None)
            self.mine["images"].pop(name, None)
            self.mine["limits"].pop(name, None)
            self.host.save()
            return
        try:
            self.client.remove_service(app, name)
        except prov.Away:
            self.wait_for({"do": "remove_service", "app": app, "instance": name})
        except prov.Refused as e:
            print("%s: its service could not be removed: %s" % (name, e))
        for secret in list(self.mine["secrets"].get(name) or []):
            self.remove_secret(app, name, secret)
        self.mine["secrets"].pop(name, None)
        self.mine["images"].pop(name, None)
        self.mine["limits"].pop(name, None)
        self.host.save()

    def remove_app(self, app):
        """A removal: whatever the driver holds for the application goes, whether or not the Host's own record shows a
        finished install (task 776: an install that never reported left its service running after the removal said ok).
        Every version the driver kept settings for is forgotten, and under /v1 the provisioning service itself is asked
        whether it holds the application's service, and that service is removed. One that cannot be asked waits."""
        held = set()
        for key in ("images", "limits", "secrets"):
            held |= {n.rpartition("--")[2] for n in self.mine[key] if n.rpartition("--")[0] == app}
        if self.mine["current"].get(app):
            held.add(self.mine["current"][app])
        for version in sorted(held):
            self.forget(app, version)
        if not self.v1:
            return
        try:
            if self.client.state(app) != "missing":
                self.client.remove(app)
        except prov.Away:
            self.wait_for({"do": "v1_remove", "app": app, "version": None})
        except prov.Refused as e:
            print("%s: its service could not be removed: %s" % (app, e))
        self.mine["current"].pop(app, None)
        self.mine["bodies"].pop(app, None)
        self.host.save()

    # ------------------------------------------------------------------------------------ units
    def gateway(self, app, unit):
        return prov.gateway_of(self.server, app, unit)

    def gateway_image(self):
        """LabLynx's gateway image, the runner list's entry whose role is gateway, by digest. Refused when there is none."""
        for r in self.settings.get("runners") or []:
            if isinstance(r, dict) and r.get("role") == "gateway":
                name, why = self.pin(r.get("image"))
                if name:
                    return name
                raise prov.Refused("the gateway image on this server's runner list has no registry digest, so no unit "
                                   "starts: %s" % why)
        raise prov.Refused("this server's runner list names no gateway image, so no unit starts")

    def unit_master_key(self):
        """The master key every unit's secret is derived from: a Swarm secret only the Host's service receives, made at
        provisioning. The Host never makes one of its own under this driver, so a unit's secret survives a new Host."""
        rel = self.settings.get("unit_master_key_file")
        if not rel:
            raise Refused("unit", "the Swarm driver's settings name no unit_master_key_file, so no unit starts")
        try:
            with open(self.host.path(rel), "rb") as fh:
                held = fh.read().strip()
        except OSError:
            raise Refused("unit", "the unit master key the server's provisioning gives the Host (%s) cannot be read, so no unit "
                                  "starts" % rel)
        if len(held) < 32:
            raise Refused("unit", "the unit master key the server's provisioning gives the Host is too short, so no unit starts")
        return held

    def unit_user(self, app, unit):
        """The unit's own user id, from the server's provisioned range (swarm.unit_users), the same for every version and
        kept after the unit is removed, so a unit that comes back opens its kept volume. Never the applications' user."""
        caller = prov.unit_caller(app, unit)
        held = self.mine["unit_users"]
        if caller in held:
            return "%d:%d" % (held[caller], held[caller])
        rng = self.settings.get("unit_users") or {}
        first, last = rng.get("first"), rng.get("last")
        if not all(isinstance(n, int) and not isinstance(n, bool) and n > 0 for n in (first, last)) or first > last:
            raise prov.Refused("the Swarm driver's settings name no unit_users range, so no unit starts")
        taken = set(held.values()) | {int(str(self.settings.get("app_user") or DEFAULT_USER).split(":")[0])}
        free = next((n for n in range(first, last + 1) if n not in taken), None)
        if free is None:
            raise prov.Refused("every user id in this server's unit range (%d to %d) is held, so no unit starts" % (first, last))
        held[caller] = free
        self.host.save()
        return "%d:%d" % (free, free)

    def choose_unit(self, app, version, unit, kind):
        """The runner image for a unit of this kind, the same way as for an application, once the server's provisioning has
        given what every unit needs: a gateway image by digest and a user id. Refused, before anything is asked for, and
        said once, where any is missing."""
        if self.units_problem():
            raise Refused("unit", self.units_problem())
        try:
            self.gateway_image()
            self.unit_user(app, unit)
        except prov.Refused as e:
            raise Refused("unit", str(e))
        self.mine["images"]["%s--%s--%s" % (app, version, unit)] = self.runner_for({"runtime": kind["runtime"]})

    def unit_env(self, app, version, unit, env, entry):
        """A unit's environment under this driver: the API and its application's service at its gateway, the secret and
        the keys as files, the entry point under the runner's code path."""
        from urllib.parse import urlsplit
        runner = self.mine["images"].get("%s--%s--%s" % (app, version, unit)) or {}
        gw = self.gateway(app, unit)
        env["OAP_API_BASE"] = "http://%s:%d%s" % (gw, prov.GATEWAY_API_PORT, urlsplit(env["OAP_API_BASE"]).path.rstrip("/"))
        env["OAP_APP_SERVICE"] = "%s:%d" % (gw, prov.GATEWAY_APP_PORT)
        env["OAP_UNIT_SECRET_FILE"] = "/run/secrets/" + prov.UNIT_SECRET_TARGET
        env["OAP_UNIT_KEYS_FILE"] = "/run/secrets/" + prov.UNIT_KEYS_TARGET
        code = (runner.get("code_path") or "").rstrip("/")
        env["OAP_UNIT_ENTRY"] = code + "/" + entry
        return env      # OAP_RELAY_URL stays the loopback address: the runner's forwarder carries it to the unit's gateway (unit_spec)

    def unit_env_of(self, app, version, unit):
        with open(self.host.units.env_file(app, version, unit), encoding="utf-8") as fh:
            return dict(line.rstrip("\n").split("=", 1) for line in fh if "=" in line)

    def unit_spec(self, app, version, unit, env, secret, keys):
        """The one shape a unit's version runs in. The provisioning service refuses any other."""
        inst = "%s--%s--%s" % (app, version, unit)
        runner = self.mine["images"].get(inst)
        if not runner:
            raise Refused("start", "no runner image was chosen for %s" % inst)
        limits = dict(TEMPLATE_LIMITS, **self.mine["limits"].get(inst, {}))
        relay = "%s:%d" % (self.gateway(app, unit), prov.GATEWAY_RELAY_PORT)     # its own gateway's relay entry, and no other
        env = self.relay_env(dict(env), relay)
        return {
            "app": app, "unit": unit, "kind": env.get("OAP_UNIT_KIND", ""), "version": version, "image": runner["image"],
            "user": self.unit_user(app, unit),
            "read_only_root": True, "no_new_privileges": True, "cap_drop": ["ALL"], "cap_add": [], "ports": [],
            "networks": [prov.unit_network_of(self.server, app, unit)],
            "mounts": [{"kind": "code", "source": self.settings["code_volume"], "subpath": "%s/%s" % (app, version),
                        "target": runner.get("code_path"), "read_only": True},
                       {"kind": "data", "source": prov.unit_volume_of(self.server, app, unit), "target": runner.get("data_path"),
                        "read_only": False}],
            "secrets": [{"name": secret, "target": prov.UNIT_SECRET_TARGET}, {"name": keys, "target": prov.UNIT_KEYS_TARGET}],
            "env": env,
            "limits": {"memory_mb": limits["memory_mb"], "tasks": limits["tasks"], "cpus": self.cpus()},
            "health": {"path": env.get("OAP_UNIT_HEALTH") or "/healthz", "port": int(env["OAP_UNIT_PORT"])},
            "relay": relay,
            "replicas": 1,
        }

    def gateway_spec(self, app, version, unit, unit_port, key_secret):
        """The unit's gateway: on the unit's network and the application's, carrying the fixed list and nothing else, with
        the unit's gateway key as its one secret, which it signs the unit's relay connections with."""
        app_port = self.host.state["ports"].get(self.host.instance(app, version))
        if not app_port:
            raise Refused("start", "%s has no port for its unit's gateway to reach" % self.host.instance(app, version))
        return {
            "app": app, "unit": unit, "image": self.gateway_image(), "user": self.unit_user(app, unit),
            "read_only_root": True, "no_new_privileges": True, "cap_drop": ["ALL"], "cap_add": [], "ports": [],
            "mounts": [], "secrets": [{"name": key_secret, "target": prov.GATEWAY_KEY_TARGET}],
            "networks": [prov.unit_network_of(self.server, app, unit), prov.network_of(self.server, app)],
            "forward": [
                {"from": "unit", "listen": prov.GATEWAY_API_PORT, "to": "api"},
                {"from": "unit", "listen": prov.GATEWAY_RELAY_PORT, "to": "relay"},
                {"from": "unit", "listen": prov.GATEWAY_APP_PORT, "to": "app",
                 "service": prov.service_name(self.server, self.host.instance(app, version)), "port": int(app_port)},
                {"from": "app", "listen": int(unit_port), "to": "unit",
                 "service": prov.service_name(self.server, "%s--%s--%s" % (app, version, unit)), "port": int(unit_port)}],
            "limits": dict(prov.GATEWAY_LIMITS),
            "replicas": 1,
        }

    def do_unit_account(self, service):
        """The unit's user id, its own volume and its own internal network, each made if it is missing."""
        _inst, app, _version, unit = unit_instance_of(service)
        self.unit_user(app, unit)
        self.client.make_unit_volume(app, unit)
        self.client.make_unit_network(app, unit)
        return done()

    def do_unit_limits(self, service, memory_mb, tasks):
        inst, _app, _version, _unit = unit_instance_of(service)
        self.mine["limits"][inst] = {"memory_mb": int(memory_mb), "tasks": int(tasks)}
        self.host.save()
        return done()

    def do_unit_reach(self, *_args):
        """Under this driver a unit's reach is its own network and its gateway, made when the unit starts and removed when
        it stops; there are no pairs to add."""
        return done()

    def do_unit_backup(self, caller, path):
        app, unit = split_caller(caller)
        self.client.back_up_unit(app, unit, os.path.basename(path))
        return done()

    def do_unit_restore(self, caller, path):
        app, unit = split_caller(caller)
        self.client.restore_unit(app, unit, os.path.basename(path))
        return done()

    def do_unit_alive(self, app, version, unit):
        name = "%s--%s--%s" % (app, version, unit)
        try:
            return done() if self.client.unit_state(app, unit, name) == "healthy" else failed("not healthy")
        except prov.Away:
            return done()       # the provisioning service is away: nothing is restarted on that alone

    def unit_service(self, verb, service):
        inst, app, version, unit = unit_instance_of(service)
        if verb == "start":
            try:
                return self.start_unit(inst, app, version, unit)
            except prov.Refused:
                self.stop_unit(inst, app, unit)     # half a unit (a service with no gateway) is never left running
                raise
        if verb == "restart":
            self.client.scale_unit(app, unit, inst, 0)
            self.client.scale_unit(app, unit, inst, 1)
            return done()
        if verb == "stop":
            self.stop_unit(inst, app, unit)
            return done()
        if verb == "is-active":
            return done() if self.client.unit_state(app, unit, inst) == "healthy" else failed("not healthy")
        return failed("the Swarm driver has no service verb %s" % verb)

    def start_unit(self, inst, app, version, unit):
        """The unit's secret and keys as secrets of its own, its service in the one allowed shape, then its gateway."""
        env = self.unit_env_of(app, version, unit)
        first = env.pop("OAP_API_KEY", "")
        keys = env.pop("OAP_UNIT_KEYS", "") or first
        if not keys:
            return failed("the unit has no key to run with")
        self.drop_waiting(inst, prov.unit_caller(app, unit))
        secret_text = self.host.units.secret(app, unit)
        gateway_key = self.host.gateway_key(prov.unit_caller(app, unit))
        names = {"secret": prov.unit_secret_of(app, unit, "secret", secret_text), "keys": prov.unit_secret_of(app, unit, "keys", keys),
                 "gateway": prov.unit_secret_of(app, unit, "gateway", gateway_key)}
        held = self.mine["unit_secrets"].setdefault(prov.unit_caller(app, unit), [])
        for what, text in (("secret", secret_text), ("keys", keys), ("gateway", gateway_key)):
            self.client.make_unit_secret(app, unit, names[what], text)
            if names[what] not in held:
                held.append(names[what])
                self.host.save()
        self.client.put_unit_service(app, unit, inst, self.unit_spec(app, version, unit, env, names["secret"], names["keys"]))
        self.client.put_gateway(app, unit, self.gateway_spec(app, version, unit, env["OAP_UNIT_PORT"], names["gateway"]))
        for old in [s for s in held if s not in names.values()]:
            self.remove_unit_secret(app, unit, old)
        return done()

    def drop_waiting(self, inst, caller):
        """A unit started again: a removal of the same service or gateway still waiting must not remove it now."""
        app, unit = split_caller(caller)
        for step in [w for w in self.mine["waiting"] if (w.get("do") == "remove_unit_service" and w.get("instance") == inst) or
                     (w.get("do") == "remove_gateway" and (w.get("app"), w.get("unit")) == (app, unit))]:
            self.mine["waiting"].remove(step)
        self.host.save()

    def stop_unit(self, inst, app, unit):
        """The unit's service and its gateway go, now or as soon as they can. Its volume, network, user id and secrets stay."""
        for do, call in (("remove_unit_service", lambda: self.client.remove_unit_service(app, unit, inst)),
                         ("remove_gateway", lambda: self.client.remove_gateway(app, unit))):
            try:
                call()
            except prov.Away:
                self.wait_for(dict({"do": do, "app": app, "unit": unit}, **({"instance": inst} if do == "remove_unit_service" else {})))
            except prov.Refused as e:
                print("%s: %s could not be done: %s" % (inst, do, e))
        self.mine["images"].pop(inst, None)
        self.mine["limits"].pop(inst, None)
        self.host.save()

    def remove_unit_secret(self, app, unit, secret):
        try:
            self.client.remove_unit_secret(app, unit, secret)
        except prov.Away:
            self.wait_for({"do": "remove_unit_secret", "app": app, "unit": unit, "secret": secret})
        except prov.Refused as e:
            print("%s--%s: a secret could not be removed: %s" % (app, unit, e))
        held = self.mine["unit_secrets"].get(prov.unit_caller(app, unit)) or []
        if secret in held:
            held.remove(secret)
        self.host.save()

    def unit_removed(self, app, unit):
        """A unit removed: its secrets and its network go once its service and gateway have; its volume and its user id stay,
        so a unit that comes back opens what it left. What it leaves behind, in words."""
        caller = prov.unit_caller(app, unit)
        for secret in list(self.mine["unit_secrets"].get(caller) or []):
            self.remove_unit_secret(app, unit, secret)
        self.mine["unit_secrets"].pop(caller, None)
        if any(w.get("app") == app and w.get("unit") == unit and w["do"] in ("remove_unit_service", "remove_gateway") for w in self.mine["waiting"]):
            self.wait_for({"do": "remove_unit_network", "app": app, "unit": unit})
        else:
            try:
                self.client.remove_unit_network(app, unit)
            except prov.Away:
                self.wait_for({"do": "remove_unit_network", "app": app, "unit": unit})
            except prov.Refused as e:
                print("%s: its network could not be removed: %s" % (caller, e))
        return ["volume %s" % prov.unit_volume_of(self.server, app, unit)]

    # ----------------------------------------------------------------------- the relay's caller
    def caller_source(self, app):
        """The subnet of the application's own network, as the provisioning service reports it, for the relay's list: the relay
        opens nothing for a connection from anywhere else, whatever token it carries. Until it is known the list
        names no network, and nothing opens for the application."""
        import ipaddress
        if self.v1:
            return None     # one apps network for every application: the relay knows the caller by its token
        held = self.mine.setdefault("subnets", {})
        if app not in held:
            try:
                said = self.client.network(app)
                subnet = str(ipaddress.ip_network(str(said.get("subnet")), strict=True))
                if said.get("name") != prov.network_of(self.server, app):
                    return []
            except (prov.Away, prov.Refused, OSError, KeyError, ValueError, AttributeError):
                return []
            held[app] = subnet
        return [held[app]]

    # ----------------------------------------------------------------------- the address record
    def address_ready(self, app, opened=False):
        """The application's address record, made if it is missing, and whether it resolves and is routed. The address
        opens only once it is. A provisioning service that is away raises prov.Away, and the job waits.

        A record that exists is never made again, and an address that is already open (opened: the application has a
        route, so this is an update or a second ask) is never closed over the record. Making it again went through
        llxswarm and took the name away from resolvers: in run 20 the address went dark for 86 s, and in run 23 the
        second ask for 1.2.0 made it again on a "does not resolve" reading and the address gave no answer
        for 300 s into the update to 1.2.1.

        Task 1025: lablynxone-api holds the front's route until the record is INSYNC, puts it on only when GET .../dns is
        asked, and says so with "routed". So the Host keeps asking until routed is true, then allows the certificate
        CERT_WAIT seconds before it opens the address. An answer with no "routed" (an API before task 1025) counts as
        routed. A try that fails is remembered, and the same name is not asked for again for RETRY_AFTER seconds; the
        reason is in self.why_not."""
        self.why_not = None
        address = self.host.address_of(app)
        if not address:
            return True
        site = self.host.stack_site()
        if site and site[0] == app:
            return True     # the stack's own site: its name and record are the stack's, never an application's
        name = address.split("://", 1)[-1]
        failed = self.mine.setdefault("address_failed", {})
        retry_after = float(self.settings.get("address_retry_seconds", RETRY_AFTER))
        since = time.time() - float(failed.get(app, 0) or 0)
        if app in failed and since < retry_after:
            self.why_not = ("its address failed to open %d s ago, and the name is not asked for again until %d s have "
                            "passed, because the certificate authority may still remember it as no such name"
                            % (since, retry_after))
            return False
        try:
            said = self.client.record(app)
        except prov.Away:
            said = None         # not known
        if said and said.get("resolves") and routed(said):
            failed.pop(app, None)
            return True
        if opened and (said is None or said.get("exists") is not False):
            print("%s: its address is already open and its record %s, so the record is left as it is" % (
                app, "could not be read" if said is None else "exists (resolves: %s, routed: %s)" % (
                    "yes" if said.get("resolves") else "no", "yes" if routed(said) else "no")))
            return True
        speaks_routed = bool(said) and "routed" in said
        if said and said.get("exists"):
            print("%s: its address record exists but is not ready yet; waiting, without making it again" % app)
        else:
            made = self.client.make_record(app, name)
            speaks_routed = speaks_routed or (isinstance(made, dict) and "routed" in made)
        until = time.monotonic() + float(self.settings.get("dns_wait_seconds", DNS_WAIT))
        while True:
            said = self.client.record(app)
            speaks_routed = speaks_routed or "routed" in said
            if said.get("resolves") and routed(said):
                break
            if time.monotonic() >= until:
                failed[app] = time.time()
                self.host.save()
                self.why_not = "its address record %s within %d s" % (
                    "resolves but was not routed" if said.get("resolves") else "did not resolve",
                    float(self.settings.get("dns_wait_seconds", DNS_WAIT)))
                return False
            time.sleep(float(self.settings.get("poll_seconds", POLL)))
        if speaks_routed:       # the route has just gone on: the front asks for the certificate now
            time.sleep(float(self.settings.get("cert_wait_seconds", CERT_WAIT)))
        failed.pop(app, None)
        return True

    def removed(self, app):
        """After a removal: the record goes, and the volume and its backups stay, listed as left behind."""
        try:
            if self.host.address_of(app):
                self.client.remove_record(app)
        except prov.Away:
            self.wait_for({"do": "remove_record", "app": app})
        except prov.Refused as e:
            print("%s: its address record could not be removed: %s" % (app, e))
        if self.v1:
            left = ["volume oap-app-%s-data" % app]
        else:
            self.remove_network(app)
            left = ["volume %s" % prov.volume_of(self.server, app)]
        left += ["backup %s" % os.path.basename(b["file"]) for b in (self.host.state["backups"].get(app) or {}).values() if b.get("file")]
        return left

    def remove_network(self, app):
        """The application's own network, and the front, the API and the relay off it, once its services are gone. A
        service whose removal is still waiting keeps the network, so this waits behind it."""
        self.mine.get("subnets", {}).pop(app, None)
        if any(w.get("app") == app and w.get("do") in ("remove_service", "remove_gateway") for w in self.mine["waiting"]):
            self.wait_for({"do": "remove_network", "app": app})
            return
        try:
            self.client.remove_network(app)
        except prov.Away:
            self.wait_for({"do": "remove_network", "app": app})
        except prov.Refused as e:
            print("%s: its network could not be removed: %s" % (app, e))

    # --------------------------------------------------------------------------- what waits
    def wait_for(self, step):
        if step not in self.mine["waiting"]:
            self.mine["waiting"].append(step)
        self.host.save()

    def waiting(self):
        return list(self.mine["waiting"])

    def retry_waiting(self):
        """Every pass, in order. A step stays until the provisioning service has done it or refused it."""
        for step in list(self.mine["waiting"]):
            try:
                if step["do"] == "v1_stop":
                    if self.mine["current"].get(step["app"]) == step["version"]:
                        self.client.stop(step["app"])
                elif step["do"] == "v1_remove":
                    self.client.remove(step["app"])
                elif step["do"] == "scale":
                    self.client.scale(step["app"], step["instance"], step["replicas"])
                elif step["do"] == "remove_service":
                    self.client.remove_service(step["app"], step["instance"])
                elif step["do"] == "remove_secret":
                    self.client.remove_secret(step["app"], step["secret"])
                elif step["do"] == "remove_record":
                    self.client.remove_record(step["app"])
                elif step["do"] == "remove_network":
                    self.client.remove_network(step["app"])
                elif step["do"] == "remove_unit_service":
                    self.client.remove_unit_service(step["app"], step["unit"], step["instance"])
                elif step["do"] == "remove_gateway":
                    self.client.remove_gateway(step["app"], step["unit"])
                elif step["do"] == "remove_unit_secret":
                    self.client.remove_unit_secret(step["app"], step["unit"], step["secret"])
                elif step["do"] == "remove_unit_network":
                    self.client.remove_unit_network(step["app"], step["unit"])
            except prov.Away:
                return
            except prov.Refused as e:
                print("a waiting step was refused and is dropped: %s: %s" % (step, e))
            self.mine["waiting"].remove(step)
            self.host.save()
