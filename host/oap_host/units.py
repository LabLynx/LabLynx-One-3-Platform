# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Units: the services an application asks for through the platform's API, which the Host starts.

An application never touches the service manager. It asks the platform (PUT /api/v2/oap/units/<kind>/<name>), the platform
puts the request on the application's wanted row, and the Host does the work on the pass that reads it, with the same
steps, journal and reports as for an application. The Host still listens on nothing.

WHAT THE HOST HOLDS A UNIT TO, by its own reading of the package it sealed, never the record's:
  * a kind the sealed manifest declares, with that kind's runtime, limits, start file and health path;
  * the ceiling the record carries for the kind, and on an installation marked validated only a ceiling approved on record;
  * the installation's total for units (limits.units_memory_mb in host.json): a unit that would pass it does not start.

WHAT A UNIT GETS, under the service driver:
  * its own account (unit_account), the same for every version, and its own folder, var/lib/oap-apps/<app>--<unit>, which
    only that account can open. The application's own account cannot open it, and no unit can open the application's or
    another unit's. The root step makes the account, gives it the folder and writes the kind's limits for the instance.
  * one of two templates, oap-unit@ (Python) or oap-unit-node@ (Node.js), each the application's template with only its
    instance name, its start file and its secret differing. The instance is <app>--<version>--<unit>.
  * a secret of its own, derived from the Host's master key (var/lib/oap-host/unit-master.key, 0600) and the application's
    and unit's names, so the same for every version and after a rollback. It is a file, given by LoadCredential, whose path
    OAP_UNIT_SECRET_FILE names, and never in any environment.
  * its own API keys, one per team, bound to that team, which the platform made; they reach the Host sealed on the wanted row.
  * reach to the API, the relay and its own application's service and nothing else: the root step adds the pairs
    (the unit's account and the application's port, the application's account and the unit's port) when it starts and
    takes them away when it stops. No pair joins two units.
  * a port of its own, the same for every version, which the Host reports, so the application's service can forward to it.

ACROSS AN UPDATE each unit is stopped, its folder backed up, and started again on the new version once the new version is
healthy; two versions of a unit never run on one folder. When a backup fails the update stops and the units start again on
the old version. When a unit will not start on the new version, the new version is stopped, the folders of the units it
started are put back, and the units start again on the old one. Removing a unit stops it and leaves its folder, listed as
left behind; removing the application does the same for every unit.

A WAY BACK AFTER A FAILED RESTORE. A unit whose folder could not be put back is held stopped (restore_failed,
with the backup tried and the reason), and every report about it, the Host's status and the Applications screen say so and name
the command to run: release-unit APP UNIT --preview lists the unit's backups, with what each would lose, and a token for each;
release-unit APP UNIT --backup NAME --confirm TOKEN --by NAME puts the folder back from the chosen one, starts the unit and
releases it only when it passes its health check. A restore or a health check that fails again keeps it held, with the new
reason. Each attempt is journaled and reported, so it is in the platform's audit log. An application whose own data folder
could not be put back, in an update that stops the old version or in a rollback, is held the same way and never started on
that folder: release-app APP --preview, then release-app APP --backup NAME --confirm TOKEN --by NAME (or --as-is), the same
code with no unit named.

UNDER THE SWARM DRIVER (swarm.py, provisioner.py) the same steps are requests to the provisioning service: each unit is a
Swarm service of its own from the runner image of its kind, on an internal network of its own joined only by the unit and
a gateway service for it, which carries a fixed list (the unit to the API, the relay and its application's service, and the
application's service to the unit) and nothing else; its own volume, {server}-data-<app>--<unit>, kept for every version
and after removal; a user id of its own from the server's provisioned range, kept the same way; its secret, derived from
the master key the server's provisioning gives the Host as a Swarm secret, and its team-bound keys, each a Swarm secret of
that unit's alone. An update stops the unit, has the provisioning service back up its volume as a one-off task, and starts
it on the new version; a failure puts every volume back. The relay knows a unit by its gateway: the gateway signs each
relay connection with a key of that unit's alone, which the unit never receives (relay.py), so a unit's own outside
addresses open for that unit and no other under this driver as under the service driver.
"""
import hashlib
import hmac
import json
import os
import shutil
import time

from . import package as pkg
from .package import Refused
from .provisioner import Away

UNIT_TEMPLATES = {"python": "oap-unit", "node": "oap-unit-node"}
ACCOUNT_LIMIT = 32
MASTER_KEY = "var/lib/oap-host/unit-master.key"
DEFAULT_UNITS_MEMORY_MB = 4096
MOST_UNIT_NAME = 32
RELEASE_COMMAND = "python -m oap_host release-unit %s %s --preview"
RELEASE_APP_COMMAND = "python -m oap_host release-app %s --preview"


class UnitFailed(Refused):
    """A unit was tried and did not work."""


def unit_account(app, unit):
    """The account a unit runs as: one for all its versions, one for each unit. The root step (oap-app-step.py,
    unit_account_of) names it the same way."""
    whole = "%s--%s" % (app, unit)
    name = "oap-unit-" + whole
    if len(name) <= ACCOUNT_LIMIT:
        return name
    return "oap-unit-%s-%s" % (whole[:ACCOUNT_LIMIT - 18].rstrip("-"), hashlib.sha256(whole.encode()).hexdigest()[:8])


def caller(app, unit):
    return "%s--%s" % (app, unit)


def instance(app, version, unit):
    return "%s--%s--%s" % (app, version, unit)


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def pkg_version_key(version):
    """A version's numbers, for sorting; anything that is not one sorts first."""
    try:
        return tuple(int(x) for x in str(version or "").split("+", 1)[0].split("-", 1)[0].split("."))
    except ValueError:
        return ()


def name_ok(unit):
    return isinstance(unit, str) and bool(pkg.NAME.match(unit)) and len(unit) <= MOST_UNIT_NAME


class Units:
    def __init__(self, host):
        self.host = host
        st = host.state
        st.setdefault("units", {})          # {app: {unit: {kind, teams, version, running, fp}}}
        st.setdefault("unit_refused", {})   # {app: {unit: reason}}: said once

    # ------------------------------------------------------------------------------------------- names
    @property
    def state(self):
        return self.host.state

    def word(self):
        return "volume" if self.host.swarm is not None else "folder"

    def mine(self, app):
        return self.state["units"].setdefault(app, {})

    def folder(self, app, unit):
        return "var/lib/oap-apps/" + caller(app, unit)

    def kept(self, app, unit):
        """What a unit leaves behind when it is removed: its folder, or under the Swarm driver its volume."""
        if self.host.swarm is not None:
            from . import provisioner as prov
            return ["volume %s" % prov.unit_volume_of(self.host.swarm.server, app, unit)]
        return [self.folder(app, unit)] if os.path.isdir(self.host.path(self.folder(app, unit))) else []

    def service_unit(self, app, version, unit, language):
        return "%s@%s.service" % (UNIT_TEMPLATES[language], instance(app, version, unit))

    def env_file(self, app, version, unit):
        return self.host.path("etc/oap-apps/%s.env" % instance(app, version, unit))

    def secret_file(self, app, version, unit):
        return self.host.path("etc/oap-apps/%s.secret" % instance(app, version, unit))

    def kept_keys(self, app, unit):
        return self.host.path("etc/oap-apps/%s/units/%s.keys" % (app, unit))

    def backup_file(self, app, unit, version):
        return self.host.path("var/lib/oap-host/app-backups/%s--%s.tar.gz" % (caller(app, unit), version))

    def port(self, app, unit):
        return self.host.port(caller(app, unit))

    def address(self, app, unit):
        if self.host.swarm is not None:         # the application's service reaches the unit at its gateway
            return "%s:%d" % (self.host.swarm.gateway(app, unit), self.port(app, unit))
        return "127.0.0.1:%d" % self.port(app, unit)

    # ------------------------------------------------------------------------------------------ secrets
    def master_key(self):
        if self.host.swarm is not None:
            return self.host.swarm.unit_master_key()
        path = self.host.path(MASTER_KEY)
        try:
            with open(path, "rb") as fh:
                held = fh.read()
            if len(held) >= 32:
                return held
        except FileNotFoundError:
            pass
        held = os.urandom(32)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(held)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(path + ".tmp", path)
        return held

    def secret(self, app, unit):
        """The unit's secret: HMAC-SHA-256 of the application's and the unit's names under the Host's master key."""
        return hmac.new(self.master_key(), b"oap unit secret\0" + app.encode() + b"\0" + unit.encode(), hashlib.sha256).hexdigest()

    # ------------------------------------------------------------------------------------------ checks
    def kinds_here(self, m):
        """Refuses, before an install or update changes anything, a unit kind this server cannot run."""
        ceiling = self.host.limits_here()
        problem = self.host.swarm.units_problem() if self.host.swarm is not None else None
        if problem and pkg.unit_kinds(m):
            raise Refused("unit", problem)
        for kind, u in sorted(pkg.unit_kinds(m).items()):
            rt = u["runtime"]
            if self.host.swarm is None:
                self.host.runtime_installed(rt["language"], rt.get("version"))
            else:
                self.host.swarm.runner_for({"runtime": rt})     # a runner image of the kind's language and version
            for name, words in (("memory_mb", "MB of memory"), ("tasks", "tasks")):
                if rt[name] > ceiling[name]:
                    raise Refused("runtime", "the unit kind %s asks for %d %s per unit, and this server allows %d" % (kind, rt[name], words, ceiling[name]))

    def total_mb(self):
        said = (self.host.conf.get("limits") or {}).get("units_memory_mb")
        return said if isinstance(said, int) and not isinstance(said, bool) and said >= 0 else DEFAULT_UNITS_MEMORY_MB

    def memory_running(self, but=None):
        used = 0
        for app, units in self.state["units"].items():
            kinds = (self.state["apps"].get(app) or {}).get("unit_kinds") or {}
            for unit, u in units.items():
                if u.get("running") and (app, unit) != but and u.get("kind") in kinds:
                    used += kinds[u["kind"]]["runtime"]["memory_mb"]
        return used

    @staticmethod
    def fingerprint(row):
        return hashlib.sha256(json.dumps([row.get(k) for k in ("name", "kind", "teams", "state", "requested_at")], sort_keys=True).encode()).hexdigest()

    # -------------------------------------------------------------------------------------- reporting
    def say(self, app, unit, unit_state, result, reason, action="update", ref=None, left=()):
        have = self.state["apps"].get(app) or {}
        row = {"app": app, "unit": unit, "unit_state": unit_state, "version": have.get("version"), "sha256": have.get("sha256"),
               "action": action, "result": result, "step": "unit", "reason": reason, "left_behind": list(left)}
        if unit_state == "running":
            row["address"] = self.address(app, unit)
        if ref:
            row["unit_keys_ref"] = ref
        self.host.report(**row)

    def refuse_once(self, app, unit, reason):
        said = self.state["unit_refused"].setdefault(app, {})
        if said.get(unit) != reason:
            said[unit] = reason
            self.say(app, unit, "stopped", "refused", reason)
            self.host.save()

    # ------------------------------------------------------------------------------------------- a pass
    def pass_(self, entry):
        """What this row of the record says of the application's units, done."""
        app = entry.get("app") if isinstance(entry, dict) else None
        if not isinstance(app, str) or "units" not in entry:
            return
        have = self.state["apps"].get(app)
        rows = [r for r in entry.get("units") or [] if isinstance(r, dict)]
        if have is None or entry.get("action") == "remove" or self.state.get("job"):
            return
        self.take_keys(app, rows)
        ceilings = entry.get("unit_ceilings") if isinstance(entry.get("unit_ceilings"), dict) else {}
        counted = {}
        for r in sorted(rows, key=lambda r: str(r.get("requested_at"))):
            name = r.get("name")
            if not name_ok(name):
                continue
            try:
                self.consider(app, have, r, ceilings, counted)
            except UnitFailed as e:
                self.state["units"].setdefault(app, {}).setdefault(name, {})["fp"] = self.fingerprint(r)
                self.say(app, name, "failed", "failed", e.reason)
                self.host.save()
            except Refused as e:
                self.refuse_once(app, name, e.reason)
            except Away as e:           # the provisioning service is away: the next pass asks again
                print("%s's unit %s waits: %s" % (app, name, e))

    def take_keys(self, app, rows):
        """A unit's keys, from the record the first time, kept on the server after that, as the application's key is."""
        for r in rows:
            keys = r.get("unit_keys")
            if isinstance(keys, dict) and name_ok(r.get("name")) and all(isinstance(v, str) for v in keys.values()):
                text = json.dumps({"keys": keys, "ref": r.get("unit_keys_ref")}, sort_keys=True)
                path = self.kept_keys(app, r["name"])
                try:
                    with open(path, encoding="utf-8") as fh:
                        if fh.read() == text:
                            continue
                except OSError:
                    pass
                self.host.write_secret(path, text)
                self.mine(app).setdefault(r["name"], {})["keys_owed"] = r.get("unit_keys_ref")
                self.host.save()

    def keys_of(self, app, unit):
        try:
            with open(self.kept_keys(app, unit), encoding="utf-8") as fh:
                return json.load(fh)["keys"]
        except (OSError, ValueError, KeyError):
            raise Refused("unit", "the unit %s has no API key yet" % unit)

    def consider(self, app, have, r, ceilings, counted):
        name, kind = r["name"], r.get("kind")
        kinds = have.get("unit_kinds") or {}
        u = self.mine(app).setdefault(name, {})
        fp = self.fingerprint(r)
        if r.get("state") == "removed":
            if u.get("fp") != fp:
                self.stop(app, name, u)
                u.update(fp=fp, removed=True)
                if self.host.swarm is not None:
                    self.host.swarm.unit_removed(app, name)
                self.state["unit_refused"].get(app, {}).pop(name, None)
                self.say(app, name, "removed", "ok", "the unit was removed; its %s is kept" % self.word(), action="remove",
                         left=self.kept(app, name))
                self.host.save()
            return
        if kind not in kinds:
            raise Refused("unit", "the package %s sealed declares no unit kind %s" % (app, kind))
        counted[kind] = counted.get(kind, 0) + 1
        if r.get("state") != "running":
            if u.get("fp") != fp:
                self.stop(app, name, u)
                u.update(fp=fp, kind=kind, teams=r.get("teams"), removed=False)
                self.state["unit_refused"].get(app, {}).pop(name, None)
                self.say(app, name, "stopped", "ok", "the unit was stopped")
                self.host.save()
            return
        if u.get("restore_failed"):        # never started on a folder its restore did not put back
            raise Refused("unit", self.held_text(app, name))
        held = self.host.files.failed(app)
        if held:                            # never run on installed files that fail the check
            self.stop(app, name, u)
            raise Refused("unit", "the unit %s was not started: %s" % (name, held["said"]))
        ceiling = ceilings.get(kind) if isinstance(ceilings.get(kind), dict) else {}
        number = ceiling.get("ceiling") if isinstance(ceiling.get("ceiling"), int) else 0
        if self.host.conf.get("validated") is not False and not ceiling.get("approved"):
            number = 0
            why = "this installation is validated and the ceiling for %s has no approval on record, so %s was not started" % (kind, name)
        else:
            why = "the ceiling for %s units is %d, so %s was not started" % (kind, number, name)
        if counted[kind] > number:
            if u.get("running"):
                self.stop(app, name, u)
            raise Refused("unit", why)
        if u.get("fp") == fp and u.get("running") and u.get("version") == have["version"]:
            self.keep_alive(app, have, name, u)
            return
        memory = kinds[kind]["runtime"]["memory_mb"]
        used = self.memory_running(but=(app, name))
        if used + memory > self.total_mb():
            raise Refused("unit", "%s would take %d MB, and this server's units have %d MB of the %d MB allowed, so it was not started" % (
                name, memory, used, self.total_mb()))
        self.stop(app, name, u)
        u.update(kind=kind, teams=r.get("teams"), removed=False)
        self.start(app, have["version"], name, u, kinds[kind])
        u["fp"] = fp
        self.state["unit_refused"].get(app, {}).pop(name, None)
        ref = u.pop("keys_owed", None)
        self.say(app, name, "running", "ok", "the unit is running and healthy", action="install", ref=ref)
        self.host.save()

    def keep_alive(self, app, have, name, u):
        """A running unit whose health check fails is restarted, once a pass, and said so."""
        kinds = have.get("unit_kinds") or {}
        language = kinds[u["kind"]]["runtime"]["language"]
        if self.host.run("unit_alive", app, have["version"], name).returncode == 0:
            return
        self.host.service("restart", self.service_unit(app, have["version"], name, language))
        if self.host.run("health", app, have["version"], name).returncode == 0:
            self.say(app, name, "running", "ok", "the unit failed its health check and was restarted")
        else:
            self.say(app, name, "failed", "failed", "the unit failed its health check, and did not come back after a restart")
        self.host.save()

    # ----------------------------------------------------------------------------------- start and stop
    def place(self, app, version, name, kind):
        """What the unit's instance reads: its env file, its secret, and the two links the template binds."""
        rt = kind["runtime"]
        keys = self.keys_of(app, name)
        teams = sorted(keys, key=int)
        inst = instance(app, version, name)
        swarm = self.host.swarm
        if swarm is not None:
            self.secret(app, name)              # refused here, before anything is asked for, when the master key is missing
            swarm.choose_unit(app, version, name, kind)
        data = self.host.path(self.folder(app, name))
        if swarm is None and not os.path.isdir(data):
            # 6.2 review P62-08: the Host's own, 0700, never world-writable; the root account step gives it to the unit's
            # one account (deploy/oap-app-step.py own_all, which sets 0700 again for that account)
            os.makedirs(data, mode=0o700)
            os.chmod(data, 0o700)
        env = {"OAP_API_KEY": keys[teams[0]], "OAP_UNIT_KEYS": ",".join("%s:%s" % (t, keys[t]) for t in teams),
               "OAP_APP": app, "OAP_APP_VERSION": version, "OAP_UNIT": name, "OAP_UNIT_KIND": kind["kind"], "OAP_UNIT_TEAMS": ",".join(teams),
               "OAP_UNIT_PORT": self.port(app, name), "OAP_UNIT_HEALTH": kind["health"],
               "OAP_UNIT_ENTRY": "/opt/lablynx/app/" + kind["entry"],
               "OAP_API_BASE": self.host.conf.get("app_api_base") or self.host.conf["api_base"], "OAP_PUBLIC_BASE": self.host.public_base()}
        app_port = self.state["ports"].get(self.host.instance(app, version))
        if app_port:
            env["OAP_APP_SERVICE"] = "127.0.0.1:%d" % app_port
        relay_url = self.relay_url(app, name)
        if relay_url:
            env["OAP_RELAY_URL"] = relay_url
        if swarm is not None:
            env = swarm.unit_env(app, version, name, {k: str(v) for k, v in env.items()}, kind["entry"])
            self.host.write_secret(self.env_file(app, version, name), "".join("%s=%s\n" % kv for kv in env.items()))
            self.state["runtimes"][inst] = rt["language"]
            self.host.save()
            return
        self.host.write_secret(self.env_file(app, version, name), "".join("%s=%s\n" % kv for kv in env.items()))
        self.host.write_secret(self.secret_file(app, version, name), self.secret(app, name) + "\n")
        links = self.host.path("var/lib/oap-host/instances/" + inst)
        os.makedirs(links, exist_ok=True)
        for link, target in (("app", self.host.code_dir(app, version)), ("data", data)):
            if not os.path.lexists(os.path.join(links, link)):
                os.symlink(target, os.path.join(links, link))
        self.state["runtimes"][inst] = rt["language"]
        self.host.save()

    def relay_url(self, app, name):
        port = self.host.relay_port()
        if not port or not self.host.asks_outside((self.state["apps"].get(app) or {}).get("outside") or {}):
            return None
        who = caller(app, name)
        return "http://" + who + ":" + self.host.relay_token(who) + "@127.0.0.1:" + str(port)

    def start(self, app, version, name, u, kind):
        """Places, prepares and starts one unit on one version of its application, then checks its health. Failed on any step,
        with the unit stopped."""
        rt = kind["runtime"]
        service = self.service_unit(app, version, name, rt["language"])
        self.place(app, version, name, kind)
        if self.host.has_command("unit_account") and self.host.run("unit_account", service).returncode != 0:
            self.forget(app, version, name)
            raise UnitFailed("unit", "the unit %s's account could not be made ready, so it was not started%s" % (name, self.host.because()))
        if self.host.run("unit_limits", service, str(rt["memory_mb"]), str(rt["tasks"])).returncode != 0:
            self.forget(app, version, name)
            raise UnitFailed("unit", "the unit %s's memory and task limits could not be set, so it was not started" % name)
        app_port = self.state["ports"].get(self.host.instance(app, version)) or 0
        if self.host.run("unit_reach", "add", app, name, str(self.port(app, name)), str(app_port)).returncode != 0:
            self.forget(app, version, name)
            raise UnitFailed("unit", "the unit %s's reach to its application could not be set, so it was not started" % name)
        if not self.host.service("start", service):
            self.host.run("unit_reach", "remove", app, name)
            self.forget(app, version, name)
            raise UnitFailed("unit", "the unit %s would not start%s" % (name, self.host.because()))
        u.update(running=True, version=version, language=rt["language"])
        self.host.save()
        if self.host.run("health", app, version, name).returncode != 0:
            self.stop(app, name, u)
            raise UnitFailed("unit", "the unit %s did not become healthy, so it was stopped" % name)

    def stop(self, app, name, u):
        """Stops the unit if it runs, and takes its reach away. Its folder stays."""
        if not u.get("running"):
            return
        version, language = u.get("version"), u.get("language") or "python"
        self.host.service("stop", self.service_unit(app, version, name, language))
        self.host.run("unit_reach", "remove", app, name)
        self.forget(app, version, name)
        u["running"] = False
        self.host.save()

    def forget(self, app, version, name):
        inst = instance(app, version, name)
        shutil.rmtree(self.host.path("var/lib/oap-host/instances/" + inst), ignore_errors=True)
        for path in (self.env_file(app, version, name), self.secret_file(app, version, name)):
            try:
                os.unlink(path)
            except OSError:
                pass
        self.state["runtimes"].pop(inst, None)

    def running(self, app):
        return sorted(n for n, u in self.mine(app).items() if u.get("running"))

    # ------------------------------------------------------------------------------------ across versions
    def stop_and_back_up(self, job, app, old):
        """Before an update: every running unit stopped and its folder backed up, once. A backup that fails starts the units
        again on the old version and stops the update, with the old version serving."""
        were = job.setdefault("units_were", self.running(app))
        done = job.setdefault("units_backed_up", [])
        self.host.save()
        # The backup folder is root's: the step makes it and refuses one this account made (oap-app-step.py backups()).
        for name in were:
            if name in done:
                continue
            self.stop(app, name, self.mine(app)[name])
            if self.host.run("unit_backup", caller(app, name), self.backup_file(app, name, old)).returncode != 0:
                self.start_again(app, old, were)
                raise UnitFailed("data_backup", "the unit %s's folder could not be backed up, so the update stopped and %s keeps serving" % (name, old))
            self.state["backups"].setdefault(caller(app, name), {})[old] = {"file": self.backup_file(app, name, old), "before": job["entry"]["version"],
                                                                            "at": now()}
            done.append(name)
            self.host.save()

    def start_again(self, app, version, names, kinds=None):
        """The units started again on a version, as far as each will start. Failures are reported, not raised."""
        kinds = kinds or (self.state["apps"].get(app) or {}).get("unit_kinds") or {}
        for name in names:
            u = self.mine(app).get(name) or {}
            kind = kinds.get(u.get("kind"))
            if not kind or u.get("running") or u.get("restore_failed"):
                continue
            try:
                self.start(app, version, name, u, kind)
            except Refused as e:
                self.say(app, name, "failed", "failed", e.reason)

    def start_on_new(self, job, app, old, version, m):
        """After the new version is healthy and before it opens: each unit that ran starts on it. When one will not, the units
        started on the new version stop, their folders go back to the backups, and every unit starts again on the old one."""
        kinds = pkg.unit_kinds(m)
        started = []
        for name in job.get("units_were") or []:
            u = self.mine(app)[name]
            kind = kinds.get(u.get("kind"))
            try:
                if kind is None:
                    raise UnitFailed("unit", "the new version declares no unit kind %s, which the unit %s is" % (u.get("kind"), name))
                if not u.get("running"):
                    self.start(app, version, name, u, kind)
                started.append(name)
            except Refused as e:
                # A folder that could not be put back is left as it is, and its unit stays STOPPED: started on
                # the old version, it would run on a folder the new version changed or the failed restore emptied
                not_back = []
                for back in started:
                    self.stop(app, back, self.mine(app)[back])
                    if self.host.run("unit_restore", caller(app, back), self.backup_file(app, back, old)).returncode != 0:
                        self.mine(app)[back].update(restore_failed=self.backup_file(app, back, old), held_reason=(
                            "its folder could not be put back from its backup after the update to %s failed" % version))
                        not_back.append(back)
                self.host.save()
                self.stop(app, name, u)
                for back in not_back:
                    self.say(app, back, "failed", "failed", self.held_text(app, back))
                self.start_again(app, old, [n for n in job.get("units_were") or [] if n not in not_back])
                if not_back:
                    raise UnitFailed("data_restore", "%s, so the update stopped; the folder of %s could not be put back, so %s held "
                                                     "stopped, and the other units run on %s again. To release %s, run on the server: %s"
                                     % (e.reason, ", ".join(not_back), "that unit is" if len(not_back) == 1 else "those units are", old,
                                        "it" if len(not_back) == 1 else "each", "; ".join(RELEASE_COMMAND % (app, b) for b in not_back)))
                raise UnitFailed("unit", "%s, so the update stopped, every unit's folder it changed was put back, and the units run "
                                         "on %s again" % (e.reason, old))
        return started

    def after_update(self, app, version, started):
        for name in started:
            ref = self.mine(app)[name].pop("keys_owed", None)
            self.say(app, name, "running", "ok", "the unit runs on %s" % version, ref=ref)

    def rollback_lines(self, app, version):
        """Per unit folder, what a rollback to this version would lose."""
        out = {}
        for name in sorted(self.mine(app)):
            if self.mine(app)[name].get("removed"):
                continue
            kept = (self.state["backups"].get(caller(app, name)) or {}).get(version)
            folder = self.folder(app, name) if self.host.swarm is None else self.kept(app, name)[0]
            out[folder] = ("Everything the unit %s wrote since %s last ran is lost: its folder goes back to the backup taken while %s "
                           "was running, before the update to %s." % (name, version, version, kept.get("before")) if kept else
                           "No backup of the unit %s's folder was taken while %s was running, so its folder stays as it is." % (name, version))
        return out

    def stop_for_rollback(self, job, app):
        were = job.setdefault("units_were", self.running(app))
        for name in were:
            self.stop(app, name, self.mine(app)[name])
        self.host.save()
        return were

    def restore_for_rollback(self, job, app, version):
        done = job.setdefault("units_restored", [])
        for name in job.get("units_were") or []:
            kept = (self.state["backups"].get(caller(app, name)) or {}).get(version)
            if kept and name not in done:
                if self.host.run("unit_restore", caller(app, name), kept["file"]).returncode != 0:
                    raise UnitFailed("data_restore", "the unit %s's folder could not be put back" % name)
                self.mine(app)[name].pop("restore_failed", None)
                self.mine(app)[name].pop("held_reason", None)
                done.append(name)
                self.host.save()

    # ------------------------------------------------------------------------- the way back
    # One way back for both: a unit (unit names it) and the application itself (unit is None), whose own data folder an
    # update that stops the old version, or a rollback, could not put back (host.py). Only the record kept, the restore
    # command, the start and the report differ; the hold, the preview, the token and the release are the same.
    def holder(self, app, unit):
        """The record a hold is kept on: the unit's, or the application's own on the Host's record of what is installed."""
        return (self.state["units"].get(app) or {}).get(unit) if unit else self.state["apps"].get(app)

    def what(self, app, unit):
        return "the unit %s" % unit if unit else "the application %s" % app

    def place_word(self, unit):
        """What is put back: a unit's folder (volume), or the application's data folder (volume)."""
        return self.word() if unit else "data " + self.word()

    def command(self, app, unit):
        return RELEASE_COMMAND % (app, unit) if unit else RELEASE_APP_COMMAND % app

    def verb(self, app, unit):
        return "release-unit %s %s" % (app, unit) if unit else "release-app %s" % app

    def held_text(self, app, unit=None):
        """What every report, the Host's status and so the Applications screen say of a held unit or application: the reason,
        the backup the Host tried and the command to run."""
        u = self.holder(app, unit) or {}
        subject = "The unit %s of %s" % (unit, app) if unit else "The application %s" % app
        return ("%s is held stopped: %s. Backup tried: %s. To choose a backup, see what it would lose and release "
                "%s, run on the server: %s" % (subject, u.get("held_reason") or "its %s could not be put back from its backup" % self.place_word(unit),
                                               os.path.basename(u.get("restore_failed") or "") or "none",
                                               "the unit" if unit else "the application", self.command(app, unit)))

    def held(self):
        """Every held application and unit, for the Host's status. An application's own hold has unit None."""
        out = []
        holders = [(app, None, have) for app, have in sorted(self.state["apps"].items())]
        holders += [(app, unit, u) for app, units in sorted(self.state["units"].items()) for unit, u in sorted(units.items())]
        for app, unit, u in holders:
            if isinstance(u, dict) and u.get("restore_failed"):
                out.append({"app": app, "unit": unit, "reason": u.get("held_reason") or "its %s could not be put back from its backup" % self.place_word(unit),
                            "backup_tried": u["restore_failed"], "command": self.command(app, unit), "said": self.held_text(app, unit)})
        return out

    def backups_of(self, app, unit=None):
        """The backups the Host took of the unit's folder, or of the application's data folder, newest first: each with the
        version it was taken under and before which update."""
        out = []
        for version, b in ((self.state["backups"].get(caller(app, unit) if unit else app)) or {}).items():
            if isinstance(b, dict) and isinstance(b.get("file"), str):
                out.append({"backup": os.path.basename(b["file"]), "file": b["file"], "taken_while": version, "before": b.get("before"),
                            "at": b.get("at")})
        tried = (self.holder(app, unit) or {}).get("restore_failed")
        if tried and not any(x["file"] == tried for x in out):
            out.append({"backup": os.path.basename(tried), "file": tried, "taken_while": None, "before": None, "at": None})
        out.sort(key=lambda x: (x["at"] or "", pkg_version_key(x["taken_while"])), reverse=True)
        return out

    def way_back(self, app, unit=None):
        """release-unit --preview, or release-app --preview: the held unit or application, each of its backups with what restoring
        it would lose, and a token for each that ties a release to what this showed."""
        u = self.holder(app, unit)
        if u is None:
            raise Refused("nothing", "%s has no unit %s on the Host's record" % (app, unit) if unit else "%s is not installed here" % app)
        if not u.get("restore_failed"):
            raise Refused("nothing", "%s%s is not held stopped for a %s that could not be put back, so there is nothing to release"
                          % (self.what(app, unit), " of %s" % app if unit else "", self.place_word(unit)))
        word, backups = self.place_word(unit), []
        for b in self.backups_of(app, unit):
            when = (", at %s" % b["at"]) if b["at"] else ""
            lose = ("Everything %s wrote to its %s since this backup was taken%s%s is lost: the %s is emptied and filled from "
                    "this backup." % (self.what(app, unit), word, " while %s was running" % b["taken_while"] if b["taken_while"] else "", when, word))
            if b["before"]:
                lose += " It was taken before the update to %s." % b["before"]
            if b["file"] != u["restore_failed"]:
                lose += " It is not the backup the Host tried (%s)." % os.path.basename(u["restore_failed"])
            row = dict(b, tried=b["file"] == u["restore_failed"], would_lose=lose)
            row["token"] = hashlib.sha256(json.dumps([app, unit, b["file"], lose, u["restore_failed"], u.get("held_reason")]).encode()).hexdigest()[:16]
            backups.append(row)
        return {"app": app, "unit": unit, "held": self.held_text(app, unit), "backup_tried": u["restore_failed"], "backups": backups,
                "then": "python -m oap_host %s --backup NAME --confirm TOKEN --by \"Your Name\"" % self.verb(app, unit),
                "as_is": ("python -m oap_host %s --as-is --by \"Your Name\": when the %s was put back by hand; nothing is restored, and "
                          "%s is still released only once it passes its health check" % (self.verb(app, unit), word,
                                                                                         "the unit" if unit else "the application"))}

    def hold(self, app, unit, backup, why, report=True):
        """The unit or application stays held, stopped, now with the backup tried and the reason; reported (and so audited) in
        the words every place shows. A job that holds an application reports it in its own report (report=False)."""
        u = self.holder(app, unit)
        if unit:
            self.stop(app, unit, u)
            u.update(restore_failed=backup, held_reason=why, running=False)
        else:
            if self.host.runs_a_service(app):
                self.host.service("stop", self.host.unit(app, u["version"]))
            u.update(restore_failed=backup, held_reason=why)
        self.host.save()
        if report:
            self.said(app, unit, False, self.held_text(app, unit))
        self.host.save()

    def said(self, app, unit, ok, reason):
        """A report of a hold or a release: a unit's, or the application's own (step release)."""
        if unit:
            self.say(app, unit, "running" if ok else "stopped", "ok" if ok else "failed", reason)
            return
        have = self.state["apps"].get(app) or {}
        self.host.report(app=app, version=have.get("version"), sha256=have.get("sha256"), action="update", result="ok" if ok else "failed",
                         step="release", reason=reason, left_behind=[])

    def put_back(self, app, unit, file):
        """The root step that puts the folder back from a backup: whether it worked."""
        if unit:
            return self.host.run("unit_restore", caller(app, unit), file).returncode == 0
        return self.host.run("data_restore", app, file).returncode == 0

    def start_held(self, app, unit, u):
        """Starts the held unit, or the application's installed version, and checks its health. Raises with it stopped."""
        have = self.state["apps"].get(app) or {}
        if self.host.files.failed(app):
            raise UnitFailed("start", self.host.files.failed(app)["said"])
        if not unit:
            if not self.host.runs_a_service(app):
                return
            service = self.host.unit(app, have["version"])
            if not self.host.service("start", service):
                raise UnitFailed("start", "%s %s would not start%s" % (app, have["version"], self.host.because()))
            if self.host.run("health", app, have["version"]).returncode != 0:
                self.host.service("stop", service)
                raise UnitFailed("health", "%s %s did not pass its health check" % (app, have["version"]))
            return
        kind = (have.get("unit_kinds") or {}).get(u.get("kind"))
        if kind is None:
            raise UnitFailed("unit", "the version of %s installed declares no unit kind %s" % (app, u.get("kind")))
        memory = kind["runtime"]["memory_mb"]
        used = self.memory_running(but=(app, unit))
        if used + memory > self.total_mb():
            raise UnitFailed("unit", "%s would take %d MB, and this server's units have %d MB of the %d MB allowed" % (unit, memory, used, self.total_mb()))
        self.start(app, have["version"], unit, u, kind)

    def release(self, app, unit, by, backup=None, confirm=None, as_is=False):
        """Puts a held unit's folder, or a held application's data folder (unit None), back from the backup the administrator
        chose, as --preview showed it, starts it on the application's installed version and releases it only when it passes its
        health check. Answers what was done, or raises Refused with it still held. The caller holds the Host's lock and journals
        the attempt."""
        view = self.way_back(app, unit)
        u = self.holder(app, unit)
        word, verb = self.place_word(unit), self.verb(app, unit)
        chosen = None
        if not as_is:
            if not backup or not confirm:
                raise Refused("confirm", "run %s --preview, choose a backup, and pass it as --backup NAME with its --confirm TOKEN and "
                                         "--by NAME" % verb)
            chosen = next((b for b in view["backups"] if backup in (b["backup"], b["file"])), None)
            if chosen is None:
                raise Refused("backup", "%s has no backup %s; %s --preview lists them" % (self.what(app, unit), backup, verb))
            if confirm != chosen["token"]:
                raise Refused("confirm", "that token is not the one --preview gives for %s now: run %s --preview again" % (chosen["backup"], verb))
        tried = chosen["file"] if chosen else u["restore_failed"]
        done = {"app": app, "unit": unit, "backup": chosen["file"] if chosen else None, "restored": False, "by": by}
        if chosen is not None:
            if not self.put_back(app, unit, chosen["file"]):
                self.hold(app, unit, tried, "its %s could not be put back from %s again, when %s tried" % (word, chosen["backup"], by))
                raise Refused("release", "%s. Choose another backup, or put the %s back by hand and release it with --as-is"
                              % (self.held_text(app, unit), word))
            done["restored"] = True
        version = (self.state["apps"].get(app) or {}).get("version")
        try:
            self.start_held(app, unit, u)
        except (Refused, Away) as e:
            reason = getattr(e, "reason", None) or str(e)
            self.hold(app, unit, tried, "%s%s, so it was not released, when %s tried" % (
                "its %s was put back from %s, but " % (word, chosen["backup"]) if chosen else "", reason, by))
            raise Refused("release", self.held_text(app, unit))
        u.pop("restore_failed", None)
        u.pop("held_reason", None)
        if unit:
            self.state["unit_refused"].get(app, {}).pop(unit, None)
        self.host.save()
        self.said(app, unit, True, "%s released %s %s; it is running on %s and passed its health check" % (
            by, self.what(app, unit), "after its %s was put back from %s" % (word, chosen["backup"]) if chosen else
            "and said its %s is as it should be, so nothing was restored" % word, version))
        self.host.save()
        return done

    def removed_with(self, app):
        """The application is removed: each unit stopped and its folder left behind, each reported."""
        left = []
        for name, u in sorted(self.mine(app).items()):
            self.stop(app, name, u)
            if self.host.swarm is not None and not u.get("removed"):
                self.host.swarm.unit_removed(app, name)
            kept = self.kept(app, name)
            left.extend(kept)
            if not u.get("removed"):
                self.say(app, name, "removed", "ok", "the application was removed; the unit's %s is kept" % self.word(), action="remove",
                         left=kept)
            try:
                os.unlink(self.kept_keys(app, name))
            except OSError:
                pass
        self.state["units"].pop(app, None)
        self.state["unit_refused"].pop(app, None)
        return left

    # ------------------------------------------------------------------------------------------- relay
    def relay_callers(self, app, asked, rows, judge):
        """The relay list's units for one application: each unit the Host knows and has not removed, with its own token,
        account and the addresses approved for it alone, judged against what the sealed manifest's for allows its kind."""
        out, refused = {}, []
        mine = self.mine(app)
        for r in rows:
            unit = r.get("unit")
            if not unit:
                continue
            u = mine.get(unit)
            if not u or u.get("removed") or not u.get("kind"):
                refused.append("the record approves %s for the unit %s, and %s runs no unit of that name" % (r["address"], unit, app))
                continue
            kind = u["kind"]
            narrowed = {"outside": [e for e in asked.get("outside") or [] if kind in (e.get("for") or [])],
                        "outside_purposes": [e for e in asked.get("outside_purposes") or [] if kind in (e.get("for") or [])]}
            addresses, why = judge(app, narrowed, [dict(r, unit=None)])
            if why:
                refused.extend("%s (for the %s unit %s)" % (w, kind, unit) for w in why)
            entry = out.setdefault(unit, dict({"token": self.host.relay_token(caller(app, unit)), "addresses": []},
                                              **self.host.unit_caller_entry(app, unit, unit_account(app, unit))))
            entry["addresses"] = sorted(entry["addresses"] + addresses, key=lambda a: a["address"])
        for unit, u in mine.items():
            if not u.get("removed") and u.get("kind") and unit not in out:
                out[unit] = dict({"token": self.host.relay_token(caller(app, unit)), "addresses": []},
                                 **self.host.unit_caller_entry(app, unit, unit_account(app, unit)))
        return out, refused
