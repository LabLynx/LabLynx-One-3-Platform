# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A stand-in for the provisioning service the Swarm driver asks, so the driver is tested end to end with nothing started.

It is a small HTTP server on the loopback address, at a port the system picks, speaking the API oap_host/provisioner.py
describes. It runs nothing: it keeps volumes, secrets, services, address records and backups as rows in memory, and
records every request in order. What makes it worth testing against is that it refuses, as the real service must,
anything outside the one shape an application may run in: an image that is not one of the server's runner images, a
published port, another network, another mount, an added capability, a root user or a user that changes between
versions, a key other than the application's own, an unknown key, a server other than its own, a name that is not
one of that server's applications, or a stack service joined to an application's network other than the front, the API
and the relay (so never the database or the Host). It takes the runner's forwarder's two names, OAP_RELAY_LOCAL and
OAP_RELAY_TARGET (provisioner.py, RELAY_ENV), and refuses one without the other, a TARGET that is not the relay service
(for an application) or the unit's own gateway (for a unit), a LOCAL off the loopback, and an OAP_RELAY_URL naming another
address than LOCAL. So a Host that asked for more would fail here before it failed anywhere else.

For units (provisioner.py, UNITS) it refuses a unit's service that joins any network but its own (so never its
application's, the platform's, the database's or another unit's), mounts anything but its application's code read-only
and its own volume, publishes a port, takes another unit's secret or the application's key, holds a key in its
environment, takes its own gateway's key, runs as a user id outside the server's unit range, as another unit's, as an
application's or as a different one across versions, or names a relay other than its own gateway; and a gateway with any
list but the fixed one (the unit to the API, the relay and its own application's service, and that service to the unit),
another image, another network, another user, a mount, a port, or any secret but its own unit's gateway key. A unit's network is not removed while its service or
gateway remain, nor an application's while a gateway is on it, and a unit's secret cannot be made or removed through the
application's route or another unit's.

    python provisioner_stand_in.py [--port N]       serve it by hand, with the settings below, until stopped

A test sets .down to make it answer 503, .unhealthy to make a version's health check fail, .failing_backups to make a
backup fail (an application's name, or <app>--<unit> for a unit's volume), and .resolves to say whether an address record
resolves yet. .unhealthy also takes a unit's instance, <app>--<version>--<unit>.
"""
import base64
import json
import hashlib
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVER = "client-one"
CREDENTIAL = "the-hosts-provisioning-credential"
CODE_VOLUME = "client-one-host-code"
RELAY = "client-one-relay:8719"         # the stack's relay service, on each application's network
CODE_PATH, DATA_PATH = "/runner/app", "/runner/data"
RUNNERS = [
    {"language": "python", "version": "3.11.9", "image": "registry.example.test/oap-runner-python@sha256:" + "1" * 64},
    {"language": "python", "version": "3.12.7", "image": "registry.example.test/oap-runner-python@sha256:" + "2" * 64},
    {"language": "node", "version": "22.11.0", "image": "registry.example.test/oap-runner-node@sha256:" + "3" * 64},
]
CEILING = {"memory_mb": 2048, "tasks": 512, "cpus": 2.0}
# Names the stack's own services hold, which no application may take.
STACK_NAMES = {"api", "worker", "admin", "web", "front", "db", "postgres", "backup", "host", "relay", "oap-host", "lablynx-oap"}
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
VERSION = re.compile(r"^\d+\.\d+\.\d+$")
ARCHIVE = re.compile(r"^[A-Za-z0-9._-]+\.tar\.gz$")
USER = re.compile(r"^(\d+):(\d+)$")
SPEC_KEYS = {"app", "version", "image", "user", "read_only_root", "no_new_privileges", "cap_drop", "cap_add", "ports", "networks",
             "mounts", "secrets", "env", "limits", "health", "relay", "reached_by", "replicas"}
# The stack services an application's network is joined to, and the only ones it may be (provisioner.REACHED_BY).
REACHED_BY = ("front", "api", "relay")
# Units (provisioner.py, UNITS): the gateway image on the runner list, and the user id range provisioning gives units.
GATEWAY = {"role": "gateway", "image": "registry.example.test/oap-gateway@sha256:" + "4" * 64}
UNIT_USERS = {"first": 20000, "last": 20009}
UNIT_SPEC_KEYS = {"app", "unit", "kind", "version", "image", "user", "read_only_root", "no_new_privileges", "cap_drop", "cap_add",
                  "ports", "networks", "mounts", "secrets", "env", "limits", "health", "relay", "replicas"}
GATEWAY_KEYS = {"app", "unit", "image", "user", "read_only_root", "no_new_privileges", "cap_drop", "cap_add", "ports", "mounts",
                "secrets", "networks", "forward", "limits", "replicas"}
GATEWAY_PORTS = {"api": 7001, "relay": 7002, "app": 7003}
GATEWAY_CEILING = {"memory_mb": 64, "tasks": 64, "cpus": 0.25}
UNIT_TARGETS = ("oap_unit_secret", "oap_unit_keys")
GATEWAY_KEY_TARGET = "oap_gateway_key"
MASTER_KEY_FILE = "run/secrets/oap_unit_master_key"     # where the Host's service receives the master key, under its root


CORE_APP = "lablynx-one"
WRITE_LOCK_TARGET = "oap_write_lock"
WRITE_LOCK_ENV = "OAP_WRITE_LOCK_CREDENTIAL_FILE"
WRITE_LOCK_SECRET = "lablynxone_core_write_lock"      # the default name for the default stack


def write_lock_problem(app, lock, user, stack_secrets, env):
    """Why a service's second secret is not Core's write-lock credential as the one allowed shape gives it, or None. Only
    lablynx-one may have it; it is one existing stack secret, read-only and owned by the application's user."""
    if app != CORE_APP:
        return "the write-lock credential goes to Core's service and to no other"
    if len(lock) != 1:
        return "Core has its key and its write-lock credential, and no other secret"
    ref = lock[0]
    uid, _, gid = str(user).partition(":")
    if set(ref) != {"name", "target", "uid", "gid", "mode"} or ref["target"] != WRITE_LOCK_TARGET or ref["mode"] != 0o400 \
            or (str(ref["uid"]), str(ref["gid"])) != (uid, gid):
        return "Core's write-lock credential is read-only, owned by Core's user, at oap_write_lock"
    if ref["name"] not in stack_secrets:
        return "secret not found: %s" % ref["name"]
    if not isinstance(env, dict) or env.get(WRITE_LOCK_ENV) != "/run/secrets/" + WRITE_LOCK_TARGET:
        return "Core's env names its write-lock credential's file"
    return None


def subnet_of(app):
    """The subnet the stand-in gives an application's network: one of its own for each application."""
    n = int(hashlib.sha256(app.encode()).hexdigest()[:4], 16)
    return "10.%d.%d.0/24" % (100 + n % 100, n // 100 % 250)


LOOPBACK_ADDRESS = re.compile(r"^127\.\d{1,3}\.\d{1,3}\.\d{1,3}:(\d{1,5})$")


def relay_env_problem(env, target, whose):
    """What is wrong with the runner's forwarder's two names (provisioner.py, RELAY_ENV), or None. Neither is fine (a server
    with no relay); one without the other is not, because the runner starts its forwarder only with both; OAP_RELAY_TARGET
    must be TARGET, and OAP_RELAY_LOCAL a loopback address, the one OAP_RELAY_URL names where the env has it."""
    local, to, url = env.get("OAP_RELAY_LOCAL"), env.get("OAP_RELAY_TARGET"), env.get("OAP_RELAY_URL")
    if local is None and to is None:
        return "a relay address with no forwarder goes nowhere: OAP_RELAY_URL needs OAP_RELAY_LOCAL and OAP_RELAY_TARGET" if url else None
    if local is None or to is None:
        return "the runner's forwarder needs both OAP_RELAY_LOCAL and OAP_RELAY_TARGET, or neither"
    if to != target:
        return "%s forwarder carries relay calls to %s and nowhere else" % (whose, target)
    m = LOOPBACK_ADDRESS.match(local)
    if not m or not 1 <= int(m.group(1)) <= 65535:
        return "OAP_RELAY_LOCAL is a loopback address the runner's forwarder listens on"
    if url:
        named = url.rpartition("@")[2].split("/", 1)[0]
        if named != local:
            return "OAP_RELAY_URL names the address OAP_RELAY_LOCAL listens on"
    return None


class Answer(Exception):
    def __init__(self, status, message=""):
        super().__init__(message)
        self.status, self.message = status, message


class Provisioner:
    def __init__(self):
        self.lock = threading.Lock()
        self.reset()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self.handler())
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def reset(self):
        self.requests = []          # (method, path, body, status) in order
        self.volumes, self.secrets, self.services, self.records, self.backups, self.users = set(), {}, {}, {}, {}, {}
        self.networks = {}          # app: the stack services joined to its network, made with its first service
        # the stack's own secrets, made at provisioning and never through this API: name -> value. Core's write-lock
        # secret is one of them; the stand-in keeps a value only so a test can show it never reaches the Host.
        self.stack_secrets = {}
        self.restored = []
        # units: keyed by (app, unit)
        self.unit_volumes, self.unit_networks, self.unit_users, self.gateways, self.unit_backups = set(), set(), {}, {}, {}
        self.unit_services = {}     # instance: {"app", "unit", "spec", "replicas"}
        self.unit_restored = []     # (app, unit, archive, the unit's services running then)
        self.down, self.unhealthy, self.failing_backups, self.resolves = False, set(), set(), True
        self.runners = [dict(r, code_path=CODE_PATH, data_path=DATA_PATH) for r in RUNNERS]

    @property
    def base(self):
        return "http://127.0.0.1:%d/v1" % self.httpd.server_address[1]

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    # ------------------------------------------------------------------------------ reading
    def calls(self, method=None, part=""):
        return [(m, p, b) for m, p, b, s in self.requests if (method is None or m == method) and part in p and 200 <= s < 300]

    def refused(self):
        return [(m, p, b, s) for m, p, b, s in self.requests if s in (400, 403, 409, 422)]

    def first(self, method, part):
        """Where in the order of done requests the first one of this kind is, or None."""
        done = [(m, p) for m, p, _b, s in self.requests if 200 <= s < 300]
        return next((i for i, (m, p) in enumerate(done) if m == method and part in p), None)

    def mounting(self, volume):
        return sorted(i for i, s in self.services.items() if any(mt["source"] == volume for mt in s["spec"]["mounts"]))

    def state(self, instance):
        s = self.services.get(instance)
        if s is None:
            return "missing"
        if s["replicas"] == 0:
            return "stopped"
        return "unhealthy" if instance in self.unhealthy else "healthy"

    # ------------------------------------------------------------------------------ the rules
    def shape(self, app, instance, spec):
        """Why this service is outside the one allowed shape, or None."""
        if not isinstance(spec, dict):
            return "a service is an object"
        if set(spec) != SPEC_KEYS:
            extra, missing = sorted(set(spec) - SPEC_KEYS), sorted(SPEC_KEYS - set(spec))
            return "keys not allowed: %s; keys missing: %s" % (", ".join(extra) or "none", ", ".join(missing) or "none")
        version = spec["version"]
        if spec["app"] != app or not VERSION.match(str(version)) or instance != "%s--%s" % (app, version):
            return "the service is not named for this application's version"
        runner = next((r for r in self.runners if r["image"] == spec["image"]), None)
        if runner is None:
            return "%s is not one of this server's runner images" % spec["image"]
        user = USER.match(str(spec["user"]))
        if not user or int(user.group(1)) == 0 or int(user.group(2)) == 0:
            return "an application never runs as root"
        if self.users.get(app, spec["user"]) != spec["user"]:
            return "every version of an application runs as the same user"
        if spec["read_only_root"] is not True or spec["no_new_privileges"] is not True:
            return "the root filesystem is read-only and no new privileges are given"
        if spec["cap_drop"] != ["ALL"] or spec["cap_add"] != []:
            return "every capability is dropped and none is added"
        if spec["ports"] != []:
            return "an application publishes no port"
        if spec["networks"] != ["%s-app-%s" % (SERVER, app)]:
            return "an application joins its own network and no other"
        code = {"kind": "code", "source": CODE_VOLUME, "subpath": "%s/%s" % (app, version), "target": runner["code_path"], "read_only": True}
        data = {"kind": "data", "source": "%s-data-%s" % (SERVER, app), "target": runner["data_path"], "read_only": False}
        if spec["mounts"] != [code, data]:
            return "an application mounts its own code, read-only, and its own volume, and nothing else"
        if data["source"] not in self.volumes:
            return "the application's volume has not been made"
        secrets = spec["secrets"]
        if not isinstance(secrets, list) or not all(isinstance(x, dict) for x in secrets):
            return "an application has its own key as its one secret"
        lock = secrets[1:]
        if lock:
            problem = write_lock_problem(app, lock, spec["user"], self.stack_secrets, spec.get("env"))
            if problem:
                return problem
        elif isinstance(spec["env"], dict) and WRITE_LOCK_ENV in spec["env"]:
            return "only Core's service names the write-lock credential's file, and only with its secret"
        secrets = secrets[:1]
        if (len(secrets) != 1 or secrets[0].get("target") != "oap_api_key" or self.secrets.get(secrets[0].get("name")) != app
                or not str(secrets[0].get("name")).startswith(instance + "-key-")):
            return "an application has its own key as its one secret"
        env = spec["env"]
        if not isinstance(env, dict) or any(not isinstance(v, str) for v in env.values()) or "OAP_API_KEY" in env:
            return "the environment is plain text and never holds the key"
        limits = spec["limits"]
        if set(limits) != {"memory_mb", "tasks", "cpus"} or any(not isinstance(limits[k], (int, float)) or limits[k] <= 0 or limits[k] > CEILING[k] for k in limits):
            return "memory, process and CPU limits are set, within the server's ceiling"
        health = spec["health"]
        if not isinstance(health, dict) or not str(health.get("path", "")).startswith("/") or not isinstance(health.get("port"), int):
            return "the runner's health check needs the application's health path and port"
        if spec["relay"] != RELAY:
            return "the runner's forwarder carries relay calls to the server's relay and nowhere else"
        problem = relay_env_problem(env, RELAY, "an application's")
        if problem:
            return problem
        reached = spec["reached_by"]
        if not isinstance(reached, list) or len(reached) != len(set(map(str, reached))) or sorted(map(str, reached)) != sorted(REACHED_BY):
            return "an application's network is joined by the front, the API and the relay, and by no other stack service"
        if spec["replicas"] != 1:
            return "an application runs one task"
        return None

    def act(self, method, path, body):
        if self.down:
            raise Answer(503, "away")
        m = re.match(r"^/v1/servers/([^/]+)/apps/([^/]+)(/.*)?$", path)
        if not m:
            raise Answer(404, "no such route")
        server, app, rest = m.group(1), m.group(2), m.group(3) or ""
        if server != SERVER:
            raise Answer(403, "this credential is good for one server's applications and nothing else")
        if not NAME.match(app) or app in STACK_NAMES:
            raise Answer(403, "%s is not one of this server's applications" % app)
        volume = "%s-data-%s" % (SERVER, app)
        if rest == "/volume" and method == "PUT":
            self.volumes.add(volume)
            return 200, {"volume": volume}
        if rest == "/volume/backups" and method == "POST":
            archive = (body or {}).get("archive")
            if volume not in self.volumes or not ARCHIVE.match(str(archive)):
                raise Answer(422, "a backup names an archive of an existing volume")
            if app in self.failing_backups:
                raise Answer(422, "the backup did not finish")
            self.backups.setdefault(app, []).append(archive)
            return 201, {"archive": archive}
        if rest == "/volume/restore" and method == "POST":
            archive = (body or {}).get("archive")
            if archive not in self.backups.get(app, []):
                raise Answer(422, "there is no such backup")
            self.restored.append((app, archive, sorted(i for i, s in self.services.items() if s["app"] == app and s["replicas"])))
            return 200, {}
        m = re.match(r"^/secrets/([A-Za-z0-9._-]+)$", rest)
        if m and method == "PUT":
            if not m.group(1).startswith(app + "--"):
                raise Answer(403, "a secret is named for one of this application's versions")
            try:
                base64.b64decode((body or {}).get("data_base64", ""), validate=True)
            except (ValueError, TypeError):
                raise Answer(400, "a secret's data is base64")
            if self.secrets.get(m.group(1), app) != app:
                raise Answer(403, "that secret is one of a unit's")
            self.secrets[m.group(1)] = app
            return 201, {}
        if m and method == "DELETE":
            if self.secrets.get(m.group(1)) not in (None, app):
                raise Answer(403, "that secret is another application's")
            if m.group(1) not in self.secrets:
                raise Answer(404, "gone")
            del self.secrets[m.group(1)]
            return 204, None
        m = re.match(r"^/services/([A-Za-z0-9._-]+)(/scale)?$", rest)
        if m:
            instance = m.group(1)
            if not instance.startswith(app + "--"):
                raise Answer(403, "a service is named for one of this application's versions")
            if method == "PUT" and not m.group(2):
                why = self.shape(app, instance, body)
                if why:
                    raise Answer(422, why)
                self.users[app] = body["user"]
                self.services[instance] = {"app": app, "spec": body, "replicas": 1}
                self.networks[app] = sorted(body["reached_by"])
                return 200, {"state": self.state(instance)}
            if method == "POST" and m.group(2):
                if instance not in self.services:
                    raise Answer(409, "there is no such service")
                replicas = (body or {}).get("replicas")
                if replicas not in (0, 1):
                    raise Answer(422, "an application runs one task or none")
                self.services[instance]["replicas"] = replicas
                return 200, {"state": self.state(instance)}
            if method == "GET":
                return 200, {"state": self.state(instance)}
            if method == "DELETE":
                if instance not in self.services:
                    raise Answer(404, "gone")
                del self.services[instance]
                return 204, None
        if rest == "/network" and method == "GET":
            return 200, {"name": SERVER + "-app-" + app, "subnet": subnet_of(app), "reached_by": self.networks.get(app, [])}
        m = re.match(r"^/units/([^/]+)(/.*)?$", rest)
        if m:
            return self.act_unit(method, app, m.group(1), m.group(2) or "", body)
        if rest == "/network" and method == "DELETE":
            if any(s["app"] == app for s in self.services.values()) or any(a == app for a, _u in self.gateways):
                raise Answer(409, "an application's network is removed only once none of its services remain")
            if app not in self.networks:
                raise Answer(404, "gone")
            del self.networks[app]
            return 204, None
        if rest == "/dns":
            if method == "PUT":
                name = str((body or {}).get("name") or "")
                if not name or "*" in name:
                    raise Answer(422, "a record names one host and never a wildcard")
                self.records[app] = name
                return 201, {}
            if method == "GET":
                if app not in self.records:
                    raise Answer(404, "no record")
                return 200, {"name": self.records[app], "resolves": self.resolves}
            if method == "DELETE":
                if app not in self.records:
                    raise Answer(404, "gone")
                del self.records[app]
                return 204, None
        raise Answer(404, "no such route")

    # ------------------------------------------------------------------------------ units
    def unit_state(self, instance):
        s = self.unit_services.get(instance)
        if s is None:
            return "missing"
        if s["replicas"] == 0:
            return "stopped"
        return "unhealthy" if instance in self.unhealthy else "healthy"

    def unit_shape(self, app, unit, instance, spec):
        """Why this unit's service is outside the one shape a unit runs in, or None."""
        if not isinstance(spec, dict):
            return "a unit's service is an object"
        if set(spec) != UNIT_SPEC_KEYS:
            extra, missing = sorted(set(spec) - UNIT_SPEC_KEYS), sorted(UNIT_SPEC_KEYS - set(spec))
            return "keys not allowed: %s; keys missing: %s" % (", ".join(extra) or "none", ", ".join(missing) or "none")
        version = spec["version"]
        if spec["app"] != app or spec["unit"] != unit or not VERSION.match(str(version)) or instance != "%s--%s--%s" % (app, version, unit):
            return "the service is not named for this unit's version"
        if not NAME.match(str(spec["kind"])):
            return "a unit names its kind"
        runner = next((r for r in self.runners if r["image"] == spec["image"]), None)
        if runner is None:
            return "%s is not one of this server's runner images" % spec["image"]
        if spec["user"] in self.users.values():
            return "a unit never runs as an application's user"
        user = USER.match(str(spec["user"]))
        if not user or user.group(1) != user.group(2) or not UNIT_USERS["first"] <= int(user.group(1)) <= UNIT_USERS["last"]:
            return "a unit runs as a user id of its own from this server's unit range"
        held = next((k for k, v in self.unit_users.items() if v == spec["user"] and k != (app, unit)), None)
        if held:
            return "that user id is another unit's"
        if self.unit_users.get((app, unit), spec["user"]) != spec["user"]:
            return "every version of a unit runs as the same user"
        if spec["read_only_root"] is not True or spec["no_new_privileges"] is not True:
            return "the root filesystem is read-only and no new privileges are given"
        if spec["cap_drop"] != ["ALL"] or spec["cap_add"] != []:
            return "every capability is dropped and none is added"
        if spec["ports"] != []:
            return "a unit publishes no port"
        own_net = "%s-unit-%s--%s" % (SERVER, app, unit)
        if spec["networks"] != [own_net]:
            return "a unit joins its own network and no other: never its application's, the platform's or the database's"
        if own_net not in {"%s-unit-%s--%s" % (SERVER, a, u) for a, u in self.unit_networks}:
            return "the unit's network has not been made"
        code = {"kind": "code", "source": CODE_VOLUME, "subpath": "%s/%s" % (app, version), "target": runner["code_path"], "read_only": True}
        data = {"kind": "data", "source": "%s-data-%s--%s" % (SERVER, app, unit), "target": runner["data_path"], "read_only": False}
        if spec["mounts"] != [code, data]:
            return "a unit mounts its application's code, read-only, and its own volume, and nothing else"
        if (app, unit) not in self.unit_volumes:
            return "the unit's volume has not been made"
        secrets = spec["secrets"]
        if (not isinstance(secrets, list) or [s.get("target") for s in secrets if isinstance(s, dict)] != list(UNIT_TARGETS)
                or any(self.secrets.get(s.get("name")) != (app, unit) for s in secrets)
                or [str(s.get("name")).startswith("%s--%s-%s-" % (app, unit, what)) for s, what in zip(secrets, ("secret", "keys"))] != [True, True]):
            return "a unit has its own secret and its own keys as its two secrets, and never another's or its gateway's key"
        env = spec["env"]
        if not isinstance(env, dict) or any(not isinstance(v, str) for v in env.values()) or {"OAP_API_KEY", "OAP_UNIT_KEYS"} & set(env):
            return "the environment is plain text and never holds a key"
        limits = spec["limits"]
        if set(limits) != {"memory_mb", "tasks", "cpus"} or any(not isinstance(limits[k], (int, float)) or limits[k] <= 0 or limits[k] > CEILING[k] for k in limits):
            return "memory, process and CPU limits are set, within the server's ceiling"
        health = spec["health"]
        if not isinstance(health, dict) or not str(health.get("path", "")).startswith("/") or not isinstance(health.get("port"), int):
            return "the runner's health check needs the unit's health path and port"
        own_gateway = "%s-gw-%s--%s:%d" % (SERVER, app, unit, GATEWAY_PORTS["relay"])
        if spec["relay"] != own_gateway:
            return "a unit's forwarder carries relay calls to its own gateway and nowhere else"
        problem = relay_env_problem(env, own_gateway, "a unit's")
        if problem:
            return problem
        if spec["replicas"] != 1:
            return "a unit runs one task"
        return None

    def gateway_shape(self, app, unit, spec):
        """Why this gateway is outside the one shape, with the fixed list, or None."""
        if not isinstance(spec, dict) or set(spec) != GATEWAY_KEYS:
            return "a gateway has exactly the gateway's keys"
        if spec["app"] != app or spec["unit"] != unit:
            return "the gateway is not named for this unit"
        if spec["image"] != GATEWAY["image"]:
            return "%s is not this server's gateway image" % spec["image"]
        if spec["user"] != self.unit_users.get((app, unit)):
            return "a gateway runs as its unit's own user"
        if (spec["read_only_root"] is not True or spec["no_new_privileges"] is not True or spec["cap_drop"] != ["ALL"] or spec["cap_add"] != []
                or spec["ports"] != [] or spec["mounts"] != []):
            return "a gateway is read-only, drops every capability, publishes nothing and mounts nothing"
        secrets = spec["secrets"]
        if (not isinstance(secrets, list) or len(secrets) != 1 or not isinstance(secrets[0], dict)
                or set(secrets[0]) != {"name", "target"} or secrets[0]["target"] != GATEWAY_KEY_TARGET
                or self.secrets.get(secrets[0]["name"]) != (app, unit)
                or not str(secrets[0]["name"]).startswith("%s--%s-gateway-" % (app, unit))):
            return "a gateway holds one secret, its own unit's gateway key, and no other"
        if spec["networks"] != ["%s-unit-%s--%s" % (SERVER, app, unit), "%s-app-%s" % (SERVER, app)]:
            return "a gateway joins its unit's network and its application's, and no other"
        apps = [i for i, s in self.services.items() if s["app"] == app]
        units = [i for i, s in self.unit_services.items() if (s["app"], s["unit"]) == (app, unit)]
        fwd = spec["forward"]
        if not isinstance(fwd, list) or len(fwd) != 4 or not all(isinstance(f, dict) for f in fwd):
            return "a gateway carries the fixed list and nothing else"
        to_app, to_unit = fwd[2], fwd[3]
        want = [{"from": "unit", "listen": GATEWAY_PORTS["api"], "to": "api"},
                {"from": "unit", "listen": GATEWAY_PORTS["relay"], "to": "relay"},
                {"from": "unit", "listen": GATEWAY_PORTS["app"], "to": "app", "service": to_app.get("service"), "port": to_app.get("port")},
                {"from": "app", "listen": to_unit.get("port"), "to": "unit", "service": to_unit.get("service"), "port": to_unit.get("port")}]
        if fwd != want:
            return "a gateway carries the unit to the API, the relay and its application's service, and its application's service to the unit, and nothing else"
        if not any(to_app["service"] == "%s-%s" % (SERVER, i) for i in apps) or not isinstance(to_app["port"], int):
            return "a gateway reaches only its own application's service"
        if not any(to_unit["service"] == "%s-%s" % (SERVER, i) for i in units) or not isinstance(to_unit["port"], int):
            return "a gateway reaches only its own unit"
        limits = spec["limits"]
        if not isinstance(limits, dict) or set(limits) != set(GATEWAY_CEILING) or any(
                not isinstance(limits[k], (int, float)) or limits[k] <= 0 or limits[k] > GATEWAY_CEILING[k] for k in limits):
            return "a gateway's limits are set, within the gateway's ceiling"
        if spec["replicas"] != 1:
            return "a gateway runs one task"
        return None

    def act_unit(self, method, app, unit, rest, body):
        if not NAME.match(unit) or "--" in unit:
            raise Answer(403, "%s is not a unit's name" % unit)
        key = (app, unit)
        if rest == "/volume" and method == "PUT":
            self.unit_volumes.add(key)
            return 200, {"volume": "%s-data-%s--%s" % (SERVER, app, unit)}
        if rest == "/volume/backups" and method == "POST":
            archive = (body or {}).get("archive")
            if key not in self.unit_volumes or not ARCHIVE.match(str(archive)):
                raise Answer(422, "a backup names an archive of an existing volume")
            if "%s--%s" % key in self.failing_backups:
                raise Answer(422, "the backup did not finish")
            self.unit_backups.setdefault(key, []).append(archive)
            return 201, {"archive": archive}
        if rest == "/volume/restore" and method == "POST":
            archive = (body or {}).get("archive")
            if archive not in self.unit_backups.get(key, []):
                raise Answer(422, "there is no such backup")
            self.unit_restored.append((app, unit, archive, sorted(i for i, s in self.unit_services.items()
                                                                   if (s["app"], s["unit"]) == key and s["replicas"])))
            return 200, {}
        if rest == "/network":
            if method == "PUT":
                self.unit_networks.add(key)
                return 200, {"name": "%s-unit-%s--%s" % (SERVER, app, unit), "internal": True}
            if method == "DELETE":
                if key in self.gateways or any((s["app"], s["unit"]) == key for s in self.unit_services.values()):
                    raise Answer(409, "a unit's network is removed only once its service and its gateway are gone")
                if key not in self.unit_networks:
                    raise Answer(404, "gone")
                self.unit_networks.discard(key)
                return 204, None
        m = re.match(r"^/secrets/([A-Za-z0-9._-]+)$", rest)
        if m and method == "PUT":
            if not m.group(1).startswith("%s--%s-" % key):
                raise Answer(403, "a unit's secret is named for that unit")
            try:
                base64.b64decode((body or {}).get("data_base64", ""), validate=True)
            except (ValueError, TypeError):
                raise Answer(400, "a secret's data is base64")
            if self.secrets.get(m.group(1), key) != key:
                raise Answer(403, "that secret is another's")
            self.secrets[m.group(1)] = key
            return 201, {}
        if m and method == "DELETE":
            if self.secrets.get(m.group(1)) not in (None, key):
                raise Answer(403, "that secret is another's")
            if m.group(1) not in self.secrets:
                raise Answer(404, "gone")
            del self.secrets[m.group(1)]
            return 204, None
        if rest == "/gateway":
            if method == "PUT":
                why = self.gateway_shape(app, unit, body)
                if why:
                    raise Answer(422, why)
                self.gateways[key] = body
                return 200, {}
            if method == "DELETE":
                if key not in self.gateways:
                    raise Answer(404, "gone")
                del self.gateways[key]
                return 204, None
        m = re.match(r"^/services/([A-Za-z0-9._-]+)(/scale)?$", rest)
        if m:
            instance = m.group(1)
            if not (instance.startswith(app + "--") and instance.endswith("--" + unit)):
                raise Answer(403, "a unit's service is named for one of that unit's versions")
            if method == "PUT" and not m.group(2):
                why = self.unit_shape(app, unit, instance, body)
                if why:
                    raise Answer(422, why)
                self.unit_users[key] = body["user"]
                self.unit_services[instance] = {"app": app, "unit": unit, "spec": body, "replicas": 1}
                return 200, {"state": self.unit_state(instance)}
            if method == "POST" and m.group(2):
                if instance not in self.unit_services:
                    raise Answer(409, "there is no such service")
                replicas = (body or {}).get("replicas")
                if replicas not in (0, 1):
                    raise Answer(422, "a unit runs one task or none")
                self.unit_services[instance]["replicas"] = replicas
                return 200, {"state": self.unit_state(instance)}
            if method == "GET":
                return 200, {"state": self.unit_state(instance)}
            if method == "DELETE":
                if instance not in self.unit_services:
                    raise Answer(404, "gone")
                del self.unit_services[instance]
                return 204, None
        raise Answer(404, "no such route")

    def handler(self):
        provisioner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def answer(self, method):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else None
                except ValueError:
                    body = None
                with provisioner.lock:
                    try:
                        if self.headers.get("Authorization") != "Bearer " + CREDENTIAL:
                            raise Answer(401, "no valid credential")
                        status, out = provisioner.act(method, self.path, body)
                    except Answer as e:
                        status, out = e.status, {"message": e.message}
                    provisioner.requests.append((method, self.path, body, status))
                data = b"" if out is None else json.dumps(out).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if data:
                    self.wfile.write(data)

            def do_GET(self):
                self.answer("GET")

            def do_PUT(self):
                self.answer("PUT")

            def do_POST(self):
                self.answer("POST")

            def do_DELETE(self):
                self.answer("DELETE")

        return Handler


def settings(provisioner, **more):
    """The Swarm driver's part of host.json for a server provisioned by this stand-in."""
    return dict({"server": SERVER, "api_base": provisioner.base, "key_file": "etc/oap-host/provisioner.key",
                 "runners": [dict(r, code_path=CODE_PATH, data_path=DATA_PATH) for r in RUNNERS] + [dict(GATEWAY)],
                 "unit_users": dict(UNIT_USERS), "unit_master_key_file": MASTER_KEY_FILE, "code_volume": CODE_VOLUME,
                 "relay": RELAY, "health_wait_seconds": 0.3, "dns_wait_seconds": 0.3, "poll_seconds": 0.02}, **more)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=0)
    port = ap.parse_args().port
    p = Provisioner()
    if port:
        p.httpd.server_close()
        p.httpd = ThreadingHTTPServer(("127.0.0.1", port), p.handler())
    print("serving at %s, credential %s" % (p.base, CREDENTIAL))
    p.httpd.serve_forever()
