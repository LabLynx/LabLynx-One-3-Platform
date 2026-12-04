# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What the Host asks of the provisioning service under the Swarm driver, and nothing more.

On a client's server the Host holds no Swarm manager rights and no Docker socket. Every step that starts, changes or
stops something of an application's is a request to the provisioning service that set the server up, which carries it
out, and refuses anything outside the one shape an application may run in. The Host's credential is good for that one
server's applications and nothing else. This module is the whole of that conversation: if a request is not here, the
Host does not make it.

Every request is JSON, sent with the Host's credential as a bearer token, to an address under

    {api_base}/servers/{server}/apps/{app}

and is safe to repeat: making what exists, or removing what is gone, is done. {instance} is APP--VERSION.

    PUT    .../volume                     {}                         make the application's own volume if it is missing
    POST   .../volume/backups             {"archive": NAME}          back the volume up into the Host's backup store
    POST   .../volume/restore             {"archive": NAME}          put the volume back from that archive
    PUT    .../secrets/{secret}           {"data_base64": TEXT}      make one secret, its key; a secret never changes
    DELETE .../secrets/{secret}                                      remove it
    PUT    .../services/{instance}        SERVICE                    make or change one version's service (below), which the
                                                                     web front reaches as service_name(server, instance)
    POST   .../services/{instance}/scale  {"replicas": 0 | 1}        stop it, keeping it, or start it again
    GET    .../services/{instance}                                   {"state": starting|healthy|unhealthy|stopped|missing}
    DELETE .../services/{instance}                                   remove it
    PUT    .../dns                        {"name": HOST}             make the application's address record
    GET    .../dns                                                   {"name": HOST, "resolves": true | false}
    DELETE .../dns                                                   remove it
    GET    .../network                                               {"name": network_of(server, app), "subnet": CIDR,
                                                                     "reached_by": [ROLE, ...]}: the subnet the application's own
                                                                     network gives its tasks, which the relay's list names so the
                                                                     relay opens nothing for a connection from anywhere else, and
                                                                     the stack services joined to it
    DELETE .../network                                               once none of the application's services remain: take the
                                                                     stack services in REACHED_BY off the network and remove it;
                                                                     409 while a service of the application is left

THE APPLICATION'S NETWORK. The provisioning service makes network_of(server, app) when the application's first service
is made, and joins to it the stack services the SERVICE's "reached_by" names, which are always exactly REACHED_BY: the
web front (which reaches the application), the platform's API and the relay (which the application reaches). It joins
nothing else: never the database, the Host, the worker, Admin or another application, so a request naming any other
is refused. The stack file cannot name these networks, because they exist only once an application does; the
provisioning service keeps the three joined for as long as the network exists, including after the stack itself is
deployed again. The Host asks for the network's removal when the application is removed.

SERVICE, the one shape an application runs in. Every key is required and the provisioning service refuses any other:

    {"app": APP, "version": VERSION,
     "image": "<registry>/<name>@sha256:<64 hex>",          a runner image from the server's runner list, by digest
     "user": "UID:GID",                                     not root, the same for every version of the application
     "read_only_root": true, "no_new_privileges": true, "cap_drop": ["ALL"], "cap_add": [],
     "ports": [],                                           nothing published
     "networks": [network_of(server, app)],                 the application's own network and no other
     "mounts": [{"kind": "code", "source": CODE_VOLUME, "subpath": "APP/VERSION", "target": RUNNER code_path,
                 "read_only": true},
                {"kind": "data", "source": volume_of(server, app), "target": RUNNER data_path, "read_only": false}],
     "secrets": [{"name": SECRET, "target": "oap_api_key"}],     the application's own key, alone; for lablynx-one (Core)
                                                            alone, one more: WRITE_LOCK (below)
     "env": {"OAP_APP": ..., ...},                          the names the service driver gives, without the key, and the
                                                            runner's forwarder's two (RELAY_ENV, below)
     "limits": {"memory_mb": N, "tasks": N, "cpus": X},
     "health": {"path": "/healthz", "port": N},
     "relay": RELAY,                                        where the runner's local forwarder carries relay calls
     "reached_by": ["front", "api", "relay"],               the stack services joined to the application's network, always
                                                            exactly REACHED_BY (above)
     "replicas": 1}

WRITE_LOCK, Core's write-lock credential (#111 R72 (1), swarm.py write_lock_ref): an existing secret of the stack's, which
the Host names and never makes, reads or removes, attached read-only to the lablynx-one service and to no other:

    {"name": swarm.core_write_lock_secret (default <stack>_core_write_lock), "target": "oap_write_lock",
     "uid": UID, "gid": GID, "mode": 256}                   0400, owned by the application's user

with OAP_WRITE_LOCK_CREDENTIAL_FILE=/run/secrets/oap_write_lock in Core's env and in no other's. Where the secret does
not exist the provisioning service refuses, naming it; the Host then starts Core without it and says so in its report.

The runner image reads the secret at /run/secrets/oap_api_key and hands it to the application as OAP_API_KEY, starts it
at the entry point the service template uses, and carries connections to its local relay address to RELAY and nowhere
else. So a package runs unchanged under either driver.

RELAY_ENV, what the runner's forwarder is told. The runner image starts its forwarder only when both names are set, so
the Host sets both in the env of every service it asks for, application or unit, whenever the server has a relay
(relay_port in host.json):

    OAP_RELAY_LOCAL    RELAY_LOCAL_HOST:relay_port, the loopback address the forwarder listens on: the same address
                       OAP_RELAY_URL names under the service driver, so an application's relay address does not change
    OAP_RELAY_TARGET   where the forwarder carries those connections, and nowhere else: RELAY for an application's
                       service; for a unit's, its own gateway's relay entry, GATEWAY:GATEWAY_RELAY_PORT

Each equals what the same request says elsewhere: OAP_RELAY_TARGET is the request's "relay", and where the env has
OAP_RELAY_URL its address is OAP_RELAY_LOCAL. The provisioning service refuses a service whose OAP_RELAY_TARGET is
anything else, one of the two names without the other, or an OAP_RELAY_LOCAL off the loopback.

UNITS (a network and a gateway per unit). A unit is a service the
application asked for through the platform's API, one per team. Each unit has, under .../units/{unit}:

    PUT    .../units/{unit}/volume               {}                  make the unit's own volume, unit_volume_of(server, app,
                                                                     unit), if it is missing; kept for every version and after
                                                                     the unit is removed
    POST   .../units/{unit}/volume/backups       {"archive": NAME}   back it up, as a one-off task from the unit's runner image,
                                                                     into the Host's backup store
    POST   .../units/{unit}/volume/restore       {"archive": NAME}   put it back from that archive, with the unit stopped
    PUT    .../units/{unit}/network              {}                  make the unit's own internal network, unit_network_of(server,
                                                                     app, unit), joined by nothing but the unit and its gateway
    DELETE .../units/{unit}/network                                  remove it; 409 while the unit's service or gateway remain
    PUT    .../units/{unit}/secrets/{secret}     {"data_base64": T}  one secret of that unit's alone, named <app>--<unit>-...; a
                                                                     secret never changes
    DELETE .../units/{unit}/secrets/{secret}                         remove it
    PUT    .../units/{unit}/services/{instance}  UNIT_SERVICE        make one version's service of the unit; {instance} is
                                                                     APP--VERSION--UNIT
    POST   .../units/{unit}/services/{instance}/scale {"replicas": 0 | 1}
    GET    .../units/{unit}/services/{instance}                      {"state": ...}, as for an application's service
    DELETE .../units/{unit}/services/{instance}                      remove it
    PUT    .../units/{unit}/gateway              GATEWAY             make or change the unit's gateway (below)
    DELETE .../units/{unit}/gateway                                  remove it

UNIT_SERVICE, the one shape a unit runs in. Every key is required and the provisioning service refuses any other:

    {"app": APP, "unit": UNIT, "kind": KIND, "version": VERSION,
     "image": a runner image from the server's runner list, by digest,
     "user": "UID:UID",                                     from the server's unit user range (the Host's swarm.unit_users,
                                                            set at provisioning), the same for every version of the unit,
                                                            held by no other unit and never the application's own user
     "read_only_root": true, "no_new_privileges": true, "cap_drop": ["ALL"], "cap_add": [],
     "ports": [],                                           nothing published
     "networks": [unit_network_of(server, app, unit)],      the unit's own network and no other: never the application's,
                                                            the platform's or the database's
     "mounts": [{"kind": "code", "source": CODE_VOLUME, "subpath": "APP/VERSION", "target": RUNNER code_path,
                 "read_only": true},
                {"kind": "data", "source": unit_volume_of(server, app, unit), "target": RUNNER data_path, "read_only": false}],
     "secrets": [{"name": SECRET, "target": "oap_unit_secret"},     the unit's own secret, derived by the Host
                 {"name": KEYS, "target": "oap_unit_keys"}],        the unit's own team-bound keys, TEAM:KEY,TEAM:KEY
     "env": {"OAP_UNIT": ..., ...},                         never a key or the secret
     "limits": {"memory_mb": N, "tasks": N, "cpus": X},     the kind's, within the server's ceiling
     "health": {"path": KIND health, "port": N},
     "relay": "GATEWAY:GATEWAY_RELAY_PORT",                 the runner's forwarder carries relay calls to its gateway
     "replicas": 1}

GATEWAY, the one shape a unit's gateway runs in, from LabLynx's gateway image named by digest on the runner list (the
entry whose "role" is "gateway"). It is on the unit's network and the application's, and carries the fixed list below
and nothing else; the provisioning service maps each role to that server's stack service and its port:

    {"app": APP, "unit": UNIT, "image": the gateway image, by digest,
     "user": "UID:UID",                                     the unit's own user
     "read_only_root": true, "no_new_privileges": true, "cap_drop": ["ALL"], "cap_add": [],
     "ports": [], "mounts": [],
     "secrets": [{"name": GATEWAY_KEY, "target": "oap_gateway_key"}],    the unit's gateway key, a secret of that unit's
                                                            (named <app>--<unit>-gateway-...), mounted in the gateway alone
                                                            and never in the unit's service
     "networks": [unit_network_of(server, app, unit), network_of(server, app)],
     "forward": [{"from": "unit", "listen": GATEWAY_API_PORT, "to": "api"},
                 {"from": "unit", "listen": GATEWAY_RELAY_PORT, "to": "relay"},
                 {"from": "unit", "listen": GATEWAY_APP_PORT, "to": "app", "service": service_name(server, APP--VERSION),
                  "port": the application's port},
                 {"from": "app", "listen": UNIT_PORT, "to": "unit", "service": service_name(server, APP--VERSION--UNIT),
                  "port": UNIT_PORT}],
     "limits": GATEWAY_LIMITS,
     "replicas": 1}

The provisioning service hands the gateway its list as OAP_GATEWAY_FORWARD and the unit it serves as OAP_GATEWAY_CALLER
(<app>--<unit>, from the request's app and unit); the gateway reads its key at /run/secrets/oap_gateway_key and opens each
connection it carries to the relay with one line signed with it, so the relay knows which unit calls by something the
unit's code cannot set (oap_host/relay.py). The unit's traffic after that line is carried unread, so a tunnel through the
relay stays encrypted end to end.

So from inside a unit the API, the relay and its own application's service answer through its gateway and nothing else
does, and the application's own service reaches the unit at the gateway's name on its network. The gateway joins no
stack service to a network: the application's network already has the API and the relay, so a new unit restarts no
shared service. The provisioning service refuses a gateway with any other list, image, network, user or mount.

Answers: 2xx is done; 404 on a removal is done; 400, 403, 409 and 422 are a refusal, with the reason in "message";
anything else, or no answer, means the service is away and the step waits.

THE /v1 API. What the provisioning service's /v1 API makes today, and
what the Host asks under the Swarm driver when host.json's swarm.api is "v1". The server's key decides the server, so no
request names one, and every address is under

    {api_base}/v1/apps/{app}

    PUT    /v1/apps/{app}            APP_V1                     make or change the application's one service, oap-app-{app},
                                                                in place, with its key as its one secret
    POST   /v1/apps/{app}/stop                                  scale it to zero, everything kept
    POST   /v1/apps/{app}/start                                 scale it back to one
    GET    /v1/apps/{app}                                       {"state": missing|stopped|running|not running}
    DELETE /v1/apps/{app}                                       remove the service and its secret; the volume stays
    PUT    /v1/apps/{app}/dns        {"name": HOST}             make the application's address record; answers
                                                                {"routed": false} and holds the front's route (task 1025)
    GET    /v1/apps/{app}/dns                                   {"name": HOST, "resolves": true | false, "routed": true |
                                                                false}: puts the route on once Route53 reports the record
                                                                INSYNC (or after 10 minutes), and only then does the front
                                                                ask for the certificate. The Host asks until routed is
                                                                true, allows the certificate about 30 s, and does not ask
                                                                for a name again within about 15 minutes of a failed try
                                                                (swarm.py address_ready)
    DELETE /v1/apps/{app}/dns                                   remove it

APP_V1, the only body PUT takes:

    {"version": VERSION, "image": a runner image from the server's runner list,
     "env": {...},                          the service driver's names without the key; OAP_RUNNER_CODE is
                                            <code_path>/<app>/<version> and OAP_RUNNER_DATA the runner's data path
     "memory_mb": N, "cpus": X, "replicas": 1,
     "api_key_base64": KEY,                 the service makes the secret oap-app-{app}-key-<12 hex>, target oap_api_key;
                                            OAP_API_KEY in "env" is refused
     "secrets": [WRITE_LOCK],               lablynx-one's body alone, and only that one entry (above); every other
                                            application's body has no "secrets"
     "healthcheck": {"test": ["CMD", prog, ...] or ["CMD-SHELL", cmd],     optional (the provisioning service's): with it an
                     "interval_s": 10, "timeout_s": 5, "retries": 3,       update stops the old version only once the new
                     "start_period_s": 30}}                                one passes, and undoes one that never does.
                                            Applied at the create as at an update.

The service mounts the server's code volume read-only at the runner's code path, the volume oap-app-{app}-data at /data,
and the stack's one apps network, lablynxone-apps, and nothing else. What it cannot do yet: a network
per application (the relay knows the caller by its token alone), a volume backup or restore (an update runs without
one), units (a package with units is refused), and the process limit (the memory and CPU limits apply).
"""
import base64
import hashlib
import json
import re
import urllib.error
import urllib.request

DIGEST = re.compile(r"^[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}$")
REFUSALS = (400, 403, 409, 422)
REACHED_BY = ("front", "api", "relay")      # the stack services joined to an application's own network, and no others
GATEWAY_API_PORT, GATEWAY_RELAY_PORT, GATEWAY_APP_PORT = 7001, 7002, 7003     # where a unit reaches the three it may
GATEWAY_LIMITS = {"memory_mb": 64, "tasks": 64, "cpus": 0.25}
UNIT_SECRET_TARGET, UNIT_KEYS_TARGET = "oap_unit_secret", "oap_unit_keys"
GATEWAY_KEY_TARGET = "oap_gateway_key"      # the gateway's one secret, which no unit's service mounts
RELAY_LOCAL_HOST = "127.0.0.1"      # where a service reaches the relay under both drivers (RELAY_ENV)
RELAY_LOCAL, RELAY_TARGET = "OAP_RELAY_LOCAL", "OAP_RELAY_TARGET"
TIMEOUT = 30


class Away(Exception):
    """The provisioning service cannot be reached, or will not answer yet. What needs it waits."""


class Refused(Exception):
    """The provisioning service said no, and said why."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a, **_k):
        return None                     # the credential goes to the address in the settings and nowhere else


V1_STATES = ("missing", "stopped", "running", "not running")


def network_of(server, app):
    return "%s-app-%s" % (server, app)


def v1_service_of(app):
    """The one service the /v1 API makes for an application, which the web front reaches on the apps network."""
    return "oap-app-%s" % app


def volume_of(server, app):
    return "%s-data-%s" % (server, app)


def service_name(server, instance):
    """The name the provisioning service gives one version's service, which the web front reaches on the application's
    network."""
    return "%s-%s" % (server, instance)


def unit_caller(app, unit):
    return "%s--%s" % (app, unit)


def unit_volume_of(server, app, unit):
    return volume_of(server, unit_caller(app, unit))


def unit_network_of(server, app, unit):
    return "%s-unit-%s" % (server, unit_caller(app, unit))


def gateway_of(server, app, unit):
    """The name the provisioning service gives a unit's gateway service, which the application's service reaches the unit at."""
    return "%s-gw-%s" % (server, unit_caller(app, unit))


def unit_secret_of(app, unit, what, text):
    """One of a unit's secrets (what is "secret", "keys" or "gateway"): a new value is a new secret, because a secret never
    changes."""
    return "%s-%s-%s" % (unit_caller(app, unit), what, hashlib.sha256(text.encode()).hexdigest()[:12])


def secret_of(instance, key_text):
    """One secret for one key of one version: a new key is a new secret, because a secret never changes."""
    return "%s-key-%s" % (instance, hashlib.sha256(key_text.encode()).hexdigest()[:12])


class Client:
    def __init__(self, api_base, server, credential):
        self.base, self.server, self.credential = api_base.rstrip("/"), server, credential
        self.opener = urllib.request.build_opener(NoRedirect)

    def call(self, method, app, rest="", body=None):
        url = "%s/servers/%s/apps/%s%s" % (self.base, self.server, app, rest)
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, method=method, data=data, headers={
            "Content-Type": "application/json", "Authorization": "Bearer " + self.credential})
        try:
            with self.opener.open(req, timeout=TIMEOUT) as answer:
                text = answer.read()
            return json.loads(text) if text else {}
        except urllib.error.HTTPError as e:
            if e.code == 404 and method == "DELETE":
                return {}
            if e.code in REFUSALS:
                try:
                    said = json.loads(e.read()).get("message")
                except (ValueError, AttributeError, OSError):
                    said = None
                raise Refused(said or "the provisioning service refused it (%d)" % e.code)
            raise Away("the provisioning service answered %d" % e.code)
        except (OSError, ValueError) as e:
            raise Away(str(e))

    # ---------------------------------------------------------------------------- the volume
    def make_volume(self, app):
        return self.call("PUT", app, "/volume", {})

    def back_up(self, app, archive):
        return self.call("POST", app, "/volume/backups", {"archive": archive})

    def restore(self, app, archive):
        return self.call("POST", app, "/volume/restore", {"archive": archive})

    # --------------------------------------------------------------------------- the secrets
    def make_secret(self, app, secret, text):
        return self.call("PUT", app, "/secrets/" + secret, {"data_base64": base64.b64encode(text.encode()).decode()})

    def remove_secret(self, app, secret):
        return self.call("DELETE", app, "/secrets/" + secret)

    # -------------------------------------------------------------------------- the services
    def put_service(self, app, instance, spec):
        return self.call("PUT", app, "/services/" + instance, spec)

    def scale(self, app, instance, replicas):
        return self.call("POST", app, "/services/%s/scale" % instance, {"replicas": replicas})

    def service_state(self, app, instance):
        return self.call("GET", app, "/services/" + instance).get("state")

    def remove_service(self, app, instance):
        return self.call("DELETE", app, "/services/" + instance)

    # ------------------------------------------------------------------------------- the address
    def make_record(self, app, name):
        return self.call("PUT", app, "/dns", {"name": name})

    def record_resolves(self, app):
        return bool(self.call("GET", app, "/dns").get("resolves"))

    def record(self, app):
        """What the provisioning service says of the address record: {"exists": ..., "resolves": ...}."""
        got = self.call("GET", app, "/dns")
        return got if isinstance(got, dict) else {}

    def remove_record(self, app):
        return self.call("DELETE", app, "/dns")

    # ------------------------------------------------------------------------------- the network
    def network(self, app):
        return self.call("GET", app, "/network")

    def remove_network(self, app):
        return self.call("DELETE", app, "/network")

    # ------------------------------------------------------------------------------- a unit's
    def unit_call(self, method, app, unit, rest="", body=None):
        return self.call(method, app, "/units/%s%s" % (unit, rest), body)

    def make_unit_volume(self, app, unit):
        return self.unit_call("PUT", app, unit, "/volume", {})

    def back_up_unit(self, app, unit, archive):
        return self.unit_call("POST", app, unit, "/volume/backups", {"archive": archive})

    def restore_unit(self, app, unit, archive):
        return self.unit_call("POST", app, unit, "/volume/restore", {"archive": archive})

    def make_unit_network(self, app, unit):
        return self.unit_call("PUT", app, unit, "/network", {})

    def remove_unit_network(self, app, unit):
        return self.unit_call("DELETE", app, unit, "/network")

    def make_unit_secret(self, app, unit, secret, text):
        return self.unit_call("PUT", app, unit, "/secrets/" + secret, {"data_base64": base64.b64encode(text.encode()).decode()})

    def remove_unit_secret(self, app, unit, secret):
        return self.unit_call("DELETE", app, unit, "/secrets/" + secret)

    def put_unit_service(self, app, unit, instance, spec):
        return self.unit_call("PUT", app, unit, "/services/" + instance, spec)

    def scale_unit(self, app, unit, instance, replicas):
        return self.unit_call("POST", app, unit, "/services/%s/scale" % instance, {"replicas": replicas})

    def unit_state(self, app, unit, instance):
        return self.unit_call("GET", app, unit, "/services/" + instance).get("state")

    def remove_unit_service(self, app, unit, instance):
        return self.unit_call("DELETE", app, unit, "/services/" + instance)

    def put_gateway(self, app, unit, spec):
        return self.unit_call("PUT", app, unit, "/gateway", spec)

    def remove_gateway(self, app, unit):
        return self.unit_call("DELETE", app, unit, "/gateway")


class ClientV1:
    """The /v1 API (above): one service per application, changed in place, under the server's own key."""

    def __init__(self, api_base, credential):
        self.base, self.credential = api_base.rstrip("/"), credential
        self.opener = urllib.request.build_opener(NoRedirect)

    def call(self, method, app, rest="", body=None):
        url = "%s/v1/apps/%s%s" % (self.base, app, rest)
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, method=method, data=data, headers={
            "Content-Type": "application/json", "Authorization": "Bearer " + self.credential})
        try:
            with self.opener.open(req, timeout=TIMEOUT) as answer:
                text = answer.read()
            return json.loads(text) if text else {}
        except urllib.error.HTTPError as e:
            if e.code == 404 and method == "DELETE":
                return {}
            if e.code == 404 and method == "GET" and not rest:
                return {"state": "missing"}
            if e.code in REFUSALS:
                try:
                    said = json.loads(e.read()).get("message")
                except (ValueError, AttributeError, OSError):
                    said = None
                raise Refused(said or "the provisioning service's /v1 API refused it (%d)" % e.code)
            raise Away("the provisioning service's /v1 API answered %d" % e.code)
        except (OSError, ValueError) as e:
            raise Away(str(e))

    def put_app(self, app, body):
        return self.call("PUT", app, "", body)

    def stop(self, app):
        return self.call("POST", app, "/stop", {})

    def start(self, app):
        return self.call("POST", app, "/start", {})

    def state(self, app):
        said = self.call("GET", app).get("state")
        return said if said in V1_STATES else "not running"

    def view(self, app):
        """Everything /v1 shows of the application's one service: its state and, under "details", what Swarm runs."""
        got = self.call("GET", app)
        return got if isinstance(got, dict) else {}

    def remove(self, app):
        return self.call("DELETE", app)

    def make_record(self, app, name):
        return self.call("PUT", app, "/dns", {"name": name})

    def record_resolves(self, app):
        return bool(self.call("GET", app, "/dns").get("resolves"))

    def record(self, app):
        """What the provisioning service says of the address record: {"exists": ..., "resolves": ...}."""
        got = self.call("GET", app, "/dns")
        return got if isinstance(got, dict) else {}

    def remove_record(self, app):
        return self.call("DELETE", app, "/dns")
