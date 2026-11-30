# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Units under the Swarm driver: a network and a gateway per unit.

The real Host in a temporary folder, with "driver": "swarm", against the stand-in provisioning service
(provisioner_stand_in.py), which refuses what the real provisioning service must refuse. Each unit is a Swarm service of
its own from its kind's runner image, on its own internal network, with its own volume, a user id from the server's
provisioned range, its secret derived from the master key the server's provisioning gives the Host, and its team-bound
keys, each as a Swarm secret of its own; a gateway on the unit's network and the application's carries the fixed list and
nothing else. Nothing is started, no container exists, and nothing here reaches a live installation: the walls as Swarm
holds them are proved on a test server, not here.
"""
import base64
import copy
import hashlib
import hmac
import json
import os
import random
import signal
import socket
import subprocess
import sys
import time

import pytest

from host_stand_in import APP
from oap_host import provisioner as prov
from oap_host.relay import Relay
from provisioner_stand_in import (GATEWAY, MASTER_KEY_FILE, RELAY, RUNNERS, SERVER, UNIT_USERS, Provisioner, subnet_of)
from test_application_outside import ADDRESS, OUTSIDE, RELAY_PORT
from test_relay_callers import LOOPBACK_NET, Upstream, echo
from test_swarm_driver import SwarmServer
from test_units import CEILINGS_OK, FILES, KINDS, sealed, unit_reports, unit_row, with_units

LIMITS = {"memory_mb": 2048, "tasks": 512, "units_memory_mb": 4096}
PY_NEWEST, NODE = RUNNERS[1]["image"], RUNNERS[2]["image"]
ONE_A, ONE_B, TWO_A, TWO_B = "%s--1.0.0--a" % APP, "%s--1.0.0--b" % APP, "%s--2.0.0--a" % APP, "%s--2.0.0--b" % APP


@pytest.fixture(scope="module")
def provisioner():
    p = Provisioner().start()
    yield p
    p.stop()


@pytest.fixture
def stand_in(provisioner):
    provisioner.reset()
    return provisioner


def swarm_server(tmp_path, stand_in, swarm=None, **conf):
    return SwarmServer(tmp_path, stand_in, swarm=swarm, limits=dict(LIMITS), **conf)


def install_with(server, rows, version="1.0.0", **more):
    p = sealed(server, version, **more.pop("keys", {}))
    h = server.host()
    h.keys[APP] = "the-applications-key"
    h.consider(with_units(server, p, rows, CEILINGS_OK, **more))
    return h, p


def two_units(server):
    return install_with(server, [unit_row("a"), unit_row("b", kind="edit", teams=(13, 14), at="2026-11-04T10:30:00")])


def update(server, rows=None, version="2.0.0"):
    newer = sealed(server, version)
    h = server.host()
    rows = rows or [unit_row("a", keys=False), unit_row("b", kind="edit", teams=(13, 14), at="2026-11-04T10:30:00", keys=False)]
    h.consider(with_units(server, newer, rows, requested_at="2026-11-05"))
    return h


def spec(stand_in, inst):
    return stand_in.unit_services[inst]["spec"]


def done_paths(stand_in, method=None):
    return [(m, p) for m, p, _b, s in stand_in.requests if 200 <= s < 300 and (method is None or m == method)]


def index_of(stand_in, method, part):
    paths = done_paths(stand_in)
    return next(i for i, (m, p) in enumerate(paths) if m == method and part in p)


def last_index_of(stand_in, method, part):
    paths = done_paths(stand_in)
    return max(i for i, (m, p) in enumerate(paths) if m == method and part in p)


# ------------------------------------------------------------------------------------------- what a unit is
def test_under_swarm_each_unit_is_a_service_of_its_own_with_its_own_volume_user_network_and_gateway(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    h, _p = two_units(server)
    assert {r["unit"]: (r["unit_state"], r["result"]) for r in unit_reports(h)} == {"a": ("running", "ok"), "b": ("running", "ok")}
    a, b = spec(stand_in, ONE_A), spec(stand_in, ONE_B)
    assert a["image"] == PY_NEWEST and b["image"] == NODE, "each kind's own runner image, by digest"
    assert a["networks"] == ["%s-unit-%s--a" % (SERVER, APP)] and b["networks"] == ["%s-unit-%s--b" % (SERVER, APP)]
    assert a["mounts"][1]["source"] == "%s-data-%s--a" % (SERVER, APP) and b["mounts"][1]["source"] == "%s-data-%s--b" % (SERVER, APP)
    users = {a["user"], b["user"]}
    assert len(users) == 2 and all(UNIT_USERS["first"] <= int(u.split(":")[0]) <= UNIT_USERS["last"] for u in users)
    assert stand_in.services["%s--1.0.0" % APP]["spec"]["user"] not in users, "never the application's user"
    assert a["ports"] == [] and a["cap_drop"] == ["ALL"] and a["read_only_root"] is True
    assert a["limits"] == {"memory_mb": 8, "tasks": 32, "cpus": 1.0} and b["limits"]["memory_mb"] == 16
    assert [s["target"] for s in a["secrets"]] == ["oap_unit_secret", "oap_unit_keys"]
    assert not {"OAP_API_KEY", "OAP_UNIT_KEYS"} & set(a["env"]) and a["env"]["OAP_UNIT_SECRET_FILE"] == "/run/secrets/oap_unit_secret"
    assert a["env"]["OAP_UNIT_ENTRY"] == "/runner/app/server/run.py" and a["env"]["OAP_UNIT_TEAMS"] == "12" and b["env"]["OAP_UNIT_TEAMS"] == "13,14"
    gw = prov.gateway_of(SERVER, APP, "a")
    assert a["env"]["OAP_API_BASE"].startswith("http://%s:%d" % (gw, prov.GATEWAY_API_PORT))
    assert a["env"]["OAP_APP_SERVICE"] == "%s:%d" % (gw, prov.GATEWAY_APP_PORT) and a["relay"] == "%s:%d" % (gw, prov.GATEWAY_RELAY_PORT)
    port = int(a["env"]["OAP_UNIT_PORT"])
    said = [r for r in unit_reports(h, "a") if r["unit_state"] == "running"][-1]
    assert said["address"] == "%s:%d" % (gw, port), "the application's service reaches the unit at its gateway"
    g = stand_in.gateways[(APP, "a")]
    assert g["image"] == GATEWAY["image"] and g["networks"] == ["%s-unit-%s--a" % (SERVER, APP), "%s-app-%s" % (SERVER, APP)]
    assert [(f["from"], f["to"]) for f in g["forward"]] == [("unit", "api"), ("unit", "relay"), ("unit", "app"), ("app", "unit")]
    assert g["forward"][2]["service"] == prov.service_name(SERVER, "%s--1.0.0" % APP) and g["forward"][3]["service"] == prov.service_name(SERVER, ONE_A)
    assert g["user"] == a["user"] and g["mounts"] == []
    assert [s["target"] for s in g["secrets"]] == ["oap_gateway_key"] and g["secrets"][0]["name"].startswith("%s--a-gateway-" % APP)
    assert g["secrets"][0]["name"] not in {s["name"] for s in a["secrets"] + b["secrets"]}, "the unit never receives its gateway's key"
    assert stand_in.networks[APP] == ["api", "front", "relay"], "a unit joins no stack service to any network"


def test_under_swarm_the_order_is_account_secrets_service_gateway_then_health(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    install_with(server, [unit_row("a")])
    order = [index_of(stand_in, "PUT", "/units/a/volume"), index_of(stand_in, "PUT", "/units/a/network"),
             index_of(stand_in, "PUT", "/units/a/secrets/"), index_of(stand_in, "PUT", "/units/a/services/" + ONE_A),
             index_of(stand_in, "PUT", "/units/a/gateway"), index_of(stand_in, "GET", "/units/a/services/" + ONE_A)]
    assert order == sorted(order)
    assert index_of(stand_in, "GET", "/services/%s--1.0.0" % APP) < order[0], "a unit starts once its application is healthy"


def test_under_swarm_a_units_secret_is_derived_from_the_provisioned_master_key_and_the_same_after_an_update(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    h, _p = two_units(server)
    with open(server.path(MASTER_KEY_FILE), "rb") as fh:
        master = fh.read().strip()
    want = hmac.new(master, b"oap unit secret\0" + APP.encode() + b"\0a", hashlib.sha256).hexdigest()
    assert h.units.secret(APP, "a") == want and h.units.secret(APP, "b") != want
    name_a1 = spec(stand_in, ONE_A)["secrets"][0]["name"]
    assert name_a1 == prov.unit_secret_of(APP, "a", "secret", want) and stand_in.secrets[name_a1] == (APP, "a")
    assert not os.path.exists(server.path("var/lib/oap-host/unit-master.key")), "the Host never makes a master key of its own here"
    assert not os.path.exists(h.units.secret_file(APP, "1.0.0", "a")), "the secret is a Swarm secret, not a file the Host writes"
    app_secrets = [s["name"] for s in stand_in.services["%s--1.0.0" % APP]["spec"]["secrets"]]
    assert name_a1 not in app_secrets and all(stand_in.secrets[n] == APP for n in app_secrets), "the application never receives it"
    update(server)
    assert spec(stand_in, TWO_A)["secrets"][0]["name"] == name_a1, "the same secret on the next version"
    assert spec(stand_in, TWO_B)["secrets"][0]["name"] != name_a1
    keys = [s["name"] for s in spec(stand_in, TWO_B)["secrets"] if s["target"] == "oap_unit_keys"]
    assert keys == [prov.unit_secret_of(APP, "b", "keys", "13:key-b-13,14:key-b-14")], "one key per team, the unit's own"


# ------------------------------------------------------------------------------------- what the stand-in refuses
def valid(stand_in, tmp_path):
    server = swarm_server(tmp_path, stand_in)
    h, _p = two_units(server)
    return h, copy.deepcopy(spec(stand_in, ONE_A)), copy.deepcopy(stand_in.gateways[(APP, "a")])


UNIT_REFUSALS = [
    ("the application's network", lambda s: s.update(networks=["%s-app-%s" % (SERVER, APP)])),
    ("a second network", lambda s: s["networks"].append("%s-app-%s" % (SERVER, APP))),
    ("the platform's network", lambda s: s.update(networks=["%s-unit-%s--a" % (SERVER, APP), "%s-edge" % SERVER])),
    ("the database's network", lambda s: s.update(networks=["%s-db" % SERVER])),
    ("another unit's network", lambda s: s.update(networks=["%s-unit-%s--b" % (SERVER, APP)])),
    ("another unit's volume", lambda s: s["mounts"][1].update(source="%s-data-%s--b" % (SERVER, APP))),
    ("the application's volume", lambda s: s["mounts"][1].update(source="%s-data-%s" % (SERVER, APP))),
    ("a third mount", lambda s: s["mounts"].append({"kind": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock",
                                                   "read_only": False})),
    ("the code writable", lambda s: s["mounts"][0].update(read_only=False)),
    ("a published port", lambda s: s.update(ports=[{"published": 18400, "target": 18400}])),
    ("another unit's secret", None),
    ("the application's key as a secret", None),
    ("its own gateway's key as a secret", None),
    ("a key in env", lambda s: s["env"].update(OAP_UNIT_KEYS="12:k")),
    ("another unit's user id", None),
    ("a user id outside the range", lambda s: s.update(user="%d:%d" % (UNIT_USERS["last"] + 1, UNIT_USERS["last"] + 1))),
    ("the application's user", lambda s: s.update(user="10001:10001")),
    ("root", lambda s: s.update(user="0:0")),
    ("a capability", lambda s: s.update(cap_add=["NET_ADMIN"])),
    ("an image not on the runner list", lambda s: s.update(image=GATEWAY["image"])),
    ("a relay other than its gateway", lambda s: s.update(relay="%s-relay:8080" % SERVER)),
    ("the forwarder carried to the relay service past its gateway",
     lambda s: s["env"].update(OAP_RELAY_LOCAL="127.0.0.1:%d" % RELAY_PORT, OAP_RELAY_TARGET=RELAY)),
    ("the forwarder carried to another unit's gateway",
     lambda s: s["env"].update(OAP_RELAY_LOCAL="127.0.0.1:%d" % RELAY_PORT, OAP_RELAY_TARGET=prov.gateway_of(SERVER, APP, "b") + ":7002")),
    ("the forwarder's target without its local address",
     lambda s: s["env"].update(OAP_RELAY_TARGET=prov.gateway_of(SERVER, APP, "a") + ":7002")),
    ("the forwarder listening off the loopback",
     lambda s: s["env"].update(OAP_RELAY_LOCAL="0.0.0.0:%d" % RELAY_PORT, OAP_RELAY_TARGET=prov.gateway_of(SERVER, APP, "a") + ":7002")),
    ("a key outside the shape", lambda s: s.update(privileged=True)),
]


@pytest.mark.parametrize("what, change", UNIT_REFUSALS, ids=[w for w, _c in UNIT_REFUSALS])
def test_the_provisioning_service_refuses_a_unit_outside_its_shape(tmp_path, stand_in, what, change):
    h, s, _g = valid(stand_in, tmp_path)
    client = h.swarm.client
    client.put_unit_service(APP, "a", ONE_A, copy.deepcopy(s))                         # the control: the shape the Host sends is taken
    b = spec(stand_in, ONE_B)
    if what == "another unit's secret":
        s["secrets"][0]["name"] = b["secrets"][0]["name"]
    elif what == "the application's key as a secret":
        s["secrets"][1]["name"] = stand_in.services["%s--1.0.0" % APP]["spec"]["secrets"][0]["name"]
    elif what == "its own gateway's key as a secret":
        s["secrets"][0]["name"] = stand_in.gateways[(APP, "a")]["secrets"][0]["name"]
    elif what == "another unit's user id":
        s["user"] = b["user"]
    else:
        change(s)
    with pytest.raises(prov.Refused):
        client.put_unit_service(APP, "a", ONE_A, s)


GATEWAY_REFUSALS = [
    ("a fifth forward", lambda g: g["forward"].append({"from": "unit", "listen": 7004, "to": "db"})),
    ("the database in place of the relay", lambda g: g["forward"][1].update(to="db")),
    ("the front in place of the API", lambda g: g["forward"][0].update(to="front")),
    ("another unit's service", lambda g: g["forward"][3].update(service=prov.service_name(SERVER, ONE_B))),
    ("another application's service", lambda g: g["forward"][2].update(service=prov.service_name(SERVER, "other-app--1.0.0"))),
    ("the unit reached from itself", lambda g: g["forward"][3].update({"from": "unit"})),
    ("a third network", lambda g: g["networks"].append("%s-db" % SERVER)),
    ("another unit's network", lambda g: g["networks"].__setitem__(0, "%s-unit-%s--b" % (SERVER, APP))),
    ("an image not the gateway's", lambda g: g.update(image=PY_NEWEST)),
    ("a mount", lambda g: g.update(mounts=[{"kind": "data", "source": "%s-data-%s--a" % (SERVER, APP), "target": "/d", "read_only": False}])),
    ("a secret not its key", lambda g: g.update(secrets=[{"name": "x", "target": "y"}])),
    ("no key", lambda g: g.update(secrets=[])),
    ("its key and a second secret", lambda g: g["secrets"].append({"name": g["secrets"][0]["name"], "target": "oap_unit_secret"})),
    ("its key at another target", lambda g: g["secrets"][0].update(target="oap_unit_secret")),
    ("its unit's own secret", "unit-secret"),
    ("another unit's gateway key", "other-key"),
    ("a published port", lambda g: g.update(ports=[{"published": 7001, "target": 7001}])),
    ("another unit's user", None),
]


@pytest.mark.parametrize("what, change", GATEWAY_REFUSALS, ids=[w for w, _c in GATEWAY_REFUSALS])
def test_the_provisioning_service_refuses_a_gateway_with_any_other_list(tmp_path, stand_in, what, change):
    h, _s, g = valid(stand_in, tmp_path)
    client = h.swarm.client
    client.put_gateway(APP, "a", copy.deepcopy(g))                                  # the control
    if change is None:
        g["user"] = spec(stand_in, ONE_B)["user"]
    elif change == "unit-secret":
        g["secrets"][0]["name"] = spec(stand_in, ONE_A)["secrets"][0]["name"]
    elif change == "other-key":
        g["secrets"][0]["name"] = stand_in.gateways[(APP, "b")]["secrets"][0]["name"]
    else:
        change(g)
    with pytest.raises(prov.Refused):
        client.put_gateway(APP, "a", g)


def test_a_units_secret_cannot_be_taken_through_the_applications_route_or_another_units(tmp_path, stand_in):
    h, s, _g = valid(stand_in, tmp_path)
    client, name = h.swarm.client, s["secrets"][0]["name"]
    for call in (lambda: client.make_secret(APP, name, "x"), lambda: client.remove_secret(APP, name),
                 lambda: client.make_unit_secret(APP, "b", name, "x"), lambda: client.remove_unit_secret(APP, "b", name)):
        with pytest.raises(prov.Refused):
            call()
    with pytest.raises(prov.Refused):
        client.remove_unit_network(APP, "a")                                        # its service and gateway remain
    assert stand_in.secrets[name] == (APP, "a")


# ------------------------------------------------------------------------------------- what it needs first
@pytest.mark.parametrize("missing, words", [("unit_master_key_file", "master key"), ("unit_users", "unit_users"), ("gateway", "gateway image")])
def test_without_the_master_key_a_user_range_or_a_gateway_image_a_unit_is_refused_once_with_the_reason(tmp_path, stand_in, missing, words):
    server = swarm_server(tmp_path, stand_in)
    if missing == "unit_master_key_file":
        os.unlink(server.path(MASTER_KEY_FILE))
    else:
        server = swarm_server(tmp_path / "other", stand_in, swarm=_without(stand_in, missing))
    h, p = install_with(server, [unit_row("u")])
    h.consider(with_units(server, p, [unit_row("u", keys=False)]))
    said = unit_reports(h, "u")
    assert [r["result"] for r in said] in (["refused"], ["failed"]) and words in said[0]["reason"], said
    assert not stand_in.unit_services and not stand_in.gateways
    assert h.state["apps"][APP]["version"] == "1.0.0", "the application itself installs"


def _without(stand_in, missing):
    from provisioner_stand_in import settings
    s = settings(stand_in)
    if missing == "gateway":
        s["runners"] = [r for r in s["runners"] if not r.get("role")]
    else:
        s[missing] = None
    return s


def test_a_unit_kind_no_runner_image_gives_is_refused_before_anything_changes(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in, swarm={"runners": [r for r in _without(stand_in, "x-nothing")["runners"] if r.get("language") != "node"]})
    h, _p = install_with(server, [unit_row("a")])
    assert APP not in h.state["apps"] and "node" in h.state["pending"][-1]["reason"]
    assert not stand_in.services and not stand_in.unit_services


# ----------------------------------------------------------------------------------------- health and stops
def test_under_swarm_a_stopped_unit_loses_its_service_and_gateway_and_keeps_its_volume_and_user(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    h, p = install_with(server, [unit_row("u")])
    user = spec(stand_in, "%s--1.0.0--u" % APP)["user"]
    h.consider(with_units(server, p, [unit_row("u", state="stopped", at="2026-11-04T11:00:00", keys=False)]))
    assert not stand_in.unit_services and not stand_in.gateways and (APP, "u") in stand_in.unit_volumes
    assert unit_reports(h, "u")[-1]["unit_state"] == "stopped"
    h.consider(with_units(server, p, [unit_row("u", at="2026-11-04T12:00:00", keys=False)]))
    assert spec(stand_in, "%s--1.0.0--u" % APP)["user"] == user and (APP, "u") in stand_in.gateways


def test_under_swarm_a_removed_unit_keeps_its_volume_and_user_id_and_its_network_and_secrets_go(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    h, p = install_with(server, [unit_row("u")])
    user = spec(stand_in, "%s--1.0.0--u" % APP)["user"]
    h.consider(with_units(server, p, [unit_row("u", state="removed", at="2026-11-04T11:00:00", keys=False)]))
    last = unit_reports(h, "u")[-1]
    assert last["unit_state"] == "removed" and last["left_behind"] == ["volume %s-data-%s--u" % (SERVER, APP)]
    assert (APP, "u") in stand_in.unit_volumes and (APP, "u") not in stand_in.unit_networks
    assert not [n for n, owner in stand_in.secrets.items() if owner == (APP, "u")]
    h.consider(with_units(server, p, [unit_row("u", at="2026-11-04T12:00:00")]))
    assert spec(stand_in, "%s--1.0.0--u" % APP)["user"] == user, "a unit that comes back opens its kept volume as its own user"


def test_under_swarm_a_unit_whose_health_check_fails_is_restarted(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    h, p = install_with(server, [unit_row("u")])
    inst = "%s--1.0.0--u" % APP
    stand_in.unhealthy.add(inst)
    h.consider(with_units(server, p, [unit_row("u", keys=False)]))
    scales = [b["replicas"] for m, path, b in stand_in.calls("POST", "/units/u/services/%s/scale" % inst)]
    assert scales == [0, 1] and unit_reports(h, "u")[-1]["result"] == "failed"
    stand_in.unhealthy.clear()


def test_under_swarm_a_unit_waits_while_the_provisioning_service_is_away_and_starts_once_it_answers(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    h, p = install_with(server, [])
    stand_in.down = True
    h.consider(with_units(server, p, [unit_row("u")]))
    assert not unit_reports(h, "u") and not stand_in.unit_services
    stand_in.down = False
    h.consider(with_units(server, p, [unit_row("u", keys=False)]))
    assert unit_reports(h, "u")[-1]["unit_state"] == "running" and "%s--1.0.0--u" % APP in stand_in.unit_services


def test_under_swarm_a_unit_stop_the_provisioning_service_missed_is_retried(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    h, p = install_with(server, [unit_row("u")])
    real = h.swarm.client.remove_gateway
    h.swarm.client.remove_gateway = lambda app, unit: (_ for _ in ()).throw(prov.Away("away"))
    h.consider(with_units(server, p, [unit_row("u", state="stopped", at="2026-11-04T11:00:00", keys=False)]))
    assert [w["do"] for w in h.swarm.waiting()] == ["remove_gateway"] and (APP, "u") in stand_in.gateways
    h.swarm.client.remove_gateway = real
    h.swarm.retry_waiting()
    assert h.swarm.waiting() == [] and (APP, "u") not in stand_in.gateways


# --------------------------------------------------------------------------------------------- across versions
def test_under_swarm_an_update_stops_backs_up_and_starts_every_unit_on_the_new_version(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    two_units(server)
    mark = len(done_paths(stand_in))
    h = update(server)
    assert h.state["apps"][APP]["version"] == "2.0.0"
    assert set(stand_in.unit_services) == {TWO_A, TWO_B}, "two versions of a unit never run"
    paths = done_paths(stand_in)[mark:]

    def at(method, part):
        return mark + next(i for i, (m, p) in enumerate(paths) if m == method and part in p)
    for unit, old, new in (("a", ONE_A, TWO_A), ("b", ONE_B, TWO_B)):
        stop = at("DELETE", "/units/%s/services/%s" % (unit, old))
        backup = at("POST", "/units/%s/volume/backups" % unit)
        new_app = at("PUT", "/services/%s--2.0.0" % APP)
        start = at("PUT", "/units/%s/services/%s" % (unit, new))
        assert stop < backup < new_app < start
    assert stand_in.unit_backups[(APP, "a")] == ["%s--a--1.0.0.tar.gz" % APP]
    assert spec(stand_in, TWO_A)["mounts"][1]["source"] == "%s-data-%s--a" % (SERVER, APP), "the same volume across versions"
    assert stand_in.gateways[(APP, "a")]["forward"][2]["service"] == prov.service_name(SERVER, "%s--2.0.0" % APP)
    assert {r["unit_state"] for r in unit_reports(h)} == {"running"}


def test_under_swarm_a_unit_backup_that_fails_stops_the_update_with_the_old_version_and_units_serving(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    two_units(server)
    stand_in.failing_backups.add("%s--b" % APP)
    h = update(server)
    assert h.state["apps"][APP]["version"] == "1.0.0" and set(stand_in.unit_services) == {ONE_A, ONE_B}
    assert not any("2.0.0" in i for i in stand_in.services)
    assert any(r.get("step") == "data_backup" and r["result"] == "failed" for r in h.state["pending"] if not r.get("unit"))


def test_under_swarm_a_unit_that_will_not_start_on_the_new_version_puts_every_volume_back(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    two_units(server)
    stand_in.unhealthy.add(TWO_B)
    h = update(server)
    assert h.state["apps"][APP]["version"] == "1.0.0" and set(stand_in.unit_services) == {ONE_A, ONE_B}
    restored = [(unit, archive, running) for app, unit, archive, running in stand_in.unit_restored]
    assert ("a", "%s--a--1.0.0.tar.gz" % APP, []) in restored, "unit a ran on 2.0.0, so its volume is put back, with it stopped"
    assert not any("2.0.0" in i for i in list(stand_in.services) + list(stand_in.unit_services))
    stand_in.unhealthy.clear()


def test_under_swarm_a_rollback_states_each_units_volume_and_puts_it_back(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    install_with(server, [unit_row("a")])
    older = server.seal("1.0.0", files=FILES, units=KINDS)
    update(server, [unit_row("a", keys=False)])
    h = server.host()
    view, _m, _sha = h.rollback_view(older.path)
    lost = view["would_lose_folders"]
    assert "volume %s-data-%s--a" % (SERVER, APP) in lost and "unit a" in lost["volume %s-data-%s--a" % (SERVER, APP)]
    assert h.rollback(older.path, view["token"], "A. Person") == 0
    assert any(u == "a" and running == [] for _app, u, _arch, running in stand_in.unit_restored)
    assert set(stand_in.unit_services) == {ONE_A}


def test_under_swarm_removing_the_application_removes_every_gateway_before_its_network_and_keeps_the_volumes(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in)
    h, p = two_units(server)
    h.consider(dict(with_units(server, p, [unit_row("a", keys=False), unit_row("b", kind="edit", teams=(13, 14), keys=False)]),
                    action="remove", requested_at="later"))
    removal = [r for r in h.state["pending"] if r.get("action") == "remove" and not r.get("unit")][-1]
    assert {"volume %s-data-%s--a" % (SERVER, APP), "volume %s-data-%s--b" % (SERVER, APP)} <= set(removal["left_behind"])
    assert not stand_in.gateways and not stand_in.unit_services and not stand_in.unit_networks and APP not in stand_in.networks
    assert last_index_of(stand_in, "DELETE", "/units/b/gateway") < index_of(stand_in, "DELETE", "/apps/%s/network" % APP)


# ------------------------------------------------------------------------------- the relay knows a unit by its gateway
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
GATEWAY_PROGRAM = os.path.join(REPO, "build", "gateway", "gateway.py")
UNIT_END = 40000 + random.randint(1, 9999)       # the unit's own entry: a port nothing here listens on
APPROVED_A = {"address": ADDRESS, "purpose": None, "unit": "a", "approval": {"by": "A. Admin", "at": "2026-11-05"}}


def with_relay(server):
    return install_with(server, [unit_row("a"), unit_row("b", kind="edit", teams=(13, 14), at="2026-11-04T10:30:00")],
                        approved_addresses=[APPROVED_A], keys={"outside": [dict(OUTSIDE[0], **{"for": ["run", "edit"]})]})


def relay_list(server):
    with open(server.path("etc/oap-host/relay.json"), encoding="utf-8") as fh:
        return json.load(fh)["apps"][APP]


def gateway_key_sent(stand_in, unit):
    """The gateway key the Host handed the provisioning service for this unit's gateway, as the secret's data."""
    name = stand_in.gateways[(APP, unit)]["secrets"][0]["name"]
    body = next(b for m, path, b, st in stand_in.requests if m == "PUT" and path.endswith("/units/%s/secrets/%s" % (unit, name)) and st < 300)
    return name, base64.b64decode(body["data_base64"]).decode()


def test_under_swarm_the_relays_list_carries_each_unit_with_its_network_and_its_gateways_key(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in, relay_port=RELAY_PORT)
    with_relay(server)
    listed = relay_list(server)
    assert listed["addresses"] == [], "an address approved for unit a does not open for the application's own service"
    a, b = listed["units"]["a"], listed["units"]["b"]
    assert [x["address"] for x in a["addresses"]] == [ADDRESS] and b["addresses"] == [], "nor for unit b"
    assert a["source"] == b["source"] == [subnet_of(APP)] and "account" not in a, "the gateway is on the application's network"
    name_a, key_a = gateway_key_sent(stand_in, "a")
    _name_b, key_b = gateway_key_sent(stand_in, "b")
    assert a["gateway"] == key_a and b["gateway"] == key_b and key_a != key_b, "each unit's gateway signs with a key of its own"
    assert key_a not in (a["token"], b["token"], listed["token"]), "the key is no token"
    unit = spec(stand_in, ONE_A)
    assert name_a not in {x["name"] for x in unit["secrets"]} and key_a not in json.dumps(unit), "the unit never receives its gateway's key"
    assert unit["env"]["OAP_RELAY_URL"] == "http://" + APP + "--a:" + a["token"] + "@" + "127.0.0.1:" + str(RELAY_PORT), \
        "the unit reaches the relay at the loopback address, which its runner carries to its gateway"
    assert spec(stand_in, ONE_B)["env"]["OAP_RELAY_URL"].startswith("http://" + APP + "--b:" + b["token"] + "@")


def test_under_swarm_a_units_forwarder_gets_relay_local_and_target_at_its_own_gateway(tmp_path, stand_in):
    """The runner starts its forwarder only with both names: the loopback address in the unit's OAP_RELAY_URL, the same as
    an application's, and its own gateway's relay entry, never the relay service itself or another unit's gateway."""
    server = swarm_server(tmp_path, stand_in, relay_port=RELAY_PORT)
    with_relay(server)
    for unit, inst in (("a", ONE_A), ("b", ONE_B)):
        env = spec(stand_in, inst)["env"]
        own = "%s:%d" % (prov.gateway_of(SERVER, APP, unit), prov.GATEWAY_RELAY_PORT)
        assert env["OAP_RELAY_LOCAL"] == "127.0.0.1:%d" % RELAY_PORT and env["OAP_RELAY_URL"].endswith("@" + env["OAP_RELAY_LOCAL"])
        assert env["OAP_RELAY_TARGET"] == own == spec(stand_in, inst)["relay"] != RELAY
    app_env = stand_in.services["%s--1.0.0" % APP]["spec"]["env"]
    assert (app_env["OAP_RELAY_LOCAL"], app_env["OAP_RELAY_TARGET"]) == ("127.0.0.1:%d" % RELAY_PORT, RELAY), \
        "the application's own service reaches the relay at the same address, carried to the relay service"
    assert stand_in.refused() == []


def test_under_swarm_a_units_gateway_key_is_the_same_after_an_update_and_goes_with_the_unit(tmp_path, stand_in):
    server = swarm_server(tmp_path, stand_in, relay_port=RELAY_PORT)
    with_relay(server)
    before = relay_list(server)["units"]["a"]["gateway"]
    newer = sealed(server, "2.0.0", outside=[dict(OUTSIDE[0], **{"for": ["run", "edit"]})])
    h = server.host()
    h.consider(with_units(server, newer, [unit_row("a", keys=False), unit_row("b", kind="edit", teams=(13, 14), at="2026-11-04T10:30:00", keys=False)],
                          approved_addresses=[APPROVED_A], requested_at="2026-11-05"))
    assert relay_list(server)["units"]["a"]["gateway"] == before and gateway_key_sent(stand_in, "a")[1] == before
    h.consider(with_units(server, newer, [unit_row("a", state="removed", at="2026-11-05T11:00:00", keys=False),
                                          unit_row("b", kind="edit", teams=(13, 14), at="2026-11-04T10:30:00", keys=False)],
                          approved_addresses=[APPROVED_A], requested_at="2026-11-05"))
    listed = relay_list(server)
    assert "a" not in listed["units"], "a removed unit is off the relay's list"
    assert not any(n.startswith("%s--a-gateway-" % APP) for n in stand_in.secrets), "and its gateway's key is gone"


def default_signals():
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGQUIT, signal.SIGINT):
        signal.signal(sig, signal.SIG_DFL)


def through(host, port, target, caller, token):
    """As a unit asks: a CONNECT to its local relay address, which its runner carries to its gateway."""
    sock = socket.create_connection((host, port), timeout=5)
    auth = base64.b64encode(("%s:%s" % (caller, token)).encode()).decode()
    sock.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n" % (target, target, auth)).encode())
    data = b""
    while b"\r\n\r\n" not in data:
        got = sock.recv(1)
        if not got:
            break
        data += got
    top = data.split(b"\r\n", 1)[0]
    return (int(top.split()[1]) if top.startswith(b"HTTP/") else 0), sock


@pytest.mark.skipif(not os.path.exists(GATEWAY_PROGRAM), reason="a published copy: the gateway's build files are not part of it")
def test_under_swarm_unit_a_reaches_its_address_through_its_own_gateway_and_nothing_else_does(tmp_path, stand_in):
    """The Host's own list, the relay, and each unit's gateway program with the key the Host handed it: unit A through gateway
    A opens its address with the tunnel carried unread; unit A's token through gateway B, unit B through gateway B, and unit
    A's token from the application's own service (no gateway) open nothing. The loopback address stands in for the
    application's network, the one change made to the Host's list."""
    server = swarm_server(tmp_path, stand_in, relay_port=RELAY_PORT)
    with_relay(server)
    listed = {"apps": {APP: relay_list(server)}}
    entry = listed["apps"][APP]
    for e in [entry] + list(entry["units"].values()):
        e["source"] = [LOOPBACK_NET]
    path = str(tmp_path / "relay-under-test.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(listed, fh)
    upstream = Upstream(echo)
    relay = Relay(path, resolve=upstream.resolve, dial=upstream.dial)
    relay_port = relay.serve()
    gateways, procs = {}, []
    try:
        for unit in ("a", "b"):
            key = tmp_path / ("gateway-key-" + unit)
            key.write_text(gateway_key_sent(stand_in, unit)[1])
            host = "127.78.%d.%d" % (random.randint(1, 250), random.randint(1, 250))
            env = dict(os.environ, OAP_GATEWAY_LISTEN=host, OAP_GATEWAY_CALLER="%s--%s" % (APP, unit), OAP_GATEWAY_KEY_FILE=str(key),
                       OAP_GATEWAY_FORWARD="7001=127.0.0.1:9 7002=127.0.0.1:%d 7003=127.0.0.1:9 %d=127.0.0.1:%d" % (relay_port, UNIT_END, UNIT_END))
            procs.append(subprocess.Popen([sys.executable, GATEWAY_PROGRAM], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                          preexec_fn=default_signals))
            gateways[unit] = host
        for host in gateways.values():
            deadline = time.monotonic() + 10
            while True:
                try:
                    socket.create_connection((host, 7002), timeout=0.5).close()
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.05)
        token_a, token_b = entry["units"]["a"]["token"], entry["units"]["b"]["token"]
        status, sock = through(gateways["a"], 7002, ADDRESS, APP + "--a", token_a)
        with sock:
            assert status == 200, "unit A through its own gateway"
            sock.sendall(b"\x16\x03\x01 unread")
            assert sock.recv(100) == b"\x16\x03\x01 unread"
        for what, host, port, caller, token, want in [
                ("unit A's token through unit B's gateway", gateways["b"], 7002, APP + "--a", token_a, 407),
                ("unit B through its own gateway", gateways["b"], 7002, APP + "--b", token_b, 403),
                ("unit A's token from the application's own service", "127.0.0.1", relay_port, APP + "--a", token_a, 407),
                ("the application's own service", "127.0.0.1", relay_port, APP, entry["token"], 403)]:
            status, sock = through(host, port, ADDRESS, caller, token)
            sock.close()
            assert status == want, (what, status)
        assert len(upstream.dialed) == 1
    finally:
        for proc in procs:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        relay.close()
        upstream.close()
