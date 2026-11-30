# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Swarm driver, end to end against a stand-in provisioning service.

The real Host in a temporary folder, with "driver": "swarm" in host.json, talks HTTP to provisioner_stand_in.py, which
keeps what a provisioning service would keep and refuses what it must refuse. The web front's reload is the only
command still answered by host_stand_in, because under both drivers moving users between versions is a route change the
Host makes on the server. Nothing is started, no container exists, and nothing here reaches a live installation: what
must be proved on a real Swarm (the service as Swarm holds it, the network walls, the runner images themselves) is
proved on a test server, not here.
"""
import json
import os
import stat

import pytest

from host_stand_in import APP, Server
from oap_host import package as host_package
from oap_host import provisioner as prov
from oap_host.host import Host
from provisioner_stand_in import CEILING, CODE_PATH, CODE_VOLUME, CREDENTIAL, DATA_PATH, MASTER_KEY_FILE, RELAY, RUNNERS, SERVER, Provisioner, settings

PY311, PY312, NODE = (r["image"] for r in RUNNERS)
ONE, TWO = APP + "--1.0.0", APP + "--2.0.0"
VOLUME = "%s-data-%s" % (SERVER, APP)
WEB = {"apps_domain": "example.test", "host_prefix": "site-"}


@pytest.fixture(scope="module")
def provisioner():
    p = Provisioner().start()
    yield p
    p.stop()


@pytest.fixture
def stand_in(provisioner):
    provisioner.reset()
    return provisioner


class SwarmServer(Server):
    """A pretend server whose Host uses the Swarm driver: the table's commands go to the stand-in provisioning service,
    and the rest (the web front's reload) to host_stand_in's commands."""

    def __init__(self, tmp_path, provisioner, web=None, writable=False, swarm=None, **conf):
        super().__init__(tmp_path, web=web, driver="swarm", swarm=settings(provisioner, **(swarm or {})), **conf)
        with open(self.path("etc/oap-host/provisioner.key"), "w", encoding="utf-8") as fh:
            fh.write(CREDENTIAL)
        master = self.path(MASTER_KEY_FILE)        # the unit master key, a Swarm secret the server's provisioning gives the Host
        os.makedirs(os.path.dirname(master), exist_ok=True)
        with open(master, "wb") as fh:
            fh.write(b"m" * 32 + os.urandom(16).hex().encode())
        if not writable:
            for rel in ("etc/oap-host/host.json", "etc/oap-host/publishers.json") + (("etc/oap-host/web.json",) if web is not None else ()):
                os.chmod(self.path(rel), stat.S_IRUSR | stat.S_IRGRP)

    def host(self):
        h = Host(self.root)
        real = h.run

        def run(name, *args):
            if h.swarm is not None and h.swarm.handles(name):
                return real(name, *args)
            return self.run(name, *args)
        h.run = run
        return h


def approved(sealed):
    return host_package.asks(sealed.manifest)


def install(server, version="1.0.0", **keys):
    sealed = server.seal(version, **keys)
    h = server.install(sealed, approved_asks=approved(sealed))
    return sealed, h


def update(server, version="2.0.0", **keys):
    sealed = server.seal(version, **keys)
    h = server.host()
    h.consider(server.entry(sealed, approved_asks=approved(sealed), requested_at="2026-11-02"))
    return sealed, h


def last(h):
    return h.state["pending"][-1]


def ok(h):
    row = last(h)
    assert row["result"] == "ok", row
    return row


def spec_of(stand_in, instance):
    return stand_in.services[instance]["spec"]


def reloads(server):
    return [r for r in server.ran if r[0] == "web_reload"]


# --------------------------------------------------------------------------------------------------- the setting

def test_the_service_driver_is_the_default_and_asks_nothing_of_the_provisioning_service(tmp_path, stand_in):
    server = Server(tmp_path)
    h = server.host()
    assert h.driver == "service" and h.swarm is None
    install(server)
    assert stand_in.requests == []
    assert ("service", "start", "oap-app@%s.service" % ONE) in server.ran


def test_an_unknown_driver_is_refused_before_anything_changes(tmp_path, stand_in):
    server = Server(tmp_path, driver="kubernetes")
    _sealed, h = install(server)
    assert (last(h)["result"], last(h)["step"]) == ("refused", "driver")
    assert not os.path.exists(server.path("opt/lablynx/apps/" + APP))
    assert [r for r in server.ran if r[0] == "service"] == []


def test_a_row_of_the_record_that_names_a_driver_changes_nothing(tmp_path, stand_in):
    swarm = SwarmServer(tmp_path / "swarm", stand_in)
    sealed = swarm.seal()
    ok(swarm.install(sealed, approved_asks=approved(sealed), driver="service"))
    assert ONE in stand_in.services and not [r for r in swarm.ran if r[0] == "service"]
    stand_in.reset()
    plain = Server(tmp_path / "plain")
    sealed = plain.seal()
    h = plain.install(sealed, driver="swarm", swarm={"server": "elsewhere"})
    ok(h)
    assert stand_in.requests == [] and h.swarm is None


def test_settings_the_host_could_change_are_refused_under_the_swarm_driver(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in, writable=True)
    _sealed, h = install(server)
    assert (last(h)["result"], last(h)["step"]) == ("refused", "driver")
    assert "read-only" in last(h)["reason"]
    assert stand_in.requests == []


def test_a_swarm_setting_left_out_is_refused(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in, swarm={"relay": ""})
    _sealed, h = install(server)
    assert (last(h)["result"], last(h)["step"]) == ("refused", "driver")
    assert "relay" in last(h)["reason"]


# ------------------------------------------------------------------------------------------------------- install

def test_an_install_asks_for_the_volume_the_key_and_the_service_and_opens_only_when_healthy(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    _sealed, h = install(server)
    ok(h)
    assert VOLUME in stand_in.volumes
    assert stand_in.state(ONE) == "healthy"
    order = [stand_in.first(*c) for c in (("PUT", "/volume"), ("PUT", "/secrets/"), ("PUT", "/services/"), ("GET", "/services/"))]
    assert order == sorted(order) and None not in order
    assert len(reloads(server)) == 1
    assert server.route()["version"] == "1.0.0"
    assert stand_in.refused() == []


def test_the_service_is_in_the_one_allowed_shape(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    spec = spec_of(stand_in, ONE)
    assert spec["image"] == PY312 and prov.DIGEST.match(spec["image"])
    assert spec["user"] != "0:0" and not spec["user"].startswith("0:")
    assert (spec["read_only_root"], spec["no_new_privileges"], spec["cap_drop"], spec["cap_add"], spec["ports"]) == (True, True, ["ALL"], [], [])
    assert spec["networks"] == ["%s-app-%s" % (SERVER, APP)]
    assert spec["mounts"] == [
        {"kind": "code", "source": CODE_VOLUME, "subpath": APP + "/1.0.0", "target": CODE_PATH, "read_only": True},
        {"kind": "data", "source": VOLUME, "target": DATA_PATH, "read_only": False}]
    assert [s["target"] for s in spec["secrets"]] == ["oap_api_key"]
    assert spec["relay"] == RELAY and spec["replicas"] == 1


def test_the_package_sees_the_same_names_as_under_the_service_driver_and_its_key_only_as_a_secret(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    env = spec_of(stand_in, ONE)["env"]
    on_disk = server.env()
    assert "OAP_API_KEY" not in env and on_disk.pop("OAP_API_KEY") == "the-applications-key"
    assert env == on_disk
    assert {"OAP_APP", "OAP_APP_VERSION", "OAP_APP_PORT", "OAP_APP_HEALTH", "OAP_API_BASE", "OAP_PUBLIC_BASE"} <= set(env)


RELAY_PORT = 18719
OUTSIDE = [{"address": "api.outside.test:443", "reason": "It answers the assistant's questions"}]


def test_the_runners_forwarder_gets_relay_local_and_target_at_the_address_the_relay_url_names(tmp_path, stand_in):
    """The runner image starts its forwarder only when both names are set: the loopback address the application reaches
    the relay at, which is the address in OAP_RELAY_URL under both drivers, and the relay service, the request's relay."""
    server = SwarmServer(tmp_path, stand_in, relay_port=RELAY_PORT)
    install(server, outside=OUTSIDE)
    env = spec_of(stand_in, ONE)["env"]
    assert env["OAP_RELAY_LOCAL"] == "127.0.0.1:%d" % RELAY_PORT
    assert env["OAP_RELAY_TARGET"] == RELAY == spec_of(stand_in, ONE)["relay"]
    assert env["OAP_RELAY_URL"].startswith("http://%s:" % APP) and env["OAP_RELAY_URL"].endswith("@" + env["OAP_RELAY_LOCAL"])
    on_disk = server.env()
    assert on_disk["OAP_RELAY_URL"] == env["OAP_RELAY_URL"], "the application's relay address is the service driver's"
    assert "OAP_RELAY_LOCAL" not in on_disk and "OAP_RELAY_TARGET" not in on_disk, "the two names are the runner's, under Swarm only"
    assert stand_in.refused() == []


def test_without_a_relay_on_the_server_the_runner_gets_relay_local_and_target_neither(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server, outside=OUTSIDE)
    env = spec_of(stand_in, ONE)["env"]
    assert not {"OAP_RELAY_URL", "OAP_RELAY_LOCAL", "OAP_RELAY_TARGET"} & set(env)


def test_an_application_that_asks_for_no_outside_address_still_gets_relay_local_and_target(tmp_path, stand_in):
    """Every service the Host asks for is told the relay, so the runner's forwarder never depends on what a package asked:
    the relay's list, not the forwarder, decides what opens."""
    server = SwarmServer(tmp_path, stand_in, relay_port=RELAY_PORT)
    install(server)
    env = spec_of(stand_in, ONE)["env"]
    assert "OAP_RELAY_URL" not in env
    assert (env["OAP_RELAY_LOCAL"], env["OAP_RELAY_TARGET"]) == ("127.0.0.1:%d" % RELAY_PORT, RELAY)


def test_the_cpu_limit_is_one_cpu_unless_the_installation_says_otherwise(tmp_path, stand_in):
    server = SwarmServer(tmp_path / "one", stand_in)
    install(server)
    assert spec_of(stand_in, ONE)["limits"]["cpus"] == 1.0
    stand_in.reset()
    server = SwarmServer(tmp_path / "two", stand_in, swarm={"cpus": 2})
    install(server)
    assert spec_of(stand_in, ONE)["limits"]["cpus"] == 2.0


def test_the_manifests_memory_and_tasks_become_the_services_limits(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in, limits={"memory_mb": 2048, "tasks": 512})
    install(server, runtime={"language": "python", "memory_mb": 1024, "tasks": 256})
    limits = spec_of(stand_in, ONE)["limits"]
    assert (limits["memory_mb"], limits["tasks"]) == (1024, 256)


def test_without_stated_limits_the_template_limits_hold(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    limits = spec_of(stand_in, ONE)["limits"]
    assert (limits["memory_mb"], limits["tasks"]) == (512, 128)


def test_more_than_the_installation_allows_is_refused_before_anything_changes(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    _sealed, h = install(server, runtime={"language": "python", "memory_mb": CEILING["memory_mb"] * 4})
    assert (last(h)["result"], last(h)["step"]) == ("refused", "runtime")
    assert stand_in.requests == []


# ----------------------------------------------------------------------------------------------- the runner list

@pytest.mark.parametrize("wants, image", [(">=3.11", PY312), ("<3.12", PY311), (None, PY312)])
def test_the_runtime_picks_the_newest_runner_image_that_meets_the_range(tmp_path, stand_in, wants, image):
    server = SwarmServer(tmp_path, stand_in)
    runtime = {"language": "python"} if wants is None else {"language": "python", "version": wants}
    _sealed, h = install(server, runtime=runtime)
    row = ok(h)
    assert spec_of(stand_in, ONE)["image"] == image
    assert image in row["reason"], "the report, and so the audit entry, names the runner image's digest"


def test_a_node_package_gets_the_node_runner_image(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    files = {"server/app.js": b"console.log(1)\n"}
    sealed = server.seal(files=files, runtime={"language": "node", "version": ">=22"})
    ok(server.install(sealed, approved_asks=approved(sealed)))
    assert spec_of(stand_in, ONE)["image"] == NODE


@pytest.mark.parametrize("runtime, words", [({"language": "node"}, "node"), ({"language": "python", "version": ">=3.13"}, "3.13")])
def test_a_runtime_no_runner_image_gives_is_refused_with_the_reason_before_anything_changes(tmp_path, stand_in, runtime, words):
    server = SwarmServer(tmp_path, stand_in, swarm={"runners": [r for r in settings(stand_in)["runners"] if r.get("language") == "python"]})
    files = {"server/app.js": b"1\n"} if runtime["language"] == "node" else None
    sealed = server.seal(files=files, runtime=runtime)
    h = server.install(sealed, approved_asks=approved(sealed))
    row = last(h)
    assert (row["result"], row["step"]) == ("refused", "runtime")
    assert words in row["reason"] and "python 3.12.7" in row["reason"]
    assert stand_in.requests == []
    assert not os.path.exists(server.path("opt/lablynx/apps/" + APP))


def test_a_runner_image_named_by_a_tag_is_never_used(tmp_path, stand_in):
    tagged = [dict(r, image=r["image"].split("@")[0] + ":latest") for r in RUNNERS]
    server = SwarmServer(tmp_path, stand_in, swarm={"runners": tagged})
    _sealed, h = install(server)
    assert (last(h)["result"], last(h)["step"]) == ("refused", "runtime")
    assert "digest" in last(h)["reason"]
    assert stand_in.requests == []


def test_the_record_cannot_change_the_runner_list(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    rogue = [{"language": "python", "version": "9.9.9", "image": "registry.example.test/rogue@sha256:" + "9" * 64}]
    sealed = server.seal()
    ok(server.install(sealed, approved_asks=approved(sealed), runners=rogue, swarm={"runners": rogue}))
    assert spec_of(stand_in, ONE)["image"] == PY312


def test_a_runner_image_the_provisioning_service_does_not_hold_is_refused_there_and_the_reason_reported(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    stand_in.runners = [r for r in stand_in.runners if r["image"] != PY312]
    _sealed, h = install(server)
    row = last(h)
    assert (row["result"], row["step"]) == ("failed", "start")
    assert "not one of this server's runner images" in row["reason"]
    assert ONE not in stand_in.services and not reloads(server)


# ----------------------------------------------------------------------------------------- the address record

def test_the_address_opens_only_once_its_record_resolves(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in, web=WEB)
    _sealed, h = install(server)
    ok(h)
    assert stand_in.records[APP] == "site-%s.example.test" % APP
    assert stand_in.first("GET", "/dns") < len(stand_in.calls())
    assert len(reloads(server)) == 1


def test_a_record_that_does_not_resolve_keeps_the_address_closed_and_takes_the_version_away(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in, web=WEB)
    stand_in.resolves = False
    _sealed, h = install(server)
    assert (last(h)["result"], last(h)["step"]) == ("failed", "open")
    assert not reloads(server)
    assert not os.path.exists(server.path("etc/oap-host/routes/%s.json" % APP))
    assert ONE not in stand_in.services


def test_the_route_names_the_service_the_front_reaches(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    route = server.route()
    assert route["upstream"] == "%s:%d" % (prov.service_name(SERVER, ONE), route["port"])


# --------------------------------------------------------------------------------------------- the health check

def test_a_version_that_never_becomes_healthy_is_not_opened_and_is_taken_away(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    stand_in.unhealthy.add(ONE)
    _sealed, h = install(server)
    assert (last(h)["result"], last(h)["step"]) == ("failed", "health")
    assert not reloads(server)
    assert ONE not in stand_in.services
    assert [s for s, app in stand_in.secrets.items() if app == APP] == []


# -------------------------------------------------------------------------------------------------------- update

def test_an_update_backs_up_first_runs_side_by_side_and_switches_only_when_healthy(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    _sealed, h = update(server)
    ok(h)
    backup, new = stand_in.first("POST", "/volume/backups"), stand_in.first("PUT", "/services/" + TWO)
    assert backup is not None and backup < new
    assert stand_in.backups[APP] == [APP + "--1.0.0.tar.gz"]
    assert server.route()["version"] == "2.0.0"
    assert ONE not in stand_in.services and stand_in.state(TWO) == "healthy"
    assert stand_in.first("POST", "/services/%s/scale" % ONE) > new


def test_every_version_runs_as_the_same_user_on_the_same_volume(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    one = spec_of(stand_in, ONE)
    update(server)
    two = spec_of(stand_in, TWO)
    assert one["user"] == two["user"]
    assert one["mounts"][1] == two["mounts"][1]
    assert stand_in.mounting(VOLUME) == [TWO]


def test_no_other_application_mounts_the_volume(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    other = server.seal(app="other-app")
    ok(server.install(other, approved_asks=approved(other)))
    assert stand_in.mounting(VOLUME) == [ONE]
    assert stand_in.mounting("%s-data-other-app" % SERVER) == ["other-app--1.0.0"]


def test_a_failed_backup_stops_the_update_with_the_old_version_serving(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    stand_in.failing_backups.add(APP)
    _sealed, h = update(server)
    assert (last(h)["result"], last(h)["step"]) == ("failed", "data_backup")
    assert stand_in.state(ONE) == "healthy" and TWO not in stand_in.services
    assert server.route()["version"] == "1.0.0"


def test_a_failed_health_check_leaves_the_old_version_serving_and_switches_nothing(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    stand_in.unhealthy.add(TWO)
    _sealed, h = update(server)
    assert (last(h)["result"], last(h)["step"]) == ("failed", "health")
    assert stand_in.state(ONE) == "healthy" and TWO not in stand_in.services
    assert server.route()["version"] == "1.0.0" and len(reloads(server)) == 1


def test_a_declared_stops_old_change_scales_the_old_version_to_zero_before_the_new_one_starts(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    _sealed, h = update(server, data_change="stops_old")
    ok(h)
    stop, start = stand_in.first("POST", "/services/%s/scale" % ONE), stand_in.first("PUT", "/services/" + TWO)
    assert stop is not None and stop < start
    scaled = [b for m, p, b in stand_in.calls("POST", "/services/%s/scale" % ONE)]
    assert scaled[0] == {"replicas": 0}


def test_a_failed_stops_old_update_restores_the_volume_and_starts_the_old_version_again(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    stand_in.unhealthy.add(TWO)
    _sealed, h = update(server, data_change="stops_old")
    assert (last(h)["result"], last(h)["step"]) == ("failed", "health")
    assert stand_in.restored and stand_in.restored[0][1] == APP + "--1.0.0.tar.gz"
    assert stand_in.state(ONE) == "healthy" and server.route()["version"] == "1.0.0"


# ------------------------------------------------------------------------------------------------------ rollback

def test_an_approved_rollback_states_the_loss_restores_the_volume_with_nothing_running_and_switches_back(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    one, _h = install(server)
    update(server)
    h = server.host()
    view, _m, _sha = h.rollback_view(one.path)
    assert "lost" in view["would_lose"] and "2.0.0" in view["would_lose"]
    assert h.rollback(one.path, view["token"], "A. Admin") == 0
    row = last(h)
    assert (row["result"], row["action"], row["to_version"]) == ("ok", "rollback", "1.0.0")
    assert PY312 in row["reason"]
    assert stand_in.restored == [(APP, APP + "--1.0.0.tar.gz", [])], "nothing runs on the volume while it is put back"
    assert stand_in.state(ONE) == "healthy" and TWO not in stand_in.services
    assert server.route()["version"] == "1.0.0"


# ------------------------------------------------------------------------------------------------------- removal

def test_a_removal_closes_the_address_removes_the_service_and_record_and_leaves_the_volume_and_backups(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in, web=WEB)
    install(server)
    sealed, _h = update(server)
    h = server.host()
    h.consider(server.entry(sealed, action="remove", requested_at="2026-11-03"))
    row = ok(h)
    assert stand_in.services == {} and APP not in stand_in.records
    assert [s for s, app in stand_in.secrets.items() if app == APP] == []
    assert VOLUME in stand_in.volumes and stand_in.backups[APP]
    assert row["left_behind"] == ["volume " + VOLUME, "backup %s--1.0.0.tar.gz" % APP]
    assert not stand_in.calls("DELETE", "/volume")


# ------------------------------------------------------------------------------------ the application's network

def test_the_applications_network_is_joined_by_the_front_the_api_and_the_relay_and_nothing_else(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    assert spec_of(stand_in, ONE)["reached_by"] == ["front", "api", "relay"] == list(prov.REACHED_BY)
    assert stand_in.networks[APP] == ["api", "front", "relay"]
    assert prov.Client(stand_in.base, SERVER, CREDENTIAL).network(APP)["reached_by"] == ["api", "front", "relay"]
    update(server)
    assert spec_of(stand_in, TWO)["reached_by"] == ["front", "api", "relay"], "every version asks for the same three"


def test_a_removal_takes_the_applications_network_away_after_its_services(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in, web=WEB)
    sealed, _h = install(server)
    h = server.host()
    h.consider(server.entry(sealed, action="remove", requested_at="2026-11-03"))
    ok(h)
    assert APP not in stand_in.networks
    assert stand_in.first("DELETE", "/services/" + ONE) < stand_in.first("DELETE", "/network")
    assert VOLUME in stand_in.volumes, "the volume outlives the network"


def test_the_networks_removal_waits_behind_a_service_removal_that_waits(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in, web=WEB)
    sealed, _h = install(server)
    h = server.host()
    real = h.swarm.client.remove_service

    def away(*_a):
        stand_in.down = True
        return real(*_a)
    h.swarm.client.remove_service = away
    h.consider(server.entry(sealed, action="remove", requested_at="2026-11-03"))
    waits = [w["do"] for w in server.host().status()["waiting"]]
    assert waits.index("remove_service") < waits.index("remove_network")
    stand_in.down = False
    h = server.host()
    h.once()
    assert h.status()["waiting"] == [] and APP not in stand_in.networks and stand_in.services == {}


def test_a_network_is_never_removed_while_a_service_of_the_application_remains(stand_in):
    client, good = made(stand_in)
    client.put_service(APP, ONE, good)
    with pytest.raises(prov.Refused):
        client.remove_network(APP)
    assert stand_in.networks[APP] == ["api", "front", "relay"]
    client.remove_service(APP, ONE)
    client.remove_network(APP)
    assert APP not in stand_in.networks
    client.remove_network(APP)              # gone is done


@pytest.mark.parametrize("reached", [["front", "api", "relay", "db"], ["front", "api", "host"], ["front", "api", "relay", "relay"],
                                     ["front", "api"], ["front", "api", "worker"], ["front", "api", "relay", "other-app"], "front"])
def test_a_network_joined_by_another_stack_service_is_refused(stand_in, reached):
    client, spec = made(stand_in)
    spec["reached_by"] = reached
    with pytest.raises(prov.Refused):
        client.put_service(APP, ONE, spec)
    assert ONE not in stand_in.services and APP not in stand_in.networks


# ---------------------------------------------------------------------------------------------- the key changes

def test_a_new_key_becomes_a_new_secret_and_the_old_one_goes(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    sealed, _h = install(server)
    before = spec_of(stand_in, ONE)["secrets"][0]["name"]
    h = server.host()
    h.take_new_key(server.entry(sealed, app_key="a-new-key", app_key_ref="ref-2"))
    assert last(h)["result"] == "ok", last(h)
    after = spec_of(stand_in, ONE)["secrets"][0]["name"]
    assert after != before and before not in stand_in.secrets and after in stand_in.secrets


# -------------------------------------------------------------------------------- when the service is away

def test_a_start_while_the_provisioning_service_is_away_waits_and_finishes_on_a_later_pass(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    stand_in.down = True
    _sealed, h = install(server)
    assert h.state["job"] is not None and h.state["pending"] == []
    assert not reloads(server)
    stand_in.down = False
    h = server.host()
    h.once()
    assert h.state["job"] is None
    assert [r for r in h.state["pending"] if r.get("action") == "install"][-1]["result"] == "ok"
    assert stand_in.state(ONE) == "healthy" and len(reloads(server)) == 1


def test_with_the_service_away_a_failed_update_leaves_the_old_version_serving_and_the_cleanup_waits(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    install(server)
    stand_in.unhealthy.add(TWO)
    sealed = server.seal("2.0.0")
    h = server.host()
    real = h.swarm.do_health

    def health_then_away(app, version):
        answer = real(app, version)
        stand_in.down = True            # it goes away between the health check and the cleanup
        return answer
    h.swarm.do_health = health_then_away
    h.consider(server.entry(sealed, approved_asks=approved(sealed), requested_at="2026-11-02"))
    assert (last(h)["result"], last(h)["step"]) == ("failed", "health")
    assert server.route()["version"] == "1.0.0" and stand_in.state(ONE) == "healthy"
    waits = server.host().status()["waiting"]
    assert {w["do"] for w in waits} >= {"scale", "remove_service"}
    assert all(w.get("instance") == TWO for w in waits if "instance" in w)
    stand_in.down = False
    h = server.host()
    h.once()
    assert h.status()["waiting"] == [] and TWO not in stand_in.services
    assert stand_in.state(ONE) == "healthy"


def test_the_waiting_command_shows_what_waits(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    sealed, _h = install(server)
    stand_in.down = True
    h = server.host()
    h.consider(server.entry(sealed, action="remove", requested_at="2026-11-03"))
    assert ok(h)["action"] == "remove"
    assert {w["do"] for w in server.host().swarm.waiting()} == {"scale", "remove_service", "remove_secret", "remove_network"}
    stand_in.down = False
    server.host().once()
    assert server.host().swarm.waiting() == [] and stand_in.services == {} and stand_in.networks == {}


# ----------------------------------------------------------------------------------- what is not built yet

def test_a_platform_update_is_refused_with_the_reason_under_the_swarm_driver(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    h = server.host()
    h.platform_update({"app": "lablynx-oap", "version": "2.0.0", "sha256": "0" * 64, "package_id": 1, "action": "update"})
    assert (last(h)["result"], last(h)["step"]) == ("refused", "driver")
    assert stand_in.requests == []


def test_a_host_update_is_refused_with_the_reason_under_the_swarm_driver(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    with pytest.raises(host_package.Refused) as e:
        server.host().self_update(server.path("nothing.oappkg"), "A. Admin")
    assert e.value.step == "driver"


def test_status_says_which_driver_and_what_waits(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    status = server.host().status()
    assert (status["driver"], status["waiting"]) == ("swarm", [])
    assert "driver" not in Server(tmp_path / "plain").host().status()


# ------------------------------------------------------------------------- what the provisioning service refuses
#
# These speak to the stand-in directly, as a stolen Host credential would: the property is that the provisioning
# service, not the Host, keeps the credential narrow.

def made(stand_in, app=APP, instance=ONE):
    client = prov.Client(stand_in.base, SERVER, CREDENTIAL)
    client.make_volume(app)
    secret = prov.secret_of(instance, "k")
    client.make_secret(app, secret, "k")
    good = {"app": app, "version": instance.rpartition("--")[2], "image": PY312, "user": "10001:10001", "read_only_root": True,
            "no_new_privileges": True, "cap_drop": ["ALL"], "cap_add": [], "ports": [], "networks": ["%s-app-%s" % (SERVER, app)],
            "mounts": [{"kind": "code", "source": CODE_VOLUME, "subpath": "%s/%s" % (app, instance.rpartition("--")[2]), "target": CODE_PATH,
                        "read_only": True},
                       {"kind": "data", "source": "%s-data-%s" % (SERVER, app), "target": DATA_PATH, "read_only": False}],
            "secrets": [{"name": secret, "target": "oap_api_key"}],
            "env": {"OAP_APP": app, "OAP_RELAY_URL": "http://%s@127.0.0.1:%d" % (app, RELAY_PORT),
                    "OAP_RELAY_LOCAL": "127.0.0.1:%d" % RELAY_PORT, "OAP_RELAY_TARGET": RELAY},
            "limits": {"memory_mb": 512, "tasks": 128, "cpus": 1.0}, "health": {"path": "/healthz", "port": 18200},
            "relay": RELAY, "reached_by": ["front", "api", "relay"], "replicas": 1}
    return client, good


def test_a_request_in_the_allowed_shape_succeeds_as_the_control(stand_in):
    client, good = made(stand_in)
    client.put_service(APP, ONE, good)
    assert stand_in.state(ONE) == "healthy"


BAD = {
    "another image": lambda s: s.update(image="registry.example.test/anything@sha256:" + "f" * 64),
    "a published port": lambda s: s.update(ports=[{"published": 8080, "target": 18200}]),
    "another network": lambda s: s["networks"].append("%s-platform" % SERVER),
    "an extra mount": lambda s: s["mounts"].append({"kind": "bind", "source": "/var/run/docker.sock", "target": "/run/docker.sock", "read_only": False}),
    "a code mount that can be written": lambda s: s["mounts"][0].update(read_only=False),
    "another application's volume": lambda s: s["mounts"][1].update(source="%s-data-other-app" % SERVER),
    "an added capability": lambda s: s.update(cap_add=["NET_ADMIN"]),
    "capabilities kept": lambda s: s.update(cap_drop=[]),
    "a root user": lambda s: s.update(user="0:0"),
    "a writable root": lambda s: s.update(read_only_root=False),
    "new privileges": lambda s: s.update(no_new_privileges=False),
    "a privileged service": lambda s: s.update(privileged=True),
    "no limits": lambda s: s.update(limits={"memory_mb": 512, "tasks": 128}),
    "more CPU than the ceiling": lambda s: s["limits"].update(cpus=CEILING["cpus"] * 2),
    "the key in the environment": lambda s: s["env"].update(OAP_API_KEY="k"),
    "another relay": lambda s: s.update(relay="example.test:443"),
    "the forwarder carried to another target": lambda s: s["env"].update(OAP_RELAY_TARGET="%s-postgres:5432" % SERVER),
    "the forwarder carried to a unit's gateway": lambda s: s["env"].update(OAP_RELAY_TARGET="%s-gw-%s--a:7002" % (SERVER, APP)),
    "the forwarder's target without its local address": lambda s: s["env"].pop("OAP_RELAY_LOCAL"),
    "the forwarder's local address without its target": lambda s: s["env"].pop("OAP_RELAY_TARGET"),
    "a relay address with no forwarder": lambda s: [s["env"].pop(k) for k in ("OAP_RELAY_LOCAL", "OAP_RELAY_TARGET")],
    "the forwarder listening off the loopback": lambda s: s["env"].update(OAP_RELAY_LOCAL="0.0.0.0:%d" % RELAY_PORT),
    "a relay address the forwarder does not listen on": lambda s: s["env"].update(OAP_RELAY_LOCAL="127.0.0.1:%d" % (RELAY_PORT + 1)),
    "the database on its network": lambda s: s["reached_by"].append("db"),
    "no reached_by": lambda s: s.pop("reached_by"),
}


@pytest.mark.parametrize("what", sorted(BAD))
def test_a_request_outside_the_allowed_shape_is_refused(stand_in, what):
    client, spec = made(stand_in)
    BAD[what](spec)
    with pytest.raises(prov.Refused):
        client.put_service(APP, ONE, spec)
    assert ONE not in stand_in.services


def test_a_name_belonging_to_another_server_or_to_the_stack_is_refused(stand_in):
    elsewhere = prov.Client(stand_in.base, "client-two", CREDENTIAL)
    with pytest.raises(prov.Refused):
        elsewhere.make_volume(APP)
    with pytest.raises(prov.Refused):
        prov.Client(stand_in.base, SERVER, CREDENTIAL).make_volume("postgres")
    assert stand_in.volumes == set()


def test_another_applications_secret_is_refused(stand_in):
    client, spec = made(stand_in)
    made(stand_in, app="other-app", instance="other-app--1.0.0")
    other = next(s for s, app in stand_in.secrets.items() if app == "other-app")
    spec["secrets"] = [{"name": other, "target": "oap_api_key"}]
    with pytest.raises(prov.Refused):
        client.put_service(APP, ONE, spec)


def test_a_second_version_as_another_user_is_refused(stand_in):
    client, spec = made(stand_in)
    client.put_service(APP, ONE, spec)
    client, spec = made(stand_in, instance=TWO)
    spec["user"] = "10002:10002"
    with pytest.raises(prov.Refused):
        client.put_service(APP, TWO, spec)


def test_a_wrong_credential_is_never_acted_on(stand_in):
    with pytest.raises(prov.Away):
        prov.Client(stand_in.base, SERVER, "not-the-credential").make_volume(APP)
    assert stand_in.volumes == set()
