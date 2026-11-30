# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What an application needs to run, stated in its manifest. Written before the code, as its contract (Charter 17.5).

The manifest cannot say what an application needs today: the template fixes the interpreter and the limits, and it holds
closed what Node.js needs. What these add for whoever builds it. Each is a line to change here, with the reason, if the
build decides otherwise.

  THE MANIFEST. An optional key "runtime": {"language": "python" or "node", "version": ">=3.11", "memory_mb": 512, "tasks": 128}.
  language is required when the key is there, and the rest may be left out. A package with no runtime key is Python at the
  template's own limits, so a package sealed before this keeps its meaning.

  asks() (see test_application_reach.py) adds runtime:node and opens:MemoryDenyWriteExecute for Node.js, and memory:<n> and
  tasks:<n> for a stated limit. So the administrator sees them, and an update that raises one stops for a new approval. Package
  rows gain "runtime".

  THE SERVER'S OWN SAY. host.json gains "runtimes": {"python": {"version": "3.12.3"}, "node": {"version": "20.11.1"}} and "limits":
  {"memory_mb": 2048, "tasks": 512}. A language not in runtimes is one this server cannot run. With no runtimes at all, a package
  that states no runtime still installs. A version the server cannot confirm is refused. Each refusal comes before anything
  changes, with a reason that names what was asked and what this server has. A Node.js package holds server/app.js.

  THE TEMPLATE. A second one, oap/deploy/oap-app-node@.service, runs server/app.js under node. It differs from oap-app@.service in
  ExecStart, in MemoryDenyWriteExecute=false and in the Python-only environment, and nowhere else, so nothing opens by accident.
  The Host starts it as oap-app-node@<app>--<version>.service, and the Host's permission rule admits that name and no other new one.

  THE LIMITS. One more command in host.json: app_limits UNIT MEMORY_MB TASKS, run before the service starts. If it fails, the
  service does not start. A manifest that states no limit runs no such command.

  THE PLATFORM'S VERSION. A wanted row gains platform_version, the running platform's. The Host checks requires.oap against that
  on every installation, including where it does not run the platform itself. Where it can learn no version at all it
  refuses a package that states requires.oap, rather than skip the check. every other stand-in for the record has to
  carry platform_version once this is built.

Scratch database and temporary folders only. Nothing is started, and nothing here reaches a live installation.
"""
import os
import re

import pytest

from host_stand_in import Server
from oap import __version__ as PLATFORM_VERSION
from oap.packages import manifest as M
from oap_host import package as host_package
from test_application_reach import approve_all, put_wanted
from test_packages_api import host_key, package, upload, uploaded, wanted_row  # noqa: F401  (host_key is a fixture)

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEPLOY = os.path.join(HERE, "deploy")
if not os.path.exists(os.path.join(DEPLOY, "oap-app@.service")):
    pytest.skip("a published copy: the deploy folder is not part of it", allow_module_level=True)

NOT_BUILT = pytest.mark.xfail(strict=True, reason="not built yet")
NODE_FILES = {"server/app.js": b"console.log('hello')\n", "browser/index.html": b"<p>hello</p>\n"}
RUNTIMES = {"python": {"version": "3.12.3"}, "node": {"version": "20.11.1"}}
LIMITS = {"memory_mb": 2048, "tasks": 512}
NODE = {"language": "node", "version": ">=20"}
HIGH = {"language": "python", "memory_mb": 1024, "tasks": 256}
PYTHON_UNIT = "oap-app@%s.service" % "sample-app--1.0.0"
NODE_UNIT = "oap-app-node@%s.service" % "sample-app--1.0.0"
_serial = iter(range(1, 100000))


def _next(stem):
    return "%s-%d" % (stem, next(_serial))


def read(name):
    with open(os.path.join(DEPLOY, name), encoding="utf-8") as fh:
        return fh.read()


def server_here(tmp_path, **conf):
    return Server(tmp_path, **dict({"runtimes": RUNTIMES, "limits": LIMITS}, **conf))


def install(server, files=None, **keys):
    sealed = server.seal(files=files, **keys)
    asks = host_package.asks(sealed.manifest) if hasattr(host_package, "asks") else []
    return server.install(sealed, approved_asks=asks, platform_version="1.0.0")


def refused(h):
    return [r for r in h.state["pending"] if r["result"] == "refused"]


def assert_nothing_changed(server):
    assert not server.running
    assert not os.path.exists(server.path("opt/lablynx/apps/sample-app"))
    assert not os.path.exists(server.path("etc/oap-host/routes/sample-app.json"))


# ----------------------------------------------------------------------------------------------------- the manifest

def test_the_platform_keeps_and_shows_a_runtime(client, world):
    pkg = uploaded(client, world, _next("runs"), extra={"runtime": HIGH})
    assert pkg["runtime"] == HIGH and {"memory:1024", "tasks:256"} <= set(pkg["asks"])


def test_the_approval_shows_what_a_runtime_opens(client, world):
    pkg = uploaded(client, world, _next("opens"), extra={"runtime": NODE})
    assert {"runtime:node", "opens:MemoryDenyWriteExecute"} <= set(pkg["asks"])


def test_the_platform_and_the_host_agree_on_what_a_runtime_asks():
    manifest = {"permissions": [], "runtime": dict(NODE, memory_mb=1024, tasks=256)}
    assert M.asks(manifest) == host_package.asks(manifest) == ["memory:1024", "opens:MemoryDenyWriteExecute", "runtime:node", "tasks:256"]


def test_python_opens_nothing():
    assert host_package.asks({"permissions": [], "runtime": {"language": "python"}}) == []


def test_an_update_raising_a_limit_stops_for_a_new_approval(client, world):
    app = _next("raises")
    first = uploaded(client, world, app, extra={"runtime": {"language": "python", "memory_mb": 256}})
    approve_all(client, world, first)
    assert put_wanted(client, world, app, first).status_code == 200
    newer = uploaded(client, world, app, "2.0.0", extra={"runtime": {"language": "python", "memory_mb": 1024}})
    r = put_wanted(client, world, app, newer)
    assert r.status_code == 409 and "memory:1024" in r.text


BAD_RUNTIMES = [{"version": ">=3"}, {"language": "ruby"}, {"language": "java"}, {"language": "python", "memory_mb": 0}, {"language": "python", "memory_mb": "512M"},
                {"language": "python", "tasks": -1}, {"language": "python", "memory_mb": True}, {"language": "python", "path": "/bin/sh"},
                {"language": "python", "exec_start": "/bin/sh"}, {"language": "python", "version": 3}, "python", ["python"]]


@pytest.mark.parametrize("runtime", BAD_RUNTIMES, ids=range(len(BAD_RUNTIMES)))
def test_a_runtime_the_format_does_not_know_is_refused_on_both_sides(client, world, runtime):
    assert upload(client, world, package(_next("odd"), extra={"runtime": runtime})).status_code == 422
    assert host_package.beyond_api({"permissions": [], "runtime": runtime})


def test_the_host_reads_a_good_runtime_as_within_what_a_package_may_ask():
    assert host_package.beyond_api({"permissions": [], "runtime": HIGH}) == []


# --------------------------------------------------------------------------------------------------------- the Host

def test_a_package_that_states_nothing_runs_as_python_under_the_template(tmp_path):
    server = Server(tmp_path)
    server.install(server.seal())
    assert server.running == {PYTHON_UNIT}


def test_a_python_package_stating_a_version_this_server_has_runs(tmp_path):
    server = server_here(tmp_path)
    h = install(server, runtime={"language": "python", "version": ">=3.11"})
    assert [r["result"] for r in h.state["pending"]] == ["ok"] and server.running == {PYTHON_UNIT}


def test_a_node_package_runs_under_the_node_template(tmp_path):
    server = server_here(tmp_path)
    h = install(server, files=NODE_FILES, runtime=NODE)
    assert [r["result"] for r in h.state["pending"]] == ["ok"] and server.running == {NODE_UNIT}
    assert server.route()["unit"] == NODE_UNIT


def test_a_node_package_is_stopped_under_the_unit_it_runs_under(tmp_path):
    server = server_here(tmp_path)
    install(server, files=NODE_FILES, runtime=NODE)
    sealed = server.seal("2.0.0", files=NODE_FILES, runtime=NODE)
    h = server.host()
    h.consider(server.entry(sealed, approved_asks=host_package.asks(sealed.manifest), platform_version="1.0.0", requested_at="2026-11-02"))
    assert server.running == {"oap-app-node@%s.service" % "sample-app--2.0.0"}


def test_a_node_package_with_no_entry_point_is_refused(tmp_path):
    server = server_here(tmp_path)
    h = install(server, runtime=NODE)
    assert "app.js" in refused(h)[0]["reason"]
    assert_nothing_changed(server)


@pytest.mark.parametrize("runtime, words", [({"language": "python", "version": ">=3.99"}, "3.12.3"), ({"language": "node", "version": ">=99"}, "20.11.1"),
                                            ({"language": "python", "memory_mb": 4096}, "2048"), ({"language": "python", "tasks": 4096}, "512")],
                         ids=["python-version", "node-version", "memory", "tasks"])
def test_what_this_server_cannot_give_is_refused_before_anything_changes(tmp_path, runtime, words):
    server = server_here(tmp_path)
    h = install(server, files=dict(NODE_FILES, **{"server/app.py": b"\n"}), runtime=runtime)
    assert len(refused(h)) == 1 and words in refused(h)[0]["reason"]
    assert_nothing_changed(server)


def test_a_language_this_server_does_not_have_is_refused(tmp_path):
    server = server_here(tmp_path, runtimes={"python": RUNTIMES["python"]})
    h = install(server, files=NODE_FILES, runtime=NODE)
    assert len(refused(h)) == 1 and "node" in refused(h)[0]["reason"].lower()
    assert_nothing_changed(server)


def test_a_version_this_server_cannot_confirm_is_refused(tmp_path):
    server = Server(tmp_path)
    h = install(server, runtime={"language": "python", "version": ">=3.11"})
    assert len(refused(h)) == 1 and ">=3.11" in refused(h)[0]["reason"]
    assert_nothing_changed(server)


def test_the_host_refuses_an_opened_setting_nobody_approved(tmp_path):
    server = server_here(tmp_path)
    h = server.install(server.seal(files=NODE_FILES, runtime=NODE), approved_asks=["runtime:node"], platform_version="1.0.0")
    assert len(refused(h)) == 1 and "MemoryDenyWriteExecute" in refused(h)[0]["reason"]
    assert_nothing_changed(server)


def test_stated_limits_are_set_before_the_service_starts(tmp_path):
    server = server_here(tmp_path)
    install(server, runtime=HIGH)
    assert server.first("app_limits", PYTHON_UNIT, "1024", "256") < server.first("service", "start", PYTHON_UNIT)


def test_a_package_that_states_no_limit_runs_no_such_command(tmp_path):
    server = Server(tmp_path)
    server.install(server.seal())
    assert server.first("app_limits") is None


def test_limits_that_cannot_be_set_stop_the_start(tmp_path):
    server = server_here(tmp_path)
    server.failing.add("app_limits")
    h = install(server, runtime=HIGH)
    assert not server.running and h.state["pending"][-1]["result"] == "failed"


# ---------------------------------------------------------------------------------------- the platform's own version

def test_the_record_says_which_platform_is_running(client, world, host_key):  # noqa: F811
    app = _next("told")
    pkg = uploaded(client, world, app, permissions=())
    approve_all(client, world, pkg)
    assert put_wanted(client, world, app, pkg).status_code == 200
    assert wanted_row(client, {"Authorization": host_key}, app)["platform_version"] == PLATFORM_VERSION


def test_an_unsupported_platform_is_refused_where_the_host_does_not_run_it(tmp_path):
    server = Server(tmp_path)
    h = server.install(server.seal(requires={"oap": ">=9"}), platform_version="1.0.0")
    assert len(refused(h)) == 1 and ">=9" in refused(h)[0]["reason"] and "1.0.0" in refused(h)[0]["reason"]
    assert_nothing_changed(server)


def test_the_check_is_not_skipped_when_no_version_is_known(tmp_path):
    """The stand-in's record names a version, as the record does once this is built, so this row says it knows none."""
    server = Server(tmp_path)
    h = server.install(server.seal(requires={"oap": ">=0.0.1"}), platform_version=None)
    assert len(refused(h)) == 1
    assert_nothing_changed(server)


def test_a_supported_platform_installs(tmp_path):
    server = Server(tmp_path)
    h = server.install(server.seal(requires={"oap": ">=0.0.1"}), platform_version="1.0.0")
    assert [r["result"] for r in h.state["pending"]] == ["ok"]


def test_a_package_that_requires_nothing_needs_no_version(tmp_path):
    server = Server(tmp_path)
    h = server.install(server.seal(requires={}))
    assert [r["result"] for r in h.state["pending"]] == ["ok"]


# --------------------------------------------------------------------------------------------- the server's own files

def _settings(text, leave_out=()):
    lines = [line.strip() for line in text.splitlines()]
    return {line for line in lines if line and not line.startswith("#") and not line.startswith(leave_out)}


def test_the_node_template_differs_only_where_it_must():
    python, node = read("oap-app@.service"), read("oap-app-node@.service")
    allowed = ("ExecStart=", "MemoryDenyWriteExecute=", "Environment=", "Description=")
    assert _settings(python, allowed) == _settings(node, allowed)
    assert "MemoryDenyWriteExecute=false" in node
    assert re.search(r"^ExecStart=\S*node\s+\S*/server/app\.js$", node, re.M)


def test_the_python_template_keeps_writable_executable_memory_closed():
    assert "MemoryDenyWriteExecute=true" in read("oap-app@.service")


def _units_the_rule_admits():
    rule = read("50-oap-host.rules")
    return [re.compile(pattern) for pattern in re.findall(r"/(\^oap-app[^\n]*?\$)/\.test\(unit\)", rule)]


def _admitted(unit):
    return any(pattern.match(unit) for pattern in _units_the_rule_admits())


def test_the_hosts_rule_admits_the_node_template():
    assert _admitted(NODE_UNIT)


@pytest.mark.parametrize("unit", ["oap-app-other@%s.service" % "sample-app--1.0.0", "oap-api.service", "oap-app-node@%s.service" % "sample-app", "ssh.service"])
def test_the_hosts_rule_admits_no_other_name(unit):
    assert not _admitted(unit)


def test_the_hosts_rule_admits_the_python_template():
    assert _admitted(PYTHON_UNIT)
