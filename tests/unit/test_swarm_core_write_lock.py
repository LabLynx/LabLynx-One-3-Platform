# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Core's write-lock credential under the Swarm driver (#103 R93 (11), R115 (4); #111 R72 (1); John Jones, 2026-12-04).

The Host attaches it, as the service driver's LoadCredential does: to the service of lablynx-one and no other, as one
existing Swarm secret of the stack's, read-only (0400, owned by the application's user), at /run/secrets/oap_write_lock,
with OAP_WRITE_LOCK_CREDENTIAL_FILE naming that path. It names the secret and never makes, reads or logs its value. Where
the secret is missing, Core starts without it (R72 (7): it cannot set the lock and the site stays locked) and the report
says so. Both the full provisioning API and lablynxone-api's /v1 are proved, against the stand-ins; nothing runs.
"""
import os

import pytest

import host_stand_in  # noqa: F401  (puts the Host's code on the path, as the other Swarm tests' first import does)
from oap_host import swarm as swarm_mod
from provisioner_stand_in import WRITE_LOCK_ENV, WRITE_LOCK_SECRET, Provisioner
from test_swarm_driver import SwarmServer, approved, last, spec_of
from test_swarm_v1 import V1Server, api, api_server  # noqa: F401  (fixtures)

CORE = "lablynx-one"
VALUE = "WL-VALUE-must-never-reach-the-host-0f9e8d7c6b5a"
LOCK = {"name": WRITE_LOCK_SECRET, "target": "oap_write_lock", "uid": "10001", "gid": "10001", "mode": 0o400}
PATH = "/run/secrets/oap_write_lock"


@pytest.fixture(scope="module")
def provisioner():
    p = Provisioner().start()
    yield p
    p.stop()


@pytest.fixture
def stand_in(provisioner):
    provisioner.reset()
    provisioner.stack_secrets[WRITE_LOCK_SECRET] = VALUE
    return provisioner


def install(server, app=CORE, version="1.0.0"):
    sealed = server.seal(version, app=app)
    return sealed, server.install(sealed, approved_asks=approved(sealed))


def v1_body(api_, app):
    puts = [b for m, p, b in api_.calls("PUT") if p == "/v1/apps/%s" % app]
    assert puts, api_.requests
    return puts[-1]


def everything_the_host_wrote(root):
    out = b""
    for where, _dirs, files in os.walk(root):
        for f in files:
            try:
                with open(os.path.join(where, f), "rb") as fh:
                    out += fh.read()
            except OSError:
                pass
    return out


# --------------------------------------------------------------------------------------------- the full API

def test_cores_service_carries_its_write_lock_secret_read_only_and_names_its_file(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    _s, h = install(server)
    assert last(h)["result"] == "ok", last(h)
    spec = spec_of(stand_in, CORE + "--1.0.0")
    assert spec["secrets"][0]["target"] == "oap_api_key"
    assert spec["secrets"][1:] == [LOCK]
    assert spec["env"][WRITE_LOCK_ENV] == PATH
    assert "WITHOUT" not in last(h)["reason"]


@pytest.mark.parametrize("app", ["sample-app", "lablynx-one-x", "lablynx", "xlablynx-one", "lablynx-one2"])
def test_no_other_application_gets_the_secret_or_its_file(tmp_path, stand_in, app):
    server = SwarmServer(tmp_path, stand_in)
    _s, h = install(server, app=app)
    assert last(h)["result"] == "ok", last(h)
    spec = spec_of(stand_in, app + "--1.0.0")
    assert [s["target"] for s in spec["secrets"]] == ["oap_api_key"]
    assert WRITE_LOCK_ENV not in spec["env"]


def test_a_planted_file_name_in_another_applications_env_is_taken_out(tmp_path, stand_in, monkeypatch):
    real = swarm_mod.Swarm.env_of
    monkeypatch.setattr(swarm_mod.Swarm, "env_of", lambda self, a, v: dict(real(self, a, v), **{WRITE_LOCK_ENV: PATH}))
    server = SwarmServer(tmp_path, stand_in)
    _s, h = install(server, app="sample-app")
    assert last(h)["result"] == "ok", last(h)
    assert WRITE_LOCK_ENV not in spec_of(stand_in, "sample-app--1.0.0")["env"]


def test_a_record_naming_core_for_another_package_is_refused_and_attaches_nothing(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in)
    sealed = server.seal("1.0.0", app="sample-app")
    h = server.install(sealed, approved_asks=approved(sealed), app=CORE)
    assert (last(h)["result"], last(h)["step"]) == ("refused", "seal")
    assert not [b for _m, p, b in stand_in.calls("PUT", "/services/") if len(b.get("secrets") or []) > 1]


def test_a_missing_secret_is_reported_and_core_starts_without_it_then_gets_it(tmp_path, stand_in):
    stand_in.stack_secrets.clear()
    server = SwarmServer(tmp_path, stand_in)
    _s, h = install(server)
    row = last(h)
    assert row["result"] == "ok", row
    assert "WITHOUT its write-lock credential" in row["reason"] and WRITE_LOCK_SECRET in row["reason"]
    assert [r for r in stand_in.refused() if r[0] == "PUT" and "/services/" in r[1] and len(r[2]["secrets"]) == 2]
    spec = spec_of(stand_in, CORE + "--1.0.0")
    assert [s["target"] for s in spec["secrets"]] == ["oap_api_key"] and WRITE_LOCK_ENV not in spec["env"]
    stand_in.stack_secrets[WRITE_LOCK_SECRET] = VALUE        # the operator makes it
    assert h.service("restart", h.unit(CORE, "1.0.0"))
    spec = spec_of(stand_in, CORE + "--1.0.0")
    assert spec["secrets"][1:] == [LOCK] and spec["env"][WRITE_LOCK_ENV] == PATH
    assert h.swarm.notice(CORE) == ""


def test_the_secrets_name_follows_the_stack_or_the_setting(tmp_path, stand_in):
    stand_in.stack_secrets["acme_core_write_lock"] = VALUE
    server = SwarmServer(tmp_path / "a", stand_in, swarm={"stack": "acme"})
    _s, h = install(server)
    assert spec_of(stand_in, CORE + "--1.0.0")["secrets"][1]["name"] == "acme_core_write_lock"
    stand_in.reset()
    stand_in.stack_secrets["named-one"] = VALUE
    server = SwarmServer(tmp_path / "b", stand_in, swarm={"core_write_lock_secret": "named-one"})
    _s, h = install(server)
    assert spec_of(stand_in, CORE + "--1.0.0")["secrets"][1]["name"] == "named-one"


def test_a_name_that_is_not_a_secrets_name_is_refused_before_anything_changes(tmp_path, stand_in):
    server = SwarmServer(tmp_path, stand_in, swarm={"core_write_lock_secret": "bad name/../x"})
    _s, h = install(server)
    assert (last(h)["result"], last(h)["step"]) == ("refused", "driver")
    assert stand_in.calls("PUT") == []


def test_the_value_never_reaches_the_host_its_files_its_report_or_its_output(tmp_path, stand_in, capfd):
    server = SwarmServer(tmp_path, stand_in)
    _s, h = install(server)
    assert last(h)["result"] == "ok"
    said = capfd.readouterr()
    assert VALUE not in said.out + said.err
    assert VALUE not in repr(h.state) and VALUE not in repr(stand_in.requests)
    assert VALUE.encode() not in everything_the_host_wrote(server.root)


# ---------------------------------------------------------------------------------------------- under /v1

def test_v1_cores_body_alone_names_the_secret_and_its_file(tmp_path, api):  # noqa: F811
    api.stack_secrets[WRITE_LOCK_SECRET] = VALUE
    server = V1Server(tmp_path / "core", api)
    _s, h = install(server)
    assert last(h)["result"] == "ok", last(h)
    body = v1_body(api, CORE)
    assert body["secrets"] == [LOCK] and body["env"][WRITE_LOCK_ENV] == PATH
    other = V1Server(tmp_path / "other", api)
    _s, h = install(other, app="sample-app")
    assert last(h)["result"] == "ok", last(h)
    body = v1_body(api, "sample-app")
    assert "secrets" not in body and WRITE_LOCK_ENV not in body["env"]


def test_v1_a_missing_secret_is_reported_and_a_restart_attaches_it_once_made(tmp_path, api, capfd):  # noqa: F811
    server = V1Server(tmp_path, api)
    _s, h = install(server)
    row = last(h)
    assert row["result"] == "ok" and "WITHOUT its write-lock credential" in row["reason"], row
    body = v1_body(api, CORE)
    assert "secrets" not in body and WRITE_LOCK_ENV not in body["env"]
    api.stack_secrets[WRITE_LOCK_SECRET] = VALUE
    assert h.service("restart", h.unit(CORE, "1.0.0"))
    body = v1_body(api, CORE)
    assert body["secrets"] == [LOCK] and body["env"][WRITE_LOCK_ENV] == PATH
    said = capfd.readouterr()
    assert VALUE not in said.out + said.err and VALUE.encode() not in everything_the_host_wrote(server.root)
