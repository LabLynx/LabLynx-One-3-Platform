# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Host gives every application it places the installation ID from the setup record (work list D.4032).

LabLynx's licensing knows an installation by the ID in its approved setup record (LabLynx.One's #10 R76; #103 R93). On a
stack that record is a secret of the platform's, and the stack file also gives it to the Host, named by
OAP_HOST_SETUP_RECORD_FILE. The real Host, under the Swarm driver against the stand-in /v1 API (test_swarm_v1.py), must:

  1. give the application exactly the record's "installation" as OAP_INSTALLATION_ID, and nothing else from the record;
  2. give nothing where no record is named (every server that has none keeps what it had);
  3. refuse, and start nothing, where a record is named but can't be read or has no usable ID, so an application never
     starts without the ID and checks in with one it made itself.

Planted fault: a Host that leaves the ID out of what it gives the application fails (1).
"""
import json

import pytest

from host_stand_in import APP
from oap_host import host as host_mod
from oap_host.host import Host
from test_swarm_v1 import WEB, V1Server, api, api_server, install, last, ok, puts_of  # noqa: F401  (fixtures)

ID = "lab-acme-0001"
RECORD = {"installation": ID, "client_name": "acme", "providers": [{"entityid": "https://idp.example.test",
                                                                     "mfa_values": [{"value": "mfa", "meaning": "x"}]}],
          "first_administrator": {"email": "someone@example.test"}}


def record(tmp_path, body):
    p = tmp_path / "setup-record.json"
    p.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    return str(p)


def placed_env(tmp_path, api):
    server = V1Server(tmp_path, api, web=WEB)
    _sealed, h = install(server)
    return h, puts_of(api)


def test_the_application_is_given_the_setup_records_installation_id_and_nothing_else_from_it(tmp_path, api, monkeypatch):
    monkeypatch.setenv(host_mod.SETUP_RECORD_ENV, record(tmp_path, RECORD))
    h, puts = placed_env(tmp_path, api)
    ok(h)
    env = puts[0]["env"]
    assert env.get("OAP_INSTALLATION_ID") == ID, env
    text = json.dumps(env)
    for leak in ("someone@example.test", "idp.example.test", "client_name", "acme\""):
        assert leak not in text, (leak, env)


def test_with_no_setup_record_named_nothing_is_given(tmp_path, api, monkeypatch):
    monkeypatch.delenv(host_mod.SETUP_RECORD_ENV, raising=False)
    h, puts = placed_env(tmp_path, api)
    ok(h)
    assert "OAP_INSTALLATION_ID" not in puts[0]["env"], puts[0]["env"]


@pytest.mark.parametrize("body", ["{not json", "[]", {"client_name": "acme"}, {"installation": ""},
                                  {"installation": "not an id #1"}, {"installation": 12345}])
def test_a_named_record_that_cant_give_an_id_is_refused_and_nothing_starts(tmp_path, api, monkeypatch, body):
    monkeypatch.setenv(host_mod.SETUP_RECORD_ENV, record(tmp_path, body))
    h, puts = placed_env(tmp_path, api)
    row = last(h)
    assert row["result"] != "ok" and host_mod.SETUP_RECORD_ENV in row["reason"], row
    assert not puts, "nothing was started without the installation ID"


def test_a_named_record_that_is_missing_is_refused(tmp_path, api, monkeypatch):
    monkeypatch.setenv(host_mod.SETUP_RECORD_ENV, str(tmp_path / "no-such-record.json"))
    h, puts = placed_env(tmp_path, api)
    row = last(h)
    assert row["result"] != "ok" and "can't be read" in row["reason"], row
    assert not puts


def test_planted_fault_a_host_that_leaves_the_id_out_is_caught(tmp_path, api, monkeypatch):
    monkeypatch.setenv(host_mod.SETUP_RECORD_ENV, record(tmp_path, RECORD))
    monkeypatch.setattr(Host, "installation_id", staticmethod(lambda: None))
    h, puts = placed_env(tmp_path, api)
    ok(h)
    assert puts[0]["env"].get("OAP_INSTALLATION_ID") != ID, "the property above would not have caught this fault"
