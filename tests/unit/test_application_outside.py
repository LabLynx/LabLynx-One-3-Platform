# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Outside addresses and the relay LabLynx OAP Host runs on localhost (Charter 6.3 item 2, 12.4). Written before the code.

An application's own service stays blocked from the network. It asks for an outside address in one of two ways, and an
address opens only when an administrator of the installation approves it, on a list the relay holds. What these add for
whoever builds it. Each is a line to change here, with the reason, if the build decides otherwise.

  THE MANIFEST. Optional keys:
      "outside":          [{"address": "api.example.test:443", "reason": "..."}]    a host name and a port; a reason is required.
                          No wildcard, scheme, path, bare IP address, or a name of this machine.
      "outside_purposes": [{"purpose": "instruments", "reason": "..."}]             a purpose is a name, as a package name is.
  asks() (see test_application_reach.py) adds outside:<address> and purpose:<purpose>. Approving a package means an
  administrator saw these. It opens nothing. Package rows gain both keys.

  THE LIST.
      GET    /api/v2/oap/outside-addresses       Site administrator. [{app, address, purpose, reason, approval}], the addresses
                                                 approved. purpose is null for an address the manifest names. approval is null
                                                 or {by, at}, as on a removal.
      PUT    /api/v2/oap/outside-addresses/{app} Site administrator. {address, purpose?, approve?}. 200 the row. 422 when the
                                                 wanted package's manifest neither names that address nor declares that purpose.
                                                 approve: true records the approval that a validated installation asks for.
      DELETE /api/v2/oap/outside-addresses/{app} Site administrator. {address}. 200.
  Each PUT and DELETE writes audit category application.outside_address, detail {app, address, purpose, change}, where
  change is approved or withdrawn. An application's key is refused all three. An address under a purpose may be on a
  private network, because an instrument is. One the manifest names may not.

  THE HOST. A wanted row gains approved_addresses, the rows above for that application, and no new route is opened to the
  Host's key. On every pass, whether or not the version changed, the Host writes etc/oap-host/relay.json:
      {"apps": {"<app>": {"token": "...", "addresses": [{"address": "...", "private": false}]}}}
  It writes an address only if the installed package's sealed manifest names it, or declares its purpose, so a stolen
  administrator key opens nothing a sealed package did not ask for. private is true only for a purpose. Anything else
  there is left out and reported once, result refused, step relay, action update. An installation marked validated also
  leaves out a row with no approval. The token is the Host's, one for each application, and is in no report. The
  application's env file gains OAP_RELAY_URL, an http address on the loopback at relay_port from host.json, with the
  application's name and token as its user and password, when its manifest asks for either key.

  THE RELAY. oap_host.relay.Relay(list_file, resolve=None, dial=None). serve() binds 127.0.0.1 on a free port and returns the
  port, close() stops it, and resolve(host) -> [ip, ...] and dial(ip, port) -> socket are arguments so a test needs no
  network. It answers HTTP CONNECT host:port, with Proxy-Authorization Basic <app>:<token>. It reads the list on each
  request, so a withdrawn address closes at once. 200 and a tunnel, 407 for a wrong token, 403 and a plain sentence naming the
  address for anything else, and it dials the very address it checked, so a name cannot change between the two. No address
  on this machine or link-local ever opens, on any row. A private-network address opens only on a private row. `python -m
  oap_host relay` runs it, and oap/deploy/oap-relay.service is its unit. oap-apps.nft gains `define relay_port` and a second
  accept line, `tcp dport $relay_port accept`; test_app_port_limit.py's first test expects one line and has to say two.

Scratch database, temporary folders and loopback sockets only. Nothing here reaches a live installation or the outside.
"""
import base64
import json
import os
import re
import socket
import threading

import pytest

from host_stand_in import APP, Server
from oap_host import package as host_package
from test_application_reach import approve_all, put_wanted
from test_packages_api import host_key, package, upload, uploaded, wanted_row  # noqa: F401  (host_key is a fixture)

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEPLOY = os.path.join(HERE, "deploy")
if not os.path.exists(os.path.join(DEPLOY, "oap-apps.nft")):
    pytest.skip("a published copy: the deploy folder is not part of it", allow_module_level=True)

LIST = "/api/v2/oap/outside-addresses"
ADDRESS = "api.outside.test:443"
OTHER = "feed.outside.test:443"
INSTRUMENT = "balance.lab.test:9000"
OUTSIDE = [{"address": ADDRESS, "reason": "It answers the assistant's questions"}]
PURPOSES = [{"purpose": "instruments", "reason": "A laboratory's own instruments"}]
PUBLIC_IP = ".".join(("93", "184", "216", "34"))     # a real public address, never dialed: the documentation ranges count as private
PRIVATE_IP = ".".join(("10", "1", "2", "3"))
RELAY_PORT = 18199
TOKEN = "the-applications-relay-token"
_serial = iter(range(1, 100000))


def _next(stem):
    return "%s-%d" % (stem, next(_serial))


def read(name):
    with open(os.path.join(DEPLOY, name), encoding="utf-8") as fh:
        return fh.read()


# ----------------------------------------------------------------------------------------------- the manifest

def test_a_package_may_name_an_address_with_its_reason(client, world):
    pkg = uploaded(client, world, _next("names"), extra={"outside": OUTSIDE})
    assert pkg["outside"] == OUTSIDE and "outside:" + ADDRESS in pkg["asks"]


def test_a_package_may_declare_a_purpose(client, world):
    pkg = uploaded(client, world, _next("declares"), extra={"outside_purposes": PURPOSES})
    assert pkg["outside_purposes"] == PURPOSES and "purpose:instruments" in pkg["asks"]


def test_the_host_reads_both_keys_as_within_what_a_package_may_ask():
    assert host_package.beyond_api({"permissions": [], "outside": OUTSIDE, "outside_purposes": PURPOSES}) == []


BAD_OUTSIDE = [[{"address": ADDRESS}], [{"address": ADDRESS, "reason": "  "}], [{"address": "*.outside.test:443", "reason": "x"}],
               [{"address": "https://api.outside.test", "reason": "x"}], [{"address": "api.outside.test", "reason": "x"}],
               [{"address": "api.outside.test:443/path", "reason": "x"}], [{"address": "api.outside.test:443\n", "reason": "x"}],
               [{"address": "localhost:5432", "reason": "x"}], [{"address": "127.0.0.1:5432", "reason": "x"}], [{"address": "[::1]:5432", "reason": "x"}],
               [{"address": "169.254.169.254:80", "reason": "x"}], [{"address": PRIVATE_IP + ":443", "reason": "x"}], [{"address": "api.outside.test:0", "reason": "x"}],
               [{"address": "api.outside.test:70000", "reason": "x"}], [{"address": ADDRESS, "reason": "x", "port": 22}], "everywhere", [ADDRESS]]
BAD_PURPOSES = [[{"purpose": "instruments"}], [{"purpose": "Not A Name", "reason": "x"}], [{"purpose": "instruments\n", "reason": "x"}], "instruments"]


@pytest.mark.parametrize("value", BAD_OUTSIDE, ids=range(len(BAD_OUTSIDE)))
def test_an_address_that_is_not_one_is_refused_on_both_sides(client, world, value):
    """These hold today because neither key is known. They are here so they go on holding when the keys are."""
    assert upload(client, world, package(_next("bad-address"), extra={"outside": value})).status_code == 422
    assert host_package.beyond_api({"permissions": [], "outside": value})


@pytest.mark.parametrize("value", BAD_PURPOSES, ids=range(len(BAD_PURPOSES)))
def test_a_purpose_that_is_not_one_is_refused_on_both_sides(client, world, value):
    assert upload(client, world, package(_next("bad-purpose"), extra={"outside_purposes": value})).status_code == 422
    assert host_package.beyond_api({"permissions": [], "outside_purposes": value})


@pytest.mark.parametrize("key", ["network", "connections", "firewall"])
def test_a_manifest_cannot_ask_for_the_network_any_other_way(client, world, key):
    r = upload(client, world, package(_next("network"), extra={key: "*"}))
    assert r.status_code == 422 and key in r.text


def test_an_update_naming_a_new_address_stops_for_a_new_approval(client, world):
    app = _next("grows")
    first = uploaded(client, world, app)
    approve_all(client, world, first)
    assert put_wanted(client, world, app, first).status_code == 200
    newer = uploaded(client, world, app, "2.0.0", extra={"outside": OUTSIDE})
    r = put_wanted(client, world, app, newer)
    assert r.status_code == 409 and ADDRESS in r.text


# ------------------------------------------------------------------------------------------- the list, on the record

@pytest.fixture
def named(client, world):
    app = _next("listed")
    pkg = uploaded(client, world, app, extra={"outside": OUTSIDE, "outside_purposes": PURPOSES})
    approve_all(client, world, pkg)
    assert put_wanted(client, world, app, pkg).status_code == 200
    return app


def approve_address(client, world, app, address=ADDRESS, who="sys", **more):
    return client.put("%s/%s" % (LIST, app), json=dict({"address": address}, **more), headers=world.h(who))


def listed(client, world, app):
    r = client.get(LIST, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    return [row for row in r.json() if row["app"] == app]


def test_approving_a_package_opens_the_named_addresses_its_approval_showed_and_no_purpose(client, world, named):
    """Changed in the build: the agreed rule is that approving a package approves the named addresses its approval screen
    showed. This test was written before that decision and said approving opened nothing. A purpose still opens nothing until
    an administrator approves an address under it, and the row carries the package's approval."""
    rows = listed(client, world, named)
    assert [(r["address"], r["purpose"], bool(r["approval"])) for r in rows] == [(ADDRESS, None, True)]


def test_an_address_an_update_adds_stays_closed_after_the_updates_approval(client, world):
    app = _next("adds")
    first = uploaded(client, world, app, extra={"outside": OUTSIDE})
    approve_all(client, world, first)
    assert put_wanted(client, world, app, first).status_code == 200
    newer = uploaded(client, world, app, "2.0.0", extra={"outside": OUTSIDE + [{"address": OTHER, "reason": "A second feed"}]})
    approve_all(client, world, newer)
    assert put_wanted(client, world, app, newer).status_code == 200
    assert [r["address"] for r in listed(client, world, app)] == [ADDRESS]
    assert approve_address(client, world, app, OTHER).status_code == 200
    assert sorted(r["address"] for r in listed(client, world, app)) == sorted([ADDRESS, OTHER])


def test_a_reinstalled_application_opens_its_named_addresses_again(client, world, host_key):  # noqa: F811
    """An application removed and installed again is a first install, so approving its next
    package opens the named addresses that approval showed. Before the fix every earlier approval of the name counted, so a
    reinstalled application never got them back. An update after the reinstall that adds an address still does not open it."""
    from test_packages_api import report
    app = _next("reinstalled")
    first = uploaded(client, world, app, extra={"outside": OUTSIDE})
    approve_all(client, world, first)
    assert put_wanted(client, world, app, first).status_code == 200
    assert [r["address"] for r in listed(client, world, app)] == [ADDRESS]
    assert client.request("DELETE", "/api/v2/oap/wanted/%s" % app, json={}, headers=world.h("sys")).status_code == 200
    assert report(client, host_key, app, first, action="remove").status_code in (200, 201)
    assert listed(client, world, app) == []
    again = uploaded(client, world, app, "2.0.0", extra={"outside": OUTSIDE})
    approve_all(client, world, again)
    assert put_wanted(client, world, app, again).status_code == 200
    assert [r["address"] for r in listed(client, world, app)] == [ADDRESS]
    grown = uploaded(client, world, app, "3.0.0", extra={"outside": OUTSIDE + [{"address": OTHER, "reason": "A second feed"}]})
    approve_all(client, world, grown)
    assert put_wanted(client, world, app, grown).status_code == 200
    assert [r["address"] for r in listed(client, world, app)] == [ADDRESS]


def test_an_administrator_approves_a_named_address(client, world, named):
    assert approve_address(client, world, named).status_code == 200
    assert [(r["address"], r["purpose"]) for r in listed(client, world, named)] == [(ADDRESS, None)]


def test_an_address_the_manifest_does_not_name_cannot_be_approved(client, world, named):
    assert approve_address(client, world, named, OTHER).status_code == 422


def test_an_address_for_a_declared_purpose_can_be_approved(client, world, named):
    assert approve_address(client, world, named, INSTRUMENT, purpose="instruments").status_code == 200


def test_a_purpose_the_package_did_not_declare_opens_nothing(client, world, named):
    assert approve_address(client, world, named, INSTRUMENT, purpose="feeds").status_code == 422


def test_a_purpose_may_name_a_private_network_address(client, world, named):
    assert approve_address(client, world, named, PRIVATE_IP + ":9000", purpose="instruments").status_code == 200


@pytest.mark.parametrize("address", ["localhost:5432", "127.0.0.1:5432", "[::1]:5432", "169.254.169.254:80"])
def test_no_purpose_reaches_this_machine(client, world, named, address):
    assert approve_address(client, world, named, address, purpose="instruments").status_code == 422


# The server's own name or address is refused when it is approved, not only by the relay at use.
@pytest.fixture
def server_is(monkeypatch):
    """Tell the approval which addresses this machine holds and where names lead, as the kernel and the resolver would."""
    import ipaddress
    from oap.packages import own_address

    def tell(held=(), names=None):
        monkeypatch.setattr(own_address, "local_addresses", lambda: {ipaddress.ip_address(a) for a in held})
        monkeypatch.setattr(own_address, "resolve", lambda host: list((names or {}).get(host, [])))
    return tell


def refused_naming(r, *words):
    return r.status_code == 422 and all(w in r.json()["message"] for w in words)


@pytest.mark.parametrize("own", [PUBLIC_IP, PRIVATE_IP], ids=["public", "private"])
def test_an_address_the_server_holds_cannot_be_approved_under_a_purpose(client, world, named, server_is, own):
    server_is(held=[own])
    r = approve_address(client, world, named, own + ":9000", purpose="instruments")
    assert refused_naming(r, own + ":9000", "an address of this machine"), r.text
    assert own + ":9000" not in [x["address"] for x in listed(client, world, named)]
    server_is(held=[])                                   # the same address, not the server's: approved
    assert approve_address(client, world, named, own + ":9000", purpose="instruments").status_code == 200


@pytest.mark.parametrize("private", [False, True], ids=["named", "purpose"])
def test_a_name_that_leads_to_the_server_cannot_be_approved_on_either_kind_of_row(client, world, named, server_is, private):
    address = INSTRUMENT if private else ADDRESS
    more = {"purpose": "instruments"} if private else {}
    withdraw = client.request("DELETE", "%s/%s" % (LIST, named), json={"address": ADDRESS}, headers=world.h("sys"))
    assert withdraw.status_code in (200, 404)
    server_is(held=[PUBLIC_IP], names={address.rsplit(":", 1)[0]: [PUBLIC_IP]})
    r = approve_address(client, world, named, address, **more)
    assert refused_naming(r, address, PUBLIC_IP, "an address of this machine"), r.text
    assert address not in [x["address"] for x in listed(client, world, named)]
    server_is(held=[], names={address.rsplit(":", 1)[0]: [PUBLIC_IP]})
    assert approve_address(client, world, named, address, **more).status_code == 200


OWN_NAME = "platform.lab.test"


@pytest.fixture
def named_by(cfg, monkeypatch):
    """The Platform's own public name, as OAP_BASE_URL gives it on an installed server."""
    monkeypatch.setattr(cfg, "base_url", "https://" + OWN_NAME)


def test_the_servers_own_name_cannot_be_approved(client, world, named, server_is, named_by):
    server_is(held=[])
    own = OWN_NAME + ":443"
    r = approve_address(client, world, named, own, purpose="instruments")
    assert refused_naming(r, own, "this server's own name"), r.text
    assert approve_address(client, world, named, "other." + own, purpose="instruments").status_code == 200


def test_the_address_the_servers_own_name_leads_to_cannot_be_approved(client, world, named, server_is, named_by):
    """Behind a cloud provider's address translation the server does not hold its public address, but its name leads there."""
    server_is(held=[], names={OWN_NAME: [PUBLIC_IP]})
    r = approve_address(client, world, named, PUBLIC_IP + ":443", purpose="instruments")
    assert refused_naming(r, PUBLIC_IP, "this server's own name"), r.text
    server_is(held=[], names={OWN_NAME: [PRIVATE_IP]})
    assert approve_address(client, world, named, PUBLIC_IP + ":443", purpose="instruments").status_code == 200


# A package's first approval opens the named addresses it showed, with the same own-address check.
def first_approval(client, world, outside):
    """A new application's package naming these addresses, approved once: (the app, the approval's answer)."""
    from test_packages_api import approve
    app = _next("first")
    pkg = uploaded(client, world, app, extra={"outside": [{"address": a, "reason": "A feed"} for a in outside]})
    r = approve(client, world, pkg)
    assert r.status_code == 200, r.text
    return app, r.json()


def left_out_notes(client, world, app):
    events = client.get("/api/v2/oap/audit", headers=world.h("sys"), params={"category": "application.outside_address"}).json()["events"]
    return [e["detail"] for e in events if e["detail"]["app"] == app and e["detail"]["change"] == "left out"]


def test_a_first_approval_leaves_out_a_named_address_that_leads_to_the_server(client, world, server_is):
    server_is(held=[PUBLIC_IP], names={"api.outside.test": [PUBLIC_IP]})
    app, done = first_approval(client, world, [ADDRESS, OTHER])
    assert [r["address"] for r in listed(client, world, app)] == [OTHER]            # the other named address still opens
    assert [x["address"] for x in done["outside_left_out"]] == [ADDRESS]
    assert PUBLIC_IP in done["outside_left_out"][0]["why"] and "an address of this machine" in done["outside_left_out"][0]["why"]
    notes = left_out_notes(client, world, app)
    assert [n["address"] for n in notes] == [ADDRESS] and "an address of this machine" in notes[0]["because"]


def test_a_first_approval_leaves_out_the_servers_own_name(client, world, server_is, named_by):
    server_is(held=[])
    app, done = first_approval(client, world, [OWN_NAME + ":443", ADDRESS])
    assert [r["address"] for r in listed(client, world, app)] == [ADDRESS]
    assert [x["address"] for x in done["outside_left_out"]] == [OWN_NAME + ":443"]
    assert "this server's own name" in done["outside_left_out"][0]["why"]


def test_a_first_approval_leaves_out_a_name_leading_where_the_servers_own_name_does(client, world, server_is, named_by):
    """Behind address translation the server does not hold its public address; its own name still leads there."""
    server_is(held=[], names={OWN_NAME: [PUBLIC_IP], "api.outside.test": [PUBLIC_IP]})
    app, done = first_approval(client, world, [ADDRESS])
    assert listed(client, world, app) == []
    assert "this server's own name" in done["outside_left_out"][0]["why"]


def test_a_first_approval_opens_every_named_address_that_does_not_lead_here(client, world, server_is, named_by):
    server_is(held=[PRIVATE_IP], names={OWN_NAME: [PRIVATE_IP], "api.outside.test": [PUBLIC_IP]})
    app, done = first_approval(client, world, [ADDRESS, OTHER])
    assert sorted(r["address"] for r in listed(client, world, app)) == sorted([ADDRESS, OTHER])
    assert "outside_left_out" not in done and left_out_notes(client, world, app) == []


def test_the_approval_reads_the_same_own_addresses_and_rules_as_the_relay():
    """One rule in two places: the Platform's approval and the Host's relay read the kernel the same way and refuse the same
    addresses, so nothing the approval lets through is refused at use for being the server's own."""
    import ipaddress
    from oap.packages import own_address
    from oap_host import relay
    held = own_address.local_addresses()
    assert held and held == relay.local_addresses()
    probe = relay.Relay.__new__(relay.Relay)
    probe.fixed_here, probe._here, probe.refused = True, held, []
    for text in ["127.0.0.1", "::1", "169.254.169.254", "fe80::1", "0.0.0.0", ".".join(("224", "0", "0", "1")), "240.0.0.1", PUBLIC_IP,
                 PRIVATE_IP, ".".join(("8", "8", "8", "8"))] + [str(a) for a in held]:
        ip = ipaddress.ip_address(text)
        assert own_address.never(ip, held) == probe.never(ip), text


def test_each_change_is_on_the_audit_log(client, world, named):
    """Changed in the build: the package's approval now opens the named address, and that is on the log too. Approving
    what is already approved changes nothing and writes nothing."""
    withdraw = lambda: client.request("DELETE", "%s/%s" % (LIST, named), json={"address": ADDRESS}, headers=world.h("sys"))  # noqa: E731
    assert approve_address(client, world, named).status_code == 200
    assert withdraw().status_code == 200
    assert approve_address(client, world, named).status_code == 200
    assert withdraw().status_code == 200
    assert withdraw().status_code == 404
    events = client.get("/api/v2/oap/audit", headers=world.h("sys"), params={"category": "application.outside_address"}).json()["events"]
    mine = [e["detail"] for e in events if e["detail"]["app"] == named]
    assert sorted(d["change"] for d in mine) == ["approved", "approved", "withdrawn", "withdrawn"] and {d["address"] for d in mine} == {ADDRESS}


@pytest.mark.parametrize("who", ["admin", "alice"])
def test_the_list_is_refused_to_anyone_else(client, world, named, who):
    assert client.get(LIST, headers=world.h(who)).status_code == 403
    assert approve_address(client, world, named, who=who).status_code == 403


def test_an_application_cannot_read_or_change_its_own_list(client, world, host_key, named):  # noqa: F811
    key = {"Authorization": wanted_row(client, {"Authorization": host_key}, named)["app_key"]}
    before = listed(client, world, named)       # changed in the build: the package's approval opened its named address
    assert client.get(LIST, headers=key).status_code == 403
    assert client.put("%s/%s" % (LIST, named), json={"address": INSTRUMENT, "purpose": "instruments"}, headers=key).status_code == 403
    assert client.request("DELETE", "%s/%s" % (LIST, named), json={"address": ADDRESS}, headers=key).status_code == 403
    assert listed(client, world, named) == before


def test_the_host_learns_the_list_from_the_row_it_already_reads(client, world, host_key, named):  # noqa: F811
    assert approve_address(client, world, named, approve=True).status_code == 200
    row_read = wanted_row(client, {"Authorization": host_key}, named)
    assert [(r["address"], r["purpose"], bool(r["approval"])) for r in row_read["approved_addresses"]] == [(ADDRESS, None, True)]


def test_the_hosts_key_opens_no_new_route():
    from oap.packages import limits
    assert not [route for route in limits.HOST_ROUTES if "outside" in route[1]]


# ---------------------------------------------------------------------------------------------------- the Host

def relay_list(server):
    with open(server.path("etc/oap-host/relay.json"), encoding="utf-8") as fh:
        return json.load(fh)


def row(address=ADDRESS, purpose=None, approved=True):
    return {"address": address, "purpose": purpose, "approval": {"by": "A. Admin", "at": "2026-11-01"} if approved else None}


def installed(tmp_path, *rows, validated=False, **keys):
    server = Server(tmp_path, validated=validated, relay_port=RELAY_PORT)
    sealed = server.seal(**(keys or {"outside": OUTSIDE}))
    asks = host_package.asks(sealed.manifest)
    h = server.install(sealed, approved_asks=asks, approved_addresses=list(rows))
    return server, sealed, h, asks


def addresses_of(server):
    return [a["address"] for a in relay_list(server)["apps"][APP]["addresses"]]


def test_an_approved_address_reaches_the_relay_list(tmp_path):
    server, _sealed, _h, _asks = installed(tmp_path, row())
    assert addresses_of(server) == [ADDRESS]


def test_an_address_no_one_approved_stays_off_the_list_and_the_application_still_runs(tmp_path):
    server, _sealed, h, _asks = installed(tmp_path)
    assert addresses_of(server) == [] and [r["result"] for r in h.state["pending"]] == ["ok"] and server.running


def test_a_list_changed_on_the_record_arrives_with_no_new_version(tmp_path):
    server, sealed, h, asks = installed(tmp_path)
    started = len(server.ran)
    h.consider(server.entry(sealed, approved_asks=asks, approved_addresses=[row()]))
    assert addresses_of(server) == [ADDRESS]
    assert not [r for r in server.ran[started:] if r[0] == "service"], "a change to the list restarted the application"


def test_a_withdrawn_address_leaves_the_list(tmp_path):
    server, sealed, h, asks = installed(tmp_path, row())
    h.consider(server.entry(sealed, approved_asks=asks, approved_addresses=[]))
    assert addresses_of(server) == []


def test_a_stolen_administrators_key_opens_nothing_the_sealed_manifest_did_not_ask_for(tmp_path):
    server, _sealed, h, _asks = installed(tmp_path, row(OTHER))
    assert addresses_of(server) == []
    assert [(r["result"], OTHER in r["reason"]) for r in h.state["pending"] if r.get("step") == "relay"] == [("refused", True)]


def test_a_refused_address_is_reported_once_and_not_on_every_pass(tmp_path):
    server, sealed, h, asks = installed(tmp_path, row(OTHER))
    h.consider(server.entry(sealed, approved_asks=asks, approved_addresses=[row(OTHER)]))
    assert len([r for r in h.state["pending"] if r.get("step") == "relay"]) == 1


def test_a_purpose_the_sealed_manifest_did_not_declare_stays_closed(tmp_path):
    server, _sealed, _h, _asks = installed(tmp_path, row(INSTRUMENT, "instruments"))
    assert addresses_of(server) == []


def test_only_a_declared_purpose_is_marked_private(tmp_path):
    server, _sealed, _h, _asks = installed(tmp_path, row(), row(INSTRUMENT, "instruments"), outside=OUTSIDE, outside_purposes=PURPOSES)
    assert {a["address"]: a["private"] for a in relay_list(server)["apps"][APP]["addresses"]} == {ADDRESS: False, INSTRUMENT: True}


def test_a_validated_installation_refuses_a_change_with_no_approval_on_record(tmp_path):
    server, _sealed, h, _asks = installed(tmp_path, row(approved=False), validated=True)
    assert addresses_of(server) == []
    assert [r["result"] for r in h.state["pending"] if r.get("step") == "relay"] == ["refused"]


def test_a_validated_installation_takes_a_change_with_one(tmp_path):
    server, _sealed, _h, _asks = installed(tmp_path, row(), validated=True)
    assert addresses_of(server) == [ADDRESS]


def test_the_application_is_told_where_the_relay_is(tmp_path):
    server, _sealed, _h, _asks = installed(tmp_path, row())
    token = relay_list(server)["apps"][APP]["token"]
    assert server.env()["OAP_RELAY_URL"] == "http://" + "%s:%s" % (APP, token) + "@" + "127.0.0.1:%d" % RELAY_PORT


def test_two_applications_hold_different_tokens(tmp_path):
    server, _sealed, _h, asks = installed(tmp_path, row())
    server.install(server.seal(app="other-app", outside=OUTSIDE), approved_asks=asks, approved_addresses=[row()])
    tokens = relay_list(server)["apps"]
    assert tokens[APP]["token"] != tokens["other-app"]["token"] and len(tokens[APP]["token"]) >= 32


def test_a_token_never_reaches_the_hosts_state_or_a_report(tmp_path):
    server, _sealed, h, _asks = installed(tmp_path, row())
    token = relay_list(server)["apps"][APP]["token"]
    h.save()
    with open(h.state_file, encoding="utf-8") as fh:
        assert token not in fh.read()


def test_an_application_that_asks_for_nothing_outside_is_given_no_relay(tmp_path):
    server = Server(tmp_path, relay_port=RELAY_PORT)
    server.install(server.seal())
    assert "OAP_RELAY_URL" not in server.env()


def test_removing_an_application_takes_it_off_the_relay(tmp_path):
    server, sealed, h, asks = installed(tmp_path, row())
    h.consider(server.entry(sealed, action="remove", approved_asks=asks, requested_at="2026-11-02"))
    assert APP not in relay_list(server)["apps"]


# --------------------------------------------------------------------------------------------------- the relay

class Echo:
    """Stands in for the outside: each dial gets one end of a pair, and whatever it sends comes back."""

    def __init__(self, ips=None):
        self.dialed, self.resolved = [], []
        self.ips = {"api.outside.test": [PUBLIC_IP], "feed.outside.test": [PUBLIC_IP]} if ips is None else ips

    def resolve(self, host):
        self.resolved.append(host)
        return self.ips.get(host, [])

    def dial(self, ip, port):
        self.dialed.append((ip, port))
        near, far = socket.socketpair()
        threading.Thread(target=self._echo, args=(far,), daemon=True).start()
        return near

    @staticmethod
    def _echo(sock):
        with sock:
            while True:
                data = sock.recv(4096)
                if not data:
                    return
                sock.sendall(data)


def write_list(path, addresses=(ADDRESS,), private=False):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"apps": {APP: {"token": TOKEN, "addresses": [{"address": a, "private": private} for a in addresses]}}}, fh)


@pytest.fixture
def relay(tmp_path):
    made = []

    def start(addresses=(ADDRESS,), private=False, ips=None):
        from oap_host.relay import Relay
        path = str(tmp_path / "relay.json")
        write_list(path, addresses, private)
        echo = Echo(ips)
        server = Relay(path, resolve=echo.resolve, dial=echo.dial)
        made.append(server)
        return server.serve(), echo, path
    yield start
    for server in made:
        server.close()


def ask(port, target, app=APP, token=TOKEN, verb="CONNECT", auth=True):
    """The status, the words and the open socket of one request to the relay."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    head = "%s %s HTTP/1.1\r\nHost: %s\r\n" % (verb, target, target)
    if auth:
        head += "Proxy-Authorization: Basic %s\r\n" % base64.b64encode(("%s:%s" % (app, token)).encode()).decode()
    sock.sendall((head + "\r\n").encode())
    data = b""
    while b"\r\n\r\n" not in data:
        got = sock.recv(4096)
        if not got:
            break
        data += got
    top, _sep, rest = data.partition(b"\r\n\r\n")
    status = int(top.split()[1]) if top.startswith(b"HTTP/") else 0
    if status != 200:
        sock.settimeout(1)
        try:
            while True:
                got = sock.recv(4096)
                if not got:
                    break
                rest += got
        except OSError:
            pass
    return status, rest.decode("utf-8", "replace"), sock


def test_a_named_and_approved_address_opens_a_tunnel(relay):
    port, echo, _path = relay()
    status, _words, sock = ask(port, ADDRESS)
    with sock:
        assert status == 200 and echo.dialed == [(PUBLIC_IP, 443)]
        sock.sendall(b"hello")
        assert sock.recv(16) == b"hello"


def test_an_address_not_on_the_list_gets_a_plain_sentence(relay):
    port, echo, _path = relay()
    status, words, sock = ask(port, OTHER)
    sock.close()
    assert status == 403 and OTHER in words and "Traceback" not in words and re.search(r"[A-Za-z].* .*\.", words)
    assert echo.dialed == []


@pytest.mark.parametrize("target", ["evil.api.outside.test:443", "api.outside.test.evil.test:443", "api.outside.test:80", "api.outside.test.:443",
                                    "api.outside.test", "api.outside.test:443:443", "*:443"])
def test_a_neighbor_of_an_approved_address_stays_closed(relay, target):
    port, echo, _path = relay(ips={host: [PUBLIC_IP] for host in ("api.outside.test", "evil.api.outside.test", "api.outside.test.evil.test", "api.outside.test.")})
    status, _words, sock = ask(port, target)
    sock.close()
    assert status == 403 and echo.dialed == []


def test_a_withdrawn_address_closes_at_once(relay):
    port, _echo, path = relay()
    write_list(path, addresses=())
    status, _words, sock = ask(port, ADDRESS)
    sock.close()
    assert status == 403


def test_a_list_that_cannot_be_read_closes_everything(relay):
    port, _echo, path = relay()
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("this is not a list")
    status, _words, sock = ask(port, ADDRESS)
    sock.close()
    assert status == 403


@pytest.mark.parametrize("wrong", [{"token": "not-its-token"}, {"auth": False}, {"app": "other-app"}], ids=["token", "none", "another-name"])
def test_a_caller_without_the_applications_token_is_refused(relay, wrong):
    port, echo, _path = relay()
    status, _words, sock = ask(port, ADDRESS, **wrong)
    sock.close()
    assert status == 407 and echo.dialed == []


def test_one_applications_token_does_not_open_anothers_address(relay):
    port, echo, path = relay()
    with open(path, encoding="utf-8") as fh:
        both = json.load(fh)
    both["apps"]["other-app"] = {"token": "the-other-token", "addresses": [{"address": OTHER, "private": False}]}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(both, fh)
    status, _words, sock = ask(port, OTHER)
    sock.close()
    assert status == 403 and echo.dialed == []


@pytest.mark.parametrize("verb, target", [("GET", "http://api.outside.test/"), ("POST", "/relay/list"), ("PUT", "/relay/list"), ("DELETE", "/relay/list")])
def test_the_relay_is_no_open_proxy_and_has_no_way_to_change_its_list(relay, verb, target):
    port, echo, path = relay()
    with open(path, encoding="utf-8") as fh:
        before = fh.read()
    status, _words, sock = ask(port, target, verb=verb)
    sock.close()
    assert status in (403, 405) and echo.dialed == []
    with open(path, encoding="utf-8") as fh:
        assert fh.read() == before


LOCAL_IPS = ["127.0.0.1", "127.8.8.8", "169.254.169.254", "::1", "::ffff:127.0.0.1", "fe80::1", "0.0.0.0"]


@pytest.mark.parametrize("private", [False, True], ids=["named", "purpose"])
@pytest.mark.parametrize("ip", LOCAL_IPS)
def test_a_name_that_points_at_this_machine_never_opens(relay, ip, private):
    """Every other wall stops an application at the loopback. A relay that followed a name there would walk it through."""
    port, echo, _path = relay(private=private, ips={"api.outside.test": [ip]})
    status, _words, sock = ask(port, ADDRESS)
    sock.close()
    assert status == 403 and echo.dialed == []


@pytest.fixture
def own_relay(tmp_path):
    """A relay told the server's own addresses (here) and its own networks, as the Host's relay is; here=None reads them
    from the kernel, as the running relay does. The implementation and validation manuals say no address of the server
    itself ever opens, and the loopback tests above do not reach an address the server holds on a network."""
    made = []

    def start(ip, private=False, here=None, networks=()):
        from oap_host.relay import Relay
        path = str(tmp_path / "relay-own.json")
        write_list(path, (ADDRESS,), private)
        echo = Echo({"api.outside.test": [ip]})
        server = Relay(path, resolve=echo.resolve, dial=echo.dial, here=here, refuse_networks=networks)
        made.append(server)
        status, words, sock = ask(server.serve(), ADDRESS)
        sock.close()
        return status, words, echo
    yield start
    for server in made:
        server.close()


@pytest.mark.parametrize("private", [False, True], ids=["named", "purpose"])
@pytest.mark.parametrize("own", [PUBLIC_IP, PRIVATE_IP], ids=["public", "private"])
def test_a_name_that_leads_to_an_address_the_server_holds_never_opens(own_relay, own, private):
    """The server's own public or network address, reached by an approved name, on either kind of row. The same name and
    row open when the address is not the server's, so the refusal is the server's own address and nothing else."""
    import ipaddress
    if own == PRIVATE_IP and not private:
        pytest.skip("a private address never opens on a named row anyway (test_a_private_network_address_stays_closed_on_a_named_row)")
    status, words, echo = own_relay(own, private=private, here={ipaddress.ip_address(own)})
    assert status == 403 and echo.dialed == [] and ADDRESS in words, (status, words)
    status, _words, echo = own_relay(own, private=private, here=set())
    assert status == 200 and echo.dialed == [(own, 443)]


def test_an_address_in_the_servers_own_networks_never_opens(own_relay):
    status, words, echo = own_relay(PRIVATE_IP, private=True, here=set(), networks=[".".join(("10", "1", "0", "0")) + "/16"])
    assert status == 403 and echo.dialed == [], (status, words)


def test_the_running_relay_learns_the_servers_own_addresses_from_the_kernel(own_relay):
    """No here given: the relay reads this machine's addresses itself, and one of them (not a loopback) never opens."""
    held = None
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect((".".join(("10", "255", "255", "254")), 9))       # sends nothing: it asks the kernel which address this machine would use
        held = probe.getsockname()[0]
    except OSError:
        pass
    finally:
        probe.close()
    if not held or held.startswith("127."):
        pytest.skip("this machine holds no address beyond the loopback")
    status, words, echo = own_relay(held, private=True)
    assert status == 403 and echo.dialed == [], (held, status, words)


def test_a_name_with_one_good_answer_and_one_bad_never_reaches_the_bad_one(relay):
    port, echo, _path = relay(ips={"api.outside.test": [PUBLIC_IP, "127.0.0.1"]})
    _status, _words, sock = ask(port, ADDRESS)
    sock.close()
    assert ("127.0.0.1", 443) not in echo.dialed
    assert echo.resolved == ["api.outside.test"]


def test_a_private_network_address_stays_closed_on_a_named_row(relay):
    port, echo, _path = relay(ips={"api.outside.test": [PRIVATE_IP]})
    status, _words, sock = ask(port, ADDRESS)
    sock.close()
    assert status == 403 and echo.dialed == []


def test_a_private_network_address_opens_on_a_purpose_row(relay):
    port, echo, _path = relay(private=True, ips={"api.outside.test": [PRIVATE_IP]})
    status, _words, sock = ask(port, ADDRESS)
    sock.close()
    assert status == 200 and echo.dialed == [(PRIVATE_IP, 443)]


def test_the_relay_dials_the_address_it_checked_and_resolves_once(relay):
    port, echo, _path = relay()
    status, _words, sock = ask(port, ADDRESS)
    sock.close()
    assert status == 200 and echo.resolved == ["api.outside.test"] and echo.dialed == [(PUBLIC_IP, 443)]


def _own_outside_addresses():
    """This machine's own addresses other than the loopback. The host name is tried first; when it does not resolve (a
    sandbox with no name service), each network interface's address is read instead. A machine with only the loopback
    has no outside address, so there is nothing more to try."""
    found = set()
    try:
        found.add(socket.gethostbyname(socket.gethostname()))
    except OSError:
        import fcntl
        import struct
        for _index, ifname in socket.if_nameindex():
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                raw = fcntl.ioctl(probe.fileno(), 0x8915, struct.pack("256s", ifname[:15].encode()))  # SIOCGIFADDR
                found.add(socket.inet_ntoa(raw[20:24]))
            except OSError:
                pass
            finally:
                probe.close()
    return sorted(a for a in found if not a.startswith("127."))


def test_the_relay_listens_on_the_loopback_alone(tmp_path):
    from oap_host.relay import Relay
    path = str(tmp_path / "relay.json")
    write_list(path)
    server = Relay(path)
    try:
        port = server.serve()
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            pass
        for name in _own_outside_addresses():
            with pytest.raises(OSError):
                socket.create_connection((name, port), timeout=1)
    finally:
        server.close()


def test_the_host_has_a_command_that_runs_the_relay():
    from oap_host.__main__ import parser
    assert parser().parse_args(["relay"]).command == "relay"


# ------------------------------------------------------------------------------------------- the server's own files

def test_the_relay_has_a_locked_down_service_of_its_own():
    unit = read("oap-relay.service")
    user = re.search(r"^User=(\S+)$", unit, re.M)
    assert user and user.group(1) != "root"
    assert "oap_host relay" in re.search(r"^ExecStart=(.+)$", unit, re.M).group(1)
    assert "NoNewPrivileges=true" in unit and "ProtectSystem=strict" in unit
    assert "oap-apps.slice" not in unit, "the relay is what may reach the outside, so it is not one of the applications"


def test_the_port_limit_lets_an_application_reach_the_relay_and_nothing_new():
    table = read("oap-apps.nft")
    # Units add the reach set: pairs of a unit's account and its own application's port, and the reverse, only.
    assert re.findall(r"tcp dport (\S+) accept", table) == ["$api_port", "$relay_port", "@reach"]
    assert re.search(r"^define relay_port = (\d+)$", table, re.M)


def test_the_template_keeps_the_application_off_the_network():
    template = read("oap-app@.service")
    assert "IPAddressDeny=any" in template and "IPAddressAllow=localhost" in template


def test_the_template_hides_the_folder_the_relays_list_lives_in():
    assert re.search(r"^InaccessiblePaths=.*-/etc/oap-host(\s|$)", read("oap-app@.service"), re.M)
