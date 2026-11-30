# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The relay knows its callers by more than a token, keeps one list per caller, and carries any TCP connection unread
in what this server alone can show. Written with the relay.

test_application_outside.py holds the relay's contract with one application calling. These add what v18 asks beyond it:

  THE CALLER. Under the service driver the Host names each caller's account in the list, and the relay looks up which
  account owns the connecting socket in the kernel's own socket table; a token presented from any other account opens
  nothing. Under the Swarm driver the Host names the caller's network, as the provisioning service reports its subnet, and a
  connection from anywhere else opens nothing. A unit is a caller of its own, <app>--<unit>, with its own token and
  list: an address on unit A's list opens for neither unit B nor the application's own service. Under Swarm a unit is also
  known by its gateway's signed line: unit A's token with no line, through unit B's gateway, with another key's signature,
  or with a line seen before or out of time opens nothing.
  ANY TCP. A tunnel carries HTTPS, SMTP with STARTTLS, a database's protocol and SFTP's banner, in both directions, with
  TLS end to end: the relay never holds a key, and its log names the caller, the address, the time and the bytes and holds
  none of what it carried. The networks the server's settings name never open, on any row.
  THE HOST. Under the service driver the list names the application's account; under Swarm, its network; a row the
  record approves for a unit no package of that name runs is left out and reported; the platform refuses a unit that is not
  there; the Host's list is written where relay_list says.

Loopback sockets, temporary folders and scratch databases only. Nothing here reaches a live installation or the outside.
"""
import base64
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import pwd
import socket
import ssl
import threading
import time

import pytest

from host_stand_in import APP, Server
from oap_host import package as host_package
from oap_host.relay import GATEWAY_SKEW, Relay, gateway_mac, socket_owner
from test_application_outside import ADDRESS, INSTRUMENT, LIST, OUTSIDE, PUBLIC_IP, RELAY_PORT, approve_address, listed
from test_application_reach import approve_all, put_wanted
from test_packages_api import host_key, package, report, upload, uploaded, wanted_row  # noqa: F401  (host_key is a fixture)
from test_swarm_driver import SwarmServer, provisioner, stand_in  # noqa: F401  (fixtures)

ME = pwd.getpwuid(os.getuid()).pw_name
OTHER_ACCOUNT = "root" if os.getuid() != 0 else "nobody"
LOOPBACK_NET = ".".join(("127", "0", "0", "0")) + "/8"
OTHER_NET = ".".join(("10", "9", "9", "0")) + "/24"
TEN_NET = ".".join(("10", "0", "0", "0")) + "/8"
INSIDE_TEN = ".".join(("10", "0", "3", "4"))
THIS_ONE = ".".join(("10", "20", "30", "40"))


def ask(port, target, caller, token):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    auth = base64.b64encode(("%s:%s" % (caller, token)).encode()).decode()
    sock.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n" % (target, target, auth)).encode())
    # One byte at a time: the far end may speak first (an SSH banner), and its bytes can arrive in the same read as the
    # relay's 200. Reading more than the reply would throw them away, and the test would fail one run in twenty-five.
    data = b""
    while b"\r\n\r\n" not in data:
        got = sock.recv(1)
        if not got:
            break
        data += got
    top = data.split(b"\r\n", 1)[0]
    return (int(top.split()[1]) if top.startswith(b"HTTP/") else 0), sock


class Upstream:
    """Stands in for the outside: every dial reaches one loopback server, whatever address the relay judged and dialed."""

    def __init__(self, serve):
        self.dialed = []
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.serve = serve
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def resolve(self, host):
        return [PUBLIC_IP]

    def dial(self, ip, port):
        self.dialed.append((ip, port))
        return socket.create_connection(self.listener.getsockname(), timeout=5)

    def close(self):
        self.listener.close()


def write_list(path, apps):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"apps": apps}, fh)


@pytest.fixture
def relays(tmp_path):
    made = []

    def start(apps, serve=None, **kw):
        path = str(tmp_path / "relay.json")
        write_list(path, apps)
        upstream = Upstream(serve or echo)
        relay = Relay(path, resolve=lambda host: upstream.resolve(host), dial=upstream.dial, **kw)
        made.append((relay, upstream))
        return relay.serve(), upstream, path
    yield start
    for relay, upstream in made:
        relay.close()
        upstream.close()


def echo(conn):
    with conn:
        while True:
            data = conn.recv(4096)
            if not data:
                return
            conn.sendall(data)


def row(address=ADDRESS, private=False):
    return {"address": address, "private": private}


# ------------------------------------------------------------------------------------------------- the caller

def test_the_relay_reads_the_account_that_owns_a_connecting_socket():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    with listener, socket.create_connection(listener.getsockname()) as client:
        conn, peer = listener.accept()
        with conn:
            assert socket_owner(peer, conn.getsockname()) == os.getuid()
            assert client.getsockname()[1] == peer[1]


def test_a_token_from_its_own_account_opens_and_from_any_other_opens_nothing(relays):
    port, upstream, path = relays({APP: {"token": "t-mine", "account": ME, "addresses": [row()]},
                                   "other-app": {"token": "t-other", "account": OTHER_ACCOUNT, "addresses": [row()]}})
    status, sock = ask(port, ADDRESS, APP, "t-mine")
    sock.close()
    assert status == 200
    status, sock = ask(port, ADDRESS, "other-app", "t-other")      # its own token, from an account that is not its own
    sock.close()
    assert status == 407 and upstream.dialed == [(PUBLIC_IP, 443)]


def test_an_account_that_does_not_exist_opens_nothing(relays):
    port, upstream, _path = relays({APP: {"token": "t", "account": "oap-app-no-such-account", "addresses": [row()]}})
    status, sock = ask(port, ADDRESS, APP, "t")
    sock.close()
    assert status == 407 and upstream.dialed == []


@pytest.mark.parametrize("source, opens", [([LOOPBACK_NET], True), ([OTHER_NET], False), ([], False)])
def test_under_swarm_a_caller_is_known_by_its_network(relays, source, opens):
    port, upstream, _path = relays({APP: {"token": "t", "source": source, "addresses": [row()]}})
    status, sock = ask(port, ADDRESS, APP, "t")
    sock.close()
    assert (status == 200) is opens and bool(upstream.dialed) is opens


def test_each_unit_is_a_caller_with_its_own_token_and_list(relays):
    """Unit A reaches its address; unit B, of the same application, and the application's own service do not; unit A's
    token presented from unit B's account opens nothing."""
    units = {"team-12-run": {"token": "t-a", "account": ME, "addresses": [row()]},
             "team-12-edit": {"token": "t-b", "account": ME, "addresses": []},
             "team-13-run": {"token": "t-c", "account": OTHER_ACCOUNT, "addresses": [row()]}}
    port, upstream, _path = relays({APP: {"token": "t-app", "account": ME, "addresses": [], "units": units}})
    tries = [(APP + "--team-12-run", "t-a", 200), (APP + "--team-12-edit", "t-b", 403), (APP, "t-app", 403),
             (APP + "--team-12-edit", "t-a", 407), (APP + "--team-13-run", "t-c", 407), (APP + "--no-such-unit", "t-a", 407)]
    for caller, token, want in tries:
        status, sock = ask(port, ADDRESS, caller, token)
        sock.close()
        assert status == want, (caller, token, status)
    assert len(upstream.dialed) == 1


# ------------------------------------------------------------------------------- a unit under Swarm, by its gateway
KEY_A, KEY_B = "a1" * 32, "b2" * 32
UNIT_A, UNIT_B = APP + "--team-12-run", APP + "--team-13-run"


def signed_line(caller, key, at=None, nonce=None):
    at = int(time.time()) if at is None else at
    nonce = nonce or os.urandom(16).hex()
    return "UNIT-GATEWAY 1 %s %d %s %s\r\n" % (caller, at, nonce, gateway_mac(key, caller, at, nonce))


def ask_signed(port, target, caller, token, line=""):
    """As a unit's gateway asks: its signed line first, then the unit's own CONNECT, in one stream."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    auth = base64.b64encode(("%s:%s" % (caller, token)).encode()).decode()
    sock.sendall((line + "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n" % (target, target, auth)).encode())
    data = b""
    while b"\r\n\r\n" not in data:
        got = sock.recv(1)
        if not got:
            break
        data += got
    top = data.split(b"\r\n", 1)[0]
    return (int(top.split()[1]) if top.startswith(b"HTTP/") else 0), sock


def swarm_units(source=(LOOPBACK_NET,)):
    units = {"team-12-run": {"token": "t-a", "source": list(source), "gateway": KEY_A, "addresses": [row()]},
             "team-13-run": {"token": "t-b", "source": list(source), "gateway": KEY_B, "addresses": []}}
    return {APP: {"token": "t-app", "source": list(source), "addresses": [], "units": units}}


def test_under_swarm_a_unit_opens_only_through_its_own_gateways_signed_line(relays):
    """Unit A through its own gateway reaches its address and the tunnel carries its bytes unread; unit A's token with no
    line (the application's own service, which shares the network), through unit B's gateway, or with a line signed by
    another key opens nothing; unit B through its own gateway is refused A's address; the application's token through a
    unit's gateway opens nothing."""
    port, upstream, _path = relays(swarm_units())
    status, sock = ask_signed(port, ADDRESS, UNIT_A, "t-a", signed_line(UNIT_A, KEY_A))
    with sock:
        assert status == 200
        sock.sendall(b"\x16\x03\x01 a TLS hello the relay never reads")
        assert sock.recv(100) == b"\x16\x03\x01 a TLS hello the relay never reads"
    tries = [("no line: the application's own service with unit A's token", UNIT_A, "t-a", "", 407),
             ("unit A's token through unit B's gateway", UNIT_A, "t-a", signed_line(UNIT_B, KEY_B), 407),
             ("unit A's line signed with unit B's key", UNIT_A, "t-a", signed_line(UNIT_A, KEY_B), 407),
             ("unit B through its own gateway, to A's address", UNIT_B, "t-b", signed_line(UNIT_B, KEY_B), 403),
             ("the application's token through a unit's gateway", APP, "t-app", signed_line(UNIT_A, KEY_A), 407),
             ("the application's token with a line naming the application", APP, "t-app", signed_line(APP, KEY_A), 407),
             ("a line the relay does not read", UNIT_A, "t-a", "UNIT-GATEWAY 1 %s x\r\n" % UNIT_A, 407)]
    for what, caller, token, line, want in tries:
        status, sock = ask_signed(port, ADDRESS, caller, token, line)
        sock.close()
        assert status == want, (what, status)
    assert len(upstream.dialed) == 1


def test_under_swarm_a_gateways_line_seen_once_or_out_of_time_opens_nothing(relays):
    port, upstream, _path = relays(swarm_units())
    line = signed_line(UNIT_A, KEY_A)
    first, sock = ask_signed(port, ADDRESS, UNIT_A, "t-a", line)
    sock.close()
    again, sock = ask_signed(port, ADDRESS, UNIT_A, "t-a", line)
    sock.close()
    late, sock = ask_signed(port, ADDRESS, UNIT_A, "t-a", signed_line(UNIT_A, KEY_A, at=int(time.time()) - GATEWAY_SKEW - 5))
    sock.close()
    early, sock = ask_signed(port, ADDRESS, UNIT_A, "t-a", signed_line(UNIT_A, KEY_A, at=int(time.time()) + GATEWAY_SKEW + 5))
    sock.close()
    assert (first, again, late, early) == (200, 407, 407, 407) and len(upstream.dialed) == 1


def test_under_swarm_a_units_gateway_from_another_network_opens_nothing(relays):
    port, upstream, _path = relays(swarm_units(source=(OTHER_NET,)))
    status, sock = ask_signed(port, ADDRESS, UNIT_A, "t-a", signed_line(UNIT_A, KEY_A))
    sock.close()
    assert status == 407 and upstream.dialed == []


# ---------------------------------------------------------------------------------------------------- any TCP

def _certificate(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.outside.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("api.outside.test"), x509.DNSName("smtp.outside.test")]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_file, key_file = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(cert_file), str(key_file)


def _tls_server(cert_file, key_file, starttls=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)

    def serve(conn):
        with conn:
            if starttls:            # SMTP: a greeting and STARTTLS in the clear, then TLS from end to end
                conn.sendall(b"220 smtp.outside.test ESMTP\r\n")
                assert conn.recv(1024).startswith(b"EHLO")
                conn.sendall(b"250-smtp.outside.test\r\n250 STARTTLS\r\n")
                assert conn.recv(1024).startswith(b"STARTTLS")
                conn.sendall(b"220 Go ahead\r\n")
            with context.wrap_socket(conn, server_side=True) as tls:
                said = tls.recv(1024)
                tls.sendall(b"secret answer to " + said)
    return serve


def _client_context(cert_file):
    context = ssl.create_default_context(cafile=cert_file)
    return context


def test_https_goes_through_with_tls_from_end_to_end_and_the_log_holds_none_of_it(relays, tmp_path, logs):
    cert_file, key_file = _certificate(tmp_path)
    port, _upstream, _path = relays({APP: {"token": "t", "addresses": [row()]}}, serve=_tls_server(cert_file, key_file))
    with logs.at_level(logging.INFO, logger="oap_host.relay"):
        status, sock = ask(port, ADDRESS, APP, "t")
        assert status == 200
        with _client_context(cert_file).wrap_socket(sock, server_hostname="api.outside.test") as tls:
            tls.sendall(b"GET /private-question")
            assert tls.recv(1024) == b"secret answer to GET /private-question"
        for _ in range(50):
            if any('"carried"' in r.getMessage() for r in logs.records):
                break
            threading.Event().wait(0.05)
    lines = [json.loads(r.getMessage()) for r in logs.records if '"carried"' in r.getMessage()]
    assert lines and lines[-1]["caller"] == APP and lines[-1]["address"] == ADDRESS and lines[-1]["at"]
    assert lines[-1]["bytes_up"] > 0 and lines[-1]["bytes_down"] > 0
    text = logs.text
    assert "private-question" not in text and "secret answer" not in text


def test_smtp_submission_with_starttls_goes_through(relays, tmp_path):
    cert_file, key_file = _certificate(tmp_path)
    port, _upstream, _path = relays({APP: {"token": "t", "addresses": [row("smtp.outside.test:587")]}},
                                    serve=_tls_server(cert_file, key_file, starttls=True))
    status, sock = ask(port, "smtp.outside.test:587", APP, "t")
    assert status == 200
    assert sock.recv(1024).startswith(b"220 ")
    sock.sendall(b"EHLO lab\r\n")
    assert b"STARTTLS" in sock.recv(1024)
    sock.sendall(b"STARTTLS\r\n")
    assert sock.recv(1024).startswith(b"220 ")
    with _client_context(cert_file).wrap_socket(sock, server_hostname="smtp.outside.test") as tls:
        tls.sendall(b"MAIL FROM:<lab@example.test>")
        assert tls.recv(1024).startswith(b"secret answer to MAIL FROM")


@pytest.mark.parametrize("address, first, reply", [("sftp.outside.test:22", b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0-LabVia\r\n"),
                                                   ("limsdb.outside.test:5432", None, b"\x00\x00\x00\x08\x04\xd2\x16\x2f")])
def test_a_database_or_sftp_connection_is_carried_byte_for_byte(relays, address, first, reply):
    def serve(conn):
        with conn:
            if first:
                conn.sendall(first)
            got = conn.recv(1024)
            conn.sendall(b"heard:" + got)
    port, _upstream, _path = relays({APP: {"token": "t", "addresses": [row(address)]}}, serve=serve)
    status, sock = ask(port, address, APP, "t")
    with sock:
        assert status == 200
        if first:
            assert sock.recv(1024) == first
        sock.sendall(reply)
        assert sock.recv(1024) == b"heard:" + reply


def test_a_network_the_servers_settings_name_never_opens_even_on_a_purpose_row(relays):
    port, upstream, _path = relays({APP: {"token": "t", "addresses": [row(INSTRUMENT, private=True)]}}, refuse_networks=[TEN_NET])
    upstream.resolve = lambda host: [INSIDE_TEN]
    status, sock = ask(port, INSTRUMENT, APP, "t")
    sock.close()
    assert status == 403 and upstream.dialed == []


def test_an_address_of_this_machine_never_opens(relays):
    port, upstream, _path = relays({APP: {"token": "t", "addresses": [row(INSTRUMENT, private=True)]}}, here={ipaddress.ip_address(THIS_ONE)})
    upstream.resolve = lambda host: [THIS_ONE]
    status, sock = ask(port, INSTRUMENT, APP, "t")
    sock.close()
    assert status == 403 and upstream.dialed == []


# -------------------------------------------------------------------------------------------------- the Host

def relay_list(server):
    with open(server.path("etc/oap-host/relay.json"), encoding="utf-8") as fh:
        return json.load(fh)


def approved(address=ADDRESS, purpose=None, unit=None):
    return {"address": address, "purpose": purpose, "unit": unit, "approval": {"by": "A. Admin", "at": "2026-11-04"}}


def test_under_the_service_driver_the_list_names_the_applications_account(tmp_path):
    server = Server(tmp_path, relay_port=RELAY_PORT)
    sealed = server.seal(outside=OUTSIDE)
    h = server.install(sealed, approved_asks=host_package.asks(sealed.manifest), approved_addresses=[approved()])
    entry = relay_list(server)["apps"][APP]
    assert entry["account"] == h.account(APP) and "source" not in entry and entry["units"] == {}


def test_the_list_is_closed_to_everyone_but_the_relays_group(tmp_path):
    server = Server(tmp_path, relay_port=RELAY_PORT)
    sealed = server.seal(outside=OUTSIDE)
    server.install(sealed, approved_asks=host_package.asks(sealed.manifest), approved_addresses=[approved()])
    assert os.stat(server.path("etc/oap-host/relay.json")).st_mode & 0o777 == 0o640
    assert os.stat(server.path("var/lib/oap-host/relay.secret")).st_mode & 0o777 == 0o600


def test_a_row_for_a_unit_that_does_not_run_stays_off_the_list_and_is_reported(tmp_path):
    server = Server(tmp_path, relay_port=RELAY_PORT)
    sealed = server.seal(outside=OUTSIDE)
    h = server.install(sealed, approved_asks=host_package.asks(sealed.manifest), approved_addresses=[approved(unit="team-12-run")])
    assert relay_list(server)["apps"][APP]["addresses"] == []
    assert [r["result"] for r in h.state["pending"] if r.get("step") == "relay"] == ["refused"]


def test_the_list_is_written_where_the_settings_say(tmp_path):
    server = Server(tmp_path, relay_port=RELAY_PORT, relay_list="var/lib/oap-relay-list/relay.json")
    sealed = server.seal(outside=OUTSIDE)
    server.install(sealed, approved_asks=host_package.asks(sealed.manifest), approved_addresses=[approved()])
    with open(server.path("var/lib/oap-relay-list/relay.json"), encoding="utf-8") as fh:
        assert [a["address"] for a in json.load(fh)["apps"][APP]["addresses"]] == [ADDRESS]


def test_a_token_is_the_same_for_every_version(tmp_path):
    server = Server(tmp_path, relay_port=RELAY_PORT)
    first = server.seal(outside=OUTSIDE)
    server.install(first, approved_asks=host_package.asks(first.manifest), approved_addresses=[approved()])
    before = relay_list(server)["apps"][APP]["token"]
    newer = server.seal("2.0.0", outside=OUTSIDE)
    server.host().consider(server.entry(newer, approved_asks=host_package.asks(newer.manifest), approved_addresses=[approved()], requested_at="2026-11-04"))
    assert relay_list(server)["apps"][APP]["token"] == before and server.env(version="2.0.0")["OAP_RELAY_URL"].count(before) == 1


def test_under_swarm_the_list_names_the_applications_network(tmp_path, stand_in):  # noqa: F811
    from provisioner_stand_in import subnet_of
    server = SwarmServer(tmp_path, stand_in, relay_port=RELAY_PORT)
    sealed = server.seal(outside=OUTSIDE)
    server.install(sealed, approved_asks=host_package.asks(sealed.manifest), approved_addresses=[approved()])
    entry = relay_list(server)["apps"][APP]
    assert entry["source"] == [subnet_of(APP)] and "account" not in entry and [a["address"] for a in entry["addresses"]] == [ADDRESS]


def test_under_swarm_a_network_the_provisioning_service_cannot_name_opens_nothing(tmp_path, stand_in):  # noqa: F811
    server = SwarmServer(tmp_path, stand_in, relay_port=RELAY_PORT)
    sealed = server.seal(outside=OUTSIDE)
    h = server.install(sealed, approved_asks=host_package.asks(sealed.manifest))
    stand_in.down = True
    h.swarm.mine.pop("subnets", None)
    h.consider(server.entry(sealed, approved_asks=host_package.asks(sealed.manifest), approved_addresses=[approved()]))
    assert relay_list(server)["apps"][APP]["source"] == []


# ---------------------------------------------------------------------------------------------- the platform

def test_a_unit_that_is_not_there_cannot_be_given_an_address(client, world):
    app = "unit-less-app"
    pkg = uploaded(client, world, app, extra={"outside": [dict(OUTSIDE[0], **{"for": ["run"]})]})
    approve_all(client, world, pkg)
    assert put_wanted(client, world, app, pkg).status_code == 200
    r = approve_address(client, world, app, unit="team-12-run")
    assert r.status_code == 422 and "team-12-run" in r.text


@pytest.mark.parametrize("kinds", [[], ["Run"], ["run", "run"], "run", [1]])
def test_for_is_a_list_of_unit_kinds_on_both_sides(client, world, kinds):
    value = [dict(OUTSIDE[0], **{"for": kinds})]
    assert upload(client, world, package("for-" + hashlib.sha256(json.dumps(kinds).encode()).hexdigest()[:8], extra={"outside": value})).status_code == 422
    assert host_package.beyond_api({"permissions": [], "outside": value})


def test_removing_an_application_withdraws_its_addresses_on_the_record(client, world, host_key):  # noqa: F811
    app = "removed-app"
    pkg = uploaded(client, world, app, extra={"outside": OUTSIDE})
    approve_all(client, world, pkg)
    assert put_wanted(client, world, app, pkg).status_code == 200
    assert [r["address"] for r in listed(client, world, app)] == [ADDRESS]
    assert client.request("DELETE", "/api/v2/oap/wanted/" + app, json={"approve": True}, headers=world.h("sys")).status_code == 200
    assert report(client, host_key, app, pkg, action="remove").status_code == 201
    assert listed(client, world, app) == [] and wanted_row(client, world.h("sys"), app) is None
    assert client.get(LIST, headers=world.h("sys")).status_code == 200



def test_a_server_with_no_relay_gets_no_list_and_installs_as_before(tmp_path):
    server = Server(tmp_path)
    sealed = server.seal(outside=OUTSIDE)
    h = server.install(sealed, approved_asks=host_package.asks(sealed.manifest), approved_addresses=[approved()])
    assert not os.path.exists(server.path("etc/oap-host/relay.json")) and "OAP_RELAY_URL" not in server.env()
    assert [r["result"] for r in h.state["pending"]] == ["ok"] and server.running


def test_a_list_that_cannot_be_written_stops_nothing_else(tmp_path):
    server = Server(tmp_path, relay_port=RELAY_PORT, relay_list="etc/oap-host/routes")      # a folder: no file can go there
    os.makedirs(server.path("etc/oap-host/routes"), exist_ok=True)
    sealed = server.seal(outside=OUTSIDE)
    h = server.install(sealed, approved_asks=host_package.asks(sealed.manifest), approved_addresses=[approved()])
    assert [r["result"] for r in h.state["pending"]] == ["ok"] and server.running
