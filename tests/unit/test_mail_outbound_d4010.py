# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""D.4010 (6.0 review P-L1): the stored mail server goes through the outbound filter.

smtp_address is a setting a site administrator changes through the API. Before this, the mail test
(POST /api/v2/instance {"action": "test"}) connected to whatever it named, so its answer (refused, timed out, or a
server's greeting) told an administrator which ports inside the server's own network answered. Now a mail server
inside that network is refused before any connection is made, with the same words whether a port is open or not,
unless the operator names it in OAP_OUTBOUND_ALLOW, as for a private identity provider or timestamping authority.
The operator's own catcher (OAP_MAIL_CATCHER, a process setting) is not affected."""
import email.message
import socket
import socketserver
import threading

import pytest

from oap import mail, outbound


class _Greeter(socketserver.StreamRequestHandler):
    """A port that answers: counts connections and says just enough SMTP to take one message."""

    def handle(self):
        self.server.hits += 1
        self.wfile.write(b"220 inside ESMTP\r\n")
        while True:
            line = self.rfile.readline()
            if not line:
                return
            cmd = line.strip().upper()
            if cmd == b"DATA":
                self.wfile.write(b"354 go\r\n")
                while self.rfile.readline() not in (b".\r\n", b".\n", b""):
                    pass
                self.server.received += 1
                self.wfile.write(b"250 queued\r\n")
            elif cmd == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"250 ok\r\n")


@pytest.fixture
def inside():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Greeter)
    srv.daemon_threads = True
    srv.hits = srv.received = 0
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _cfg(host, port, **extra):
    return dict({"host": host, "port": port, "encryption": "none", "verify": True, "username": "", "password": None,
                 "mail_from": "oap-test@example.com"}, **extra)


def _msg():
    m = email.message.EmailMessage()
    m["From"], m["To"], m["Subject"] = "oap-test@example.com", "someone@example.com", "d4010"
    m.set_content("x")
    return m


def _set(pool, **values):
    with pool.tx() as tx:
        for k, v in values.items():
            if v is None:
                tx.run("DELETE FROM oap.site_config WHERE name = :n", n=k)
            else:
                tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v) ON CONFLICT (name) DO UPDATE "
                       "SET value = EXCLUDED.value", n=k, v=str(v))


@pytest.fixture
def no_allow(monkeypatch):
    monkeypatch.delenv(outbound.ENV, raising=False)
    monkeypatch.setattr(outbound, "_configured", ())


def test_a_mail_server_inside_the_network_is_refused_without_a_connection(inside, no_allow):
    with pytest.raises(outbound.Refused) as ex:
        mail.send(_cfg("127.0.0.1", inside.server_address[1]), _msg())
    assert "inside the server's own network" in str(ex.value)
    assert inside.hits == 0                                    # nothing reached the port


def test_an_open_port_and_a_closed_one_get_the_same_words(inside, no_allow):
    said = []
    for port in (inside.server_address[1], _closed_port()):
        with pytest.raises(Exception) as ex:
            mail.send(_cfg("127.0.0.1", port), _msg())
        said.append(mail.reason(ex.value))
    assert said[0] == said[1] and "inside the server's own network" in said[0]
    assert inside.hits == 0


@pytest.mark.parametrize("address", ("10.0.0.5", "172.16.3.4", "192.168.1.1", "169.254.169.254", "100.64.0.1",
                                     "::1", "fd00::5", "::ffff:10.0.0.5"))
def test_every_inside_address_a_name_resolves_to_is_refused_before_connecting(address, no_allow, monkeypatch):
    fam = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(fam, socket.SOCK_STREAM, 6, "", (address, 25))])
    tried = []
    monkeypatch.setattr(socket.socket, "connect", lambda self, sa: tried.append(sa))
    for implicit in ("none", "ssl", "tls"):
        with pytest.raises(outbound.Refused):
            mail.send(_cfg("relay.example.net", 25, encryption=implicit), _msg())
    assert tried == []


def test_a_relay_the_operator_names_is_reached(inside, no_allow, monkeypatch):
    monkeypatch.setenv(outbound.ENV, "127.0.0.1/32")
    mail.send(_cfg("127.0.0.1", inside.server_address[1]), _msg())
    assert inside.received == 1


def test_the_operators_catcher_is_not_filtered(inside, no_allow):
    mail.send(_cfg("127.0.0.1", inside.server_address[1], catcher=True), _msg())
    assert inside.received == 1


def test_the_mail_test_route_cannot_probe_an_inside_port(client, world, pool, inside, no_allow):
    sysh = world.h("sys")
    with pool.tx() as tx:
        saved = tx.one("SELECT name, value, is_secret, value_enc FROM oap.site_config WHERE name = 'smtp_password'")
        tx.run("DELETE FROM oap.site_config WHERE name = 'smtp_password'")
    answers = []
    try:
        for port in (inside.server_address[1], _closed_port()):
            _set(pool, smtp_address="127.0.0.1", smtp_port=port, smtp_encryption="none",
                 mail_from="oap-test@example.com")
            r = client.post("/api/v2/instance", json={"action": "test", "email": "a@example.com"}, headers=sysh)
            answers.append((r.status_code, r.json().get("message")))
    finally:
        _set(pool, smtp_address=None, smtp_port=None, smtp_encryption=None, mail_from=None)
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = 'smtp_password'")
            if saved is not None:
                tx.run("INSERT INTO oap.site_config (name, value, is_secret, value_enc) VALUES (:n, :v, :s, :e)",
                       n=saved["name"], v=saved["value"], s=saved["is_secret"], e=saved["value_enc"])
    assert answers[0] == answers[1], answers
    assert answers[0][0] == 400 and "inside the server's own network" in answers[0][1]
    assert "220" not in answers[0][1] and inside.hits == 0
