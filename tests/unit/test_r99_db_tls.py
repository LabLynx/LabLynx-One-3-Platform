# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R99 (1): on a release installation (one with a setup record) every connection to the database is over the
network, encrypted, and checks the server's certificate and its name. Encryption off, 'require' and 'verify-ca'
(no name check), a local socket, a wrong certificate authority and a wrong server name are each refused. The API, the
worker, the backup service and every command all take their connection from Settings.db_params, so they all obey it.

The server side here is a stand-in that speaks PostgreSQL's TLS start-up (the client's SSLRequest, the answer S, then the
TLS handshake) with a certificate made for the test, on the machine's loopback address in this process. It lets the
client's checks run for real, with no PostgreSQL cluster listening on a network address."""
REAL_DB_RULES = True      # tests/conftest.py: this file proves the product's own rule (R99)

import datetime as dt
import ipaddress
import pathlib
import re
import socket
import ssl
import struct
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from oap import db
from oap import settings as S

ROOT = pathlib.Path(__file__).resolve().parents[2] / "oap"


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca(cn):
    key, now = _key(), dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn)).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


def _leaf(ca_key, ca_cert, san):
    key, now = _key(), dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name("db")).issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=2)).add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return key, cert


def _pem(path, obj, key=False):
    if key:
        path.write_bytes(obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    else:
        path.write_bytes(obj.public_bytes(serialization.Encoding.PEM))
    return str(path)


class FakeServer:
    """Answers the SSLRequest with S and does the TLS handshake with its certificate; records whether it completed."""

    def __init__(self, certfile, keyfile):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certfile, keyfile)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.handshakes, self.plain_starts = 0, 0
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                conn.settimeout(5)
                head = conn.recv(8)
                if len(head) == 8 and struct.unpack("!II", head) == (8, 80877103):      # SSLRequest
                    conn.sendall(b"S")
                    try:
                        with self.ctx.wrap_socket(conn, server_side=True) as tls:
                            self.handshakes += 1
                            tls.recv(1)
                    except (ssl.SSLError, OSError):
                        pass
                else:
                    self.plain_starts += 1
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self.sock.close()


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    ca_key, ca = _ca("Test CA")
    other_key, other = _ca("Other CA")
    good_key, good = _leaf(ca_key, ca, x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    wrong_name_key, wrong_name = _leaf(ca_key, ca, x509.DNSName("someone-else.example"))
    return {
        "ca": _pem(d / "ca.pem", ca), "other_ca": _pem(d / "other.pem", other),
        "good": (_pem(d / "good.pem", good), _pem(d / "good.key", good_key, True)),
        "wrong_name": (_pem(d / "wn.pem", wrong_name), _pem(d / "wn.key", wrong_name_key, True)),
    }


@pytest.fixture
def pw(tmp_path):
    f = tmp_path / "pw"
    f.write_text("p" * 40)
    return str(f)


def _release(url, pw):
    s = S.Settings()
    s.database_url, s.database_password_file = url, pw
    s.extra["OAP_SETUP_RECORD_FILE"] = "/x/setup.json"
    return s


def _url(port, mode, ca=None):
    u = "postgresql://oap@127.0.0.1:%d/lablynx_one" % port
    q = (["sslmode=" + mode] if mode else []) + (["sslrootcert=" + ca] if ca else [])
    return u + ("?" + "&".join(q) if q else "")


# -------------------------------------------------------------------- what the settings accept
@pytest.mark.parametrize("url,why", [
    ("postgresql://oap@db:5432/lablynx_one", "none"),
    ("postgresql://oap@db:5432/lablynx_one?sslmode=disable", "disable"),
    ("postgresql://oap@db:5432/lablynx_one?sslmode=require", "require"),
    ("postgresql://oap@db:5432/lablynx_one?sslmode=verify-ca", "verify-ca"),
    ("postgresql:///lablynx_one", "local socket"),
    ("postgresql:///lablynx_one?host=/var/run/postgresql", "local socket"),
])
def test_a_release_installation_refuses_anything_but_verify_full(url, why, pw):
    with pytest.raises(ValueError, match="R99"):
        _release(url, pw).db_params()


def test_verify_full_is_accepted_and_the_checks_are_on(pw, certs):
    p = _release(_url(5432, "verify-full", certs["ca"]), pw).db_params()
    ctx = p["ssl_context"]
    assert p["_sslmode"] == "verify-full" and ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED


def test_the_local_socket_still_works_without_a_setup_record():
    s = S.Settings()
    assert "unix_sock" in s.db_params()


def test_every_part_takes_its_connection_from_db_params():
    """The API, the worker, the commands and the backup service make no connection of their own."""
    offenders = []
    for f in ROOT.rglob("*.py"):
        text = f.read_text(encoding="utf-8")
        if f.name != "__init__.py" or f.parent.name != "db":
            if re.search(r"pgn\.Connection\(|pg8000\.native\.Connection\(|pg8000\.connect\(", text):
                offenders.append(str(f.relative_to(ROOT)))
    assert offenders == []
    assert "params = cfg.db_params()" in (ROOT / "cli.py").read_text(encoding="utf-8")
    assert "db.Pool(cfg.db_params()" in (ROOT / "main.py").read_text(encoding="utf-8") or \
        "db.Pool(cfg.db_params()" in (ROOT / "worker" / "runner.py").read_text(encoding="utf-8")


# -------------------------------------------------------------------- the client's checks, against a TLS server
def _try(params):
    with pytest.raises(Exception) as e:
        db.connect(params)
    return e.value


def test_a_wrong_certificate_authority_is_refused(certs, pw):
    srv = FakeServer(*certs["good"])
    try:
        err = _try(_release(_url(srv.port, "verify-full", certs["other_ca"]), pw).db_params())
    finally:
        srv.close()
    assert "unable to get local issuer certificate" in repr(err)
    assert srv.handshakes == 0


def test_a_wrong_server_name_is_refused(certs, pw):
    srv = FakeServer(*certs["wrong_name"])
    try:
        err = _try(_release(_url(srv.port, "verify-full", certs["ca"]), pw).db_params())
    finally:
        srv.close()
    assert "mismatch" in repr(err)
    assert srv.handshakes == 0


def test_the_right_certificate_and_name_pass_the_check(certs, pw):
    """The TLS handshake completes (the stand-in then closes, so the connection itself fails after the check passed)."""
    srv = FakeServer(*certs["good"])
    try:
        err = _try(_release(_url(srv.port, "verify-full", certs["ca"]), pw).db_params())
        for _ in range(50):
            if srv.handshakes:
                break
            time.sleep(0.05)
    finally:
        srv.close()
    assert "CERTIFICATE_VERIFY_FAILED" not in repr(err)
    assert srv.handshakes == 1
