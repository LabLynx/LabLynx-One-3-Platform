# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A private PostgreSQL 18 cluster with TLS on, for the tests of #103 R99 (database links that are encrypted and checked).

The cluster lives in a folder of its own, listens ONLY on 127.0.0.1 on a free high port (no Unix socket at all), takes only
TLS connections with a password, and is stopped and deleted when the test run is done. Its certificate authority and server
certificates are made here, at test time, in that same folder; they are never kept, never committed and never reused. It
never touches the shared PostgreSQL.

`find()` says why the cluster is not available (no PostgreSQL 18 programs, or the machine cannot run one as this account);
the tests skip with that reason."""
import datetime as dt
import ipaddress
import os
import shutil
import socket
import subprocess
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

OWNER, RUNTIME, DATABASE = "oap_owner", "oap_rt", "lablynx_one"
BIN_CANDIDATES = (os.environ.get("OAP_TEST_PG18_BIN", ""), "/usr/lib/postgresql/18/bin", "/usr/pgsql-18/bin",
                  "/opt/homebrew/opt/postgresql@18/bin", "/usr/local/pgsql/bin")


def find():
    """(bin folder, None) when a private PostgreSQL 18 cluster can be run here, else (None, the reason)."""
    if os.geteuid() == 0:
        return None, "PostgreSQL's initdb refuses to run as root, so no private cluster can be started"
    for b in BIN_CANDIDATES:
        if b and all(os.access(os.path.join(b, p), os.X_OK) for p in ("initdb", "pg_ctl", "postgres", "pg_dump")):
            out = subprocess.run([os.path.join(b, "postgres"), "--version"], capture_output=True, text=True).stdout
            if " 18." in out or " 18 " in out:
                return b, None
    return None, ("no PostgreSQL 18 programs found (initdb, pg_ctl, postgres, pg_dump); set OAP_TEST_PG18_BIN to their folder")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca(cn):
    key, now = ec.generate_private_key(ec.SECP256R1()), dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn)).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


def _leaf(ca_key, ca_cert, san):
    key, now = ec.generate_private_key(ec.SECP256R1()), dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name("db")).issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=2)).add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return key, cert


def _write(path, obj, key=False):
    if key:
        data = obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    else:
        data = obj.public_bytes(serialization.Encoding.PEM)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return path


class TlsCluster:
    """start() makes and starts the cluster; stop() stops it and removes the folder. `serve("good")` makes the server
    present a certificate for 127.0.0.1; `serve("wrong_name")` one for another name (same authority), by a reload."""

    def __init__(self, bin_dir):
        self.bin = bin_dir
        self.root = tempfile.mkdtemp(prefix="r99pg")
        self.data = os.path.join(self.root, "data")
        self.port = free_port()
        self.certs = {}
        self.pw = {OWNER: "owner-" + os.urandom(12).hex(), RUNTIME: "runtime-" + os.urandom(12).hex()}
        self.started = False

    # ------------------------------------------------------------------------------------------ certificates
    def _make_certs(self):
        ca_key, ca = _ca("R99 throwaway CA")
        other_key, other = _ca("R99 other CA")
        good_key, good = _leaf(ca_key, ca, x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
        wn_key, wn = _leaf(ca_key, ca, x509.DNSName("someone-else.example"))
        d = os.path.join(self.root, "certs")
        os.mkdir(d, 0o700)
        self.ca = _write(os.path.join(d, "ca.pem"), ca)
        self.other_ca = _write(os.path.join(d, "other.pem"), other)
        self.certs = {"good": (_write(os.path.join(d, "good.pem"), good), _write(os.path.join(d, "good.key"), good_key, True)),
                      "wrong_name": (_write(os.path.join(d, "wn.pem"), wn), _write(os.path.join(d, "wn.key"), wn_key, True))}

    def serve(self, which):
        """Present this certificate from now on (a reload; a new connection gets it)."""
        crt, key = self.certs[which]
        shutil.copyfile(crt, os.path.join(self.data, "server.crt"))
        shutil.copyfile(key, os.path.join(self.data, "server.key"))
        os.chmod(os.path.join(self.data, "server.key"), 0o600)
        if self.started:
            subprocess.run([os.path.join(self.bin, "pg_ctl"), "-D", self.data, "reload"], check=True, capture_output=True)
            import time
            time.sleep(0.5)

    # ------------------------------------------------------------------------------------------ the cluster
    def start(self):
        self._make_certs()
        pwfile = os.path.join(self.root, "owner.pw")
        for role, name in ((OWNER, "owner.pw"), (RUNTIME, "runtime.pw")):
            fd = os.open(os.path.join(self.root, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(self.pw[role])
        self.pwfiles = {OWNER: pwfile, RUNTIME: os.path.join(self.root, "runtime.pw")}
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        subprocess.run([os.path.join(self.bin, "initdb"), "-D", self.data, "-U", OWNER, "--auth=scram-sha-256",
                        "--pwfile=" + pwfile, "-E", "UTF8", "--locale=C.UTF-8"], check=True, capture_output=True, env=env)
        with open(os.path.join(self.data, "pg_hba.conf"), "w") as fh:
            fh.write("hostnossl all all 0.0.0.0/0 reject\nhostnossl all all ::/0 reject\n"
                     "hostssl all all 127.0.0.1/32 scram-sha-256\n")
        self.serve("good")
        opts = " ".join("-c %s" % o for o in (
            "listen_addresses=127.0.0.1", "port=%d" % self.port, "unix_socket_directories=", "ssl=on",
            "ssl_cert_file=server.crt", "ssl_key_file=server.key", "ssl_min_protocol_version=TLSv1.2",
            "fsync=off", "synchronous_commit=off", "max_connections=60", "shared_buffers=32MB",
            "password_encryption=scram-sha-256", "log_min_messages=warning", "log_connections=authorization"))
        # The server runs as a child of this process, not daemonized by pg_ctl: the test safety guard lets a test reach a
        # loopback port only when a process of the run's own tree listens there, and pg_ctl's server leaves the tree.
        args = [os.path.join(self.bin, "postgres"), "-D", self.data]
        for o in opts.split():
            if o != "-c":
                args += ["-c", o]
        with open(os.path.join(self.root, "server.log"), "ab") as log:
            self.proc = subprocess.Popen(args, stdout=log, stderr=log, stdin=subprocess.DEVNULL, env=env)
        self.started = True
        deadline = time.time() + 60
        while not self._ready():
            if self.proc.poll() is not None or time.time() > deadline:
                raise RuntimeError("the private PostgreSQL 18 cluster did not start (exit %s)" % self.proc.poll())
            time.sleep(0.1)
        self._make_roles()

    def _make_roles(self):
        from oap import db
        con = db.connect(self.params(OWNER, database="postgres"))
        try:
            con.run("CREATE ROLE %s LOGIN PASSWORD '%s'" % (RUNTIME, self.pw[RUNTIME]))
            con.run('CREATE DATABASE %s OWNER %s' % (DATABASE, RUNTIME))
        finally:
            con.close()

    def _ready(self):
        """postmaster.pid's last line says "ready" once the server accepts connections."""
        try:
            with open(os.path.join(self.data, "postmaster.pid")) as fh:
                lines = fh.read().splitlines()
        except OSError:
            return False
        return len(lines) >= 8 and lines[7].strip() == "ready"

    def stop(self):
        if self.started:
            subprocess.run([os.path.join(self.bin, "pg_ctl"), "-D", self.data, "-m", "immediate", "-w", "stop"],
                           capture_output=True)
            try:
                self.proc.wait(timeout=30)
            except Exception:      # noqa: BLE001 - stopping never fails a test; the folder goes either way
                self.proc.kill()
            self.started = False
        shutil.rmtree(self.root, ignore_errors=True)

    # ------------------------------------------------------------------------------------------ how a client reaches it
    def url(self, role=RUNTIME, mode="verify-full", ca=None, host="127.0.0.1", database=DATABASE):
        q = (["sslmode=" + mode] if mode else []) + (["sslrootcert=" + (ca or self.ca)] if ca != "" else [])
        return "postgresql://%s@%s:%d/%s%s" % (role, host, self.port, database, "?" + "&".join(q) if q else "")

    def params(self, role=RUNTIME, database=DATABASE, **kw):
        """The connection parameters the product itself builds, as a release installation."""
        from oap import settings as S
        s = S.Settings()
        s.database_url = self.url(role, database=database, **kw)
        s.database_password_file = self.pwfiles[role]
        s.extra["OAP_SETUP_RECORD_FILE"] = "/x/setup.json"
        return s.db_params()
