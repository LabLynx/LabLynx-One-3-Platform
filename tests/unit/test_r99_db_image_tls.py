# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The db image's start program, build/db/lablynxone-db (#103 R99, R103; work list D.3164), tested as a script, not as an
image: no image engine is used.

Proved here:
  * make-tls makes a private authority and a server certificate for the stack's service name `db` that a client checking
    the server's name (sslmode=verify-full: Python's default, strict context with the authority) accepts, and that a
    client expecting any other name refuses; it keeps only the server's key (mode 0600), deletes the authority's key,
    prints no key, and never overwrites;
  * serve refuses to start without the certificate, the key or the access rules, and on a first start without the
    runtime role's password; otherwise it starts the official entry point with ssl=on, that certificate and key, TLS 1.3
    and the image's access rules;
  * the access rules let a TCP connection in only over TLS;
  * against a REAL private PostgreSQL 18, started through serve and initialized as the official entry point does
    (initdb, then the initialization scripts, which run runtime-role): the server answers TLS with the certificate made
    for `db`, a connection in clear is refused, the runtime role is a normal account that owns the database and signs in
    over TLS with its password, and the owner role is the superuser;
  * the settings the stack gives the api and the worker are accepted by a release installation, check the server's
    certificate and name, and the stack's old settings without TLS are refused.

The real-server part skips, with its reason, where no private PostgreSQL 18 can run here."""
REAL_DB_RULES = True      # tests/conftest.py: the last part proves the product's own rule (R99)

import os
import socket
import ssl
import stat
import subprocess
import time

import pytest

import tls_postgres as T

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "build", "db", "lablynxone-db")
HBA = os.path.join(ROOT, "build", "db", "pg_hba.conf")
DOCKERFILE = os.path.join(ROOT, "build", "db", "Dockerfile")
BIN, WHY_NOT = T.find()

# The api's and the worker's database settings in the stack (Products build/stack/lablynxone-stack.yml).
STACK_URL = "postgresql://oap_rt@db:5432/lablynx_one?sslmode=verify-full&sslrootcert=%s"
OLD_STACK_URL = "postgresql://oap@db:5432/lablynx_one"


def run(*args, env=None, **kw):
    e = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"}
    e.update(env or {})
    return subprocess.run(["sh", SCRIPT, *args], env=e, capture_output=True, text=True, timeout=60, **kw)


@pytest.fixture
def tls(tmp_path):
    out = tmp_path / "tls"
    r = run("make-tls", str(out))
    assert r.returncode == 0, r.stderr
    return out, r


# ------------------------------------------------------------------------------------------------------------- make-tls
def test_make_tls_writes_three_files_and_keeps_only_the_server_key(tls):
    out, r = tls
    assert sorted(os.listdir(out)) == ["ca.crt", "server.crt", "server.key"]
    assert stat.S_IMODE(os.stat(out / "server.key").st_mode) == 0o600
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o700
    assert "PRIVATE KEY" not in r.stdout + r.stderr
    assert "PRIVATE KEY" not in (out / "ca.crt").read_text() + (out / "server.crt").read_text()
    assert "PRIVATE KEY" in (out / "server.key").read_text()


def test_make_tls_certificate_passes_verify_full_for_db_only(tls):
    out, _ = tls
    from cryptography import x509
    crt = x509.load_pem_x509_certificate((out / "server.crt").read_bytes())
    names = crt.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert names == ["db"]
    ctx = ssl.create_default_context(cafile=str(out / "ca.crt"))          # as oap.settings._tls makes it for verify-full
    assert ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED
    srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv.load_cert_chain(str(out / "server.crt"), str(out / "server.key"))

    def handshake(name):
        a, b = socket.socketpair()
        import threading
        err = []

        def serve():
            try:
                with srv.wrap_socket(a, server_side=True):
                    pass
            except (ssl.SSLError, OSError) as e:
                err.append(e)
        t = threading.Thread(target=serve)
        t.start()
        try:
            with ctx.wrap_socket(b, server_hostname=name) as c:
                return c.version()
        finally:
            t.join(10)
    assert handshake("db") in ("TLSv1.3", "TLSv1.2")
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake("someone-else")


def test_make_tls_names_and_refusals(tmp_path):
    r = run("make-tls", str(tmp_path / "two"), "db", "db.internal")
    assert r.returncode == 0, r.stderr
    assert "DNS:db,DNS:db.internal" in r.stderr
    again = run("make-tls", str(tmp_path / "two"))
    assert again.returncode == 2 and "already exists" in again.stderr
    assert run("make-tls", str(tmp_path / "bad"), "Bad Name;").returncode == 2
    assert run("make-tls").returncode == 2
    # the authority's key and the work folder are gone
    assert sorted(os.listdir(tmp_path / "two")) == ["ca.crt", "server.crt", "server.key"]


# ---------------------------------------------------------------------------------------------------------------- serve
def fake_entry(tmp_path):
    """Stands in for the official image's docker-entrypoint.sh: prints what it was started with."""
    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    p = b / "docker-entrypoint.sh"
    p.write_text('#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done\n')
    p.chmod(0o755)
    return str(b) + ":/usr/bin:/bin"


def serve_env(tmp_path, out, **over):
    pgdata = tmp_path / "pgdata"
    pgdata.mkdir(exist_ok=True)
    pw = tmp_path / "rt.pw"
    pw.write_text("runtime-secret\n")
    e = {"PATH": fake_entry(tmp_path), "PGDATA": str(pgdata), "LABLYNXONE_DB_TLS_CRT": str(out / "server.crt"),
         "LABLYNXONE_DB_TLS_KEY": str(out / "server.key"), "LABLYNXONE_DB_HBA": HBA,
         "LABLYNXONE_RUNTIME_PASSWORD_FILE": str(pw)}
    e.update(over)
    return e


def test_serve_starts_the_official_entry_point_with_tls_only(tmp_path, tls):
    out, _ = tls
    for argv in ((), ("serve",), ("serve", "postgres", "-c", "work_mem=16MB"), ("postgres",)):
        r = run(*argv, env=serve_env(tmp_path, out))
        assert r.returncode == 0, r.stderr
        a = r.stdout.splitlines()
        assert a[0] == "postgres" and a.count("postgres") == 1, a
        for want in ("ssl=on", "ssl_cert_file=%s" % (out / "server.crt"), "ssl_key_file=%s" % (out / "server.key"),
                     "ssl_min_protocol_version=TLSv1.3", "hba_file=%s" % HBA):
            assert want in a, (want, a)
    assert "work_mem=16MB" in run("serve", "postgres", "-c", "work_mem=16MB", env=serve_env(tmp_path, out)).stdout


@pytest.mark.parametrize("missing", ["LABLYNXONE_DB_TLS_CRT", "LABLYNXONE_DB_TLS_KEY", "LABLYNXONE_DB_HBA"])
def test_serve_refuses_without_certificate_key_or_rules(tmp_path, tls, missing):
    out, _ = tls
    r = run("serve", env=serve_env(tmp_path, out, **{missing: str(tmp_path / "nothing-here")}))
    assert r.returncode == 2 and "never served without it" in r.stderr
    assert r.stdout == ""                       # the server was never started
    empty = tmp_path / "empty"
    empty.write_text("")
    r = run("serve", env=serve_env(tmp_path, out, **{missing: str(empty)}))
    assert r.returncode == 2 and r.stdout == ""


def test_serve_needs_the_runtime_password_on_a_first_start_only(tmp_path, tls):
    out, _ = tls
    env = serve_env(tmp_path, out, LABLYNXONE_RUNTIME_PASSWORD_FILE=str(tmp_path / "none"))
    r = run("serve", env=env)
    assert r.returncode == 2 and "runtime role" in r.stderr and r.stdout == ""
    (tmp_path / "pgdata" / "PG_VERSION").write_text("18\n")
    assert run("serve", env=env).returncode == 0


def test_runtime_role_refusals(tmp_path):
    pw = tmp_path / "pw"
    pw.write_text("x")
    base = {"POSTGRES_USER": "oap", "POSTGRES_DB": "lablynx_one", "LABLYNXONE_RUNTIME_PASSWORD_FILE": str(pw)}
    for role in ("Bad", "a;b", "oap", ""):
        r = run("runtime-role", env=dict(base, LABLYNXONE_RUNTIME_ROLE=role))
        assert r.returncode == 2, role
    r = run("runtime-role", env=dict(base, LABLYNXONE_RUNTIME_PASSWORD_FILE=str(tmp_path / "none")))
    assert r.returncode == 2 and "password file" in r.stderr
    assert run("nonsense").returncode == 2


def test_access_rules_let_tcp_in_over_tls_only():
    lines = [l.split() for l in open(HBA) if l.strip() and not l.startswith("#")]
    for l in lines:
        assert l[0] in ("local", "hostssl", "hostnossl"), l           # never a plain "host" line
        if l[0] == "hostnossl":
            assert l[-1] == "reject"
        if l[0] == "hostssl":
            assert l[-1] == "scram-sha-256"
    assert {tuple(l[3:4]) for l in lines if l[0] == "hostnossl"} == {("0.0.0.0/0",), ("::/0",)}


def test_dockerfile_starts_serve_and_hooks_runtime_role():
    text = open(DOCKERFILE).read()
    assert 'ENTRYPOINT ["/usr/local/bin/lablynxone-db", "serve"]' in text
    assert "COPY --chmod=0755 build/db/lablynxone-db /usr/local/bin/lablynxone-db" in text
    assert "COPY --chmod=0644 build/db/pg_hba.conf /usr/local/share/lablynxone-db/pg_hba.conf" in text
    assert "exec /usr/local/bin/lablynxone-db runtime-role" in text and "/docker-entrypoint-initdb.d/" in text
    assert "PRIVATE KEY" not in open(SCRIPT).read() + open(HBA).read() + text


def test_dockerfile_postgres_can_read_every_file_the_start_program_needs():
    """D.4615 (7.1, 2026-12-09): the FINAL db image refused at every start, "the access rules (...) is missing, empty or
    unreadable". `COPY --chmod=0644` created /usr/local/share/lablynxone-db itself, and the builder gave the new folder that
    mode too, so postgres could not enter it. The folder is made 0755 BEFORE the COPY, and the build is refused unless the
    image's own user can read every file the start program takes from the image."""
    lines = [ln.strip() for ln in open(DOCKERFILE).read().splitlines()]
    copy_hba = next(i for i, ln in enumerate(lines) if ln.startswith("COPY") and "pg_hba.conf" in ln)
    mk = [i for i, ln in enumerate(lines) if "mkdir" in ln and "-m 0755" in ln and "/usr/local/share/lablynxone-db" in ln]
    assert mk and mk[0] < copy_hba, "the access rules' folder must be made 0755 before the COPY"
    user = next(i for i, ln in enumerate(lines) if ln == "USER postgres")
    after = " ".join(lines[user:])
    for need in ("test -r /usr/local/share/lablynxone-db/pg_hba.conf", "test -s /usr/local/share/lablynxone-db/pg_hba.conf",
                 "test -x /usr/local/bin/lablynxone-db", "test -r /usr/local/bin/lablynxone-db",
                 "test -x /docker-entrypoint-initdb.d/10-lablynxone-runtime-role.sh",
                 "test -x /etc/lablynxone-db/tls"):
        assert need in after, "the build must check, as postgres: " + need
    run_as_postgres = [ln for ln in lines[user:] if ln.startswith("RUN")]
    assert run_as_postgres, "the check runs after USER postgres, as the image's own user"


# ------------------------------------------------------------------------------------------------- a real server, served
ENTRY = r'''#!/bin/sh
# Stands in for the official image's docker-entrypoint.sh, in its order: initdb on an empty data folder, a temporary server
# on the socket only with the same options, the initialization scripts, then the real server.
set -eu
[ "${1:-}" = postgres ] && shift
if [ ! -s "$PGDATA/PG_VERSION" ]; then
  initdb -D "$PGDATA" -U "$POSTGRES_USER" --auth-local=trust --auth-host=scram-sha-256 -E UTF8 --locale=C.UTF-8 >/dev/null
  pg_ctl -D "$PGDATA" -w -t 60 -l "$PGDATA/init.log" -o "$* -c listen_addresses=" start >/dev/null
  psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "CREATE DATABASE $POSTGRES_DB" >/dev/null
  sh "$LABLYNXONE_DB_SCRIPT" runtime-role
  pg_ctl -D "$PGDATA" -w -m fast stop >/dev/null
fi
exec postgres -D "$PGDATA" "$@"
'''


@pytest.mark.skipif(BIN is None, reason="needs a private PostgreSQL 18: %s" % WHY_NOT)
def test_real_server_serves_tls_only_with_a_normal_runtime_role(tmp_path, tls):
    from oap import db
    out, _ = tls
    work = tmp_path / "w"
    work.mkdir(mode=0o700)
    import shutil
    import tempfile
    sock = tempfile.mkdtemp(prefix="dbs", dir="/tmp")     # a socket's path must stay under 108 bytes
    request_cleanup = lambda: shutil.rmtree(sock, ignore_errors=True)  # noqa: E731
    b = work / "bin"
    b.mkdir()
    (b / "docker-entrypoint.sh").write_text(ENTRY)
    (b / "docker-entrypoint.sh").chmod(0o755)
    pw = work / "runtime.pw"
    secret = "rt-" + os.urandom(12).hex()
    pw.write_text(secret + "\n")
    pw.chmod(0o600)
    port = T.free_port()
    env = {"PATH": "%s:%s:/usr/bin:/bin" % (b, BIN), "LANG": "C.UTF-8", "HOME": str(work), "PGDATA": str(work / "data"),
           "PGHOST": str(sock), "PGPORT": str(port), "POSTGRES_USER": "oap", "POSTGRES_DB": "lablynx_one",
           "LABLYNXONE_DB_SCRIPT": SCRIPT, "LABLYNXONE_DB_TLS_CRT": str(out / "server.crt"),
           "LABLYNXONE_DB_TLS_KEY": str(out / "server.key"), "LABLYNXONE_DB_HBA": HBA,
           "LABLYNXONE_RUNTIME_ROLE": "oap_rt", "LABLYNXONE_RUNTIME_PASSWORD_FILE": str(pw)}
    log = open(work / "server.log", "w")
    p = subprocess.Popen(["sh", SCRIPT, "serve", "postgres", "-c", "port=%d" % port, "-c", "listen_addresses=127.0.0.1",
                          "-c", "unix_socket_directories=%s" % sock, "-c", "fsync=off", "-c", "log_connections=authorization"],
                         env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(240):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if p.poll() is not None:
                    break
                time.sleep(0.25)
        if p.poll() is not None:
            pytest.skip("the private PostgreSQL 18 did not start here: " + open(work / "server.log").read()[-400:] + (open(work / "data" / "init.log").read()[-600:] if (work / "data" / "init.log").exists() else ""))

        # The server answers TLS with the certificate made for db, which verify-full accepts for db and no other name.
        ctx = ssl.create_default_context(cafile=str(out / "ca.crt"))
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")               # SSLRequest
            assert s.recv(1) == b"S"
            with ctx.wrap_socket(s, server_hostname="db") as c:
                assert c.version() == "TLSv1.3"
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")
            assert s.recv(1) == b"S"
            with pytest.raises(ssl.SSLCertVerificationError):
                ctx.wrap_socket(s, server_hostname="someone-else")

        # A connection in clear is refused, even with the right password.
        with pytest.raises(Exception) as e:
            db.connect({"host": "127.0.0.1", "port": port, "user": "oap_rt", "password": secret, "database": "lablynx_one",
                        "ssl_context": False})                       # False: never TLS (None would try TLS first)
        assert "no encryption" in str(e.value) or "pg_hba" in str(e.value)

        # The runtime role signs in over TLS (the certificate checked; the name is the test's address, not db) and is
        # a normal account that owns the database; the owner role is the superuser.
        vctx = ssl.create_default_context(cafile=str(out / "ca.crt"))
        vctx.check_hostname = False
        con = db.connect({"host": "127.0.0.1", "port": port, "user": "oap_rt", "password": secret,
                          "database": "lablynx_one", "ssl_context": vctx})
        try:
            rows = con.run("SELECT r.rolsuper, r.rolcreatedb, r.rolcreaterole, r.rolreplication, r.rolbypassrls, "
                           "pg_get_userbyid(d.datdba), (SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()), "
                           "(SELECT rolsuper FROM pg_roles WHERE rolname = 'oap') "
                           "FROM pg_roles r, pg_database d WHERE r.rolname = current_user AND d.datname = current_database()")
        finally:
            con.close()
        assert rows == [[False, False, False, False, False, "oap_rt", True, True]]
        assert secret not in open(work / "server.log").read()
    finally:
        p.terminate()
        try:
            p.wait(30)
        except subprocess.TimeoutExpired:
            p.kill()
        log.close()
        request_cleanup()


# --------------------------------------------------------------------------------------------- the stack-facing settings
def stack_settings(url, tmp_path):
    from oap import settings as S
    pw = tmp_path / "pw"
    pw.write_text("x\n")
    s = S.Settings()
    s.database_url = url
    s.database_password_file = str(pw)
    s.extra["OAP_SETUP_RECORD_FILE"] = "/etc/oap/setup-record.json"         # a release installation
    return s


def test_stack_settings_are_accepted_and_check_the_server(tmp_path, tls):
    out, _ = tls
    p = stack_settings(STACK_URL % (out / "ca.crt"), tmp_path).db_params()
    assert p["host"] == "db" and p["user"] == "oap_rt" and p["_sslmode"] == "verify-full"
    assert p["ssl_context"].check_hostname and p["ssl_context"].verify_mode == ssl.CERT_REQUIRED


def test_stack_settings_without_tls_are_refused(tmp_path, tls):
    from oap import settings as S
    out, _ = tls
    for url in (OLD_STACK_URL, "postgresql://oap_rt@db:5432/lablynx_one?sslmode=require&sslrootcert=%s" % (out / "ca.crt"),
                "postgresql://oap_rt@db:5432/lablynx_one?sslmode=verify-ca&sslrootcert=%s" % (out / "ca.crt")):
        with pytest.raises(S.ReleaseRefused, match="R99"):
            stack_settings(url, tmp_path).db_params()
