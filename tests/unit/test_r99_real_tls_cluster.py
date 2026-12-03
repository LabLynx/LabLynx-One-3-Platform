# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R99 (1) against a REAL PostgreSQL 18 server with TLS (A106): on a release installation every connection to the
database is encrypted and checks the server's certificate and the server's name, and one that fails either check is
refused. The server is a private cluster started for this file (tests/tls_postgres.py): 127.0.0.1 only, a free high port,
TLS required, a throwaway authority and certificates made now and deleted after. Nothing here touches the shared
PostgreSQL.

Proved here:
  * the client's checks, on the connection the product makes: the right authority and name connect and the session is
    encrypted; a wrong authority, a wrong server name, no authority given, and disable / no sslmode / require /
    verify-ca / a local socket are all refused;
  * the same cases through each part as its own process, from its own settings file: the API's start, the worker's start,
    the backup command (and the dump tool it runs) and two other commands (status, audit-protection-check). With the right
    settings each works; with each bad case each refuses, and the server's own log shows no session was ever opened by a
    refused attempt.

The file skips, with its reason, where the private cluster cannot run here."""
REAL_DB_RULES = True      # tests/conftest.py: this file proves the product's own rule (R99)

import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.request

import pytest

import tls_postgres as T
from test_r93_handover import complete

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN, WHY_NOT = T.find()
pytestmark = pytest.mark.skipif(BIN is None, reason="R99 real-TLS tests need a private PostgreSQL 18 cluster: %s" % WHY_NOT)

# What each bad case is: how the settings differ from the good ones, and what the refusal says. "settings" cases are
# refused before any connection is tried; "link" cases are refused by the TLS handshake itself.
BAD = [
    ("disable", dict(mode="disable"), "settings"),
    ("no sslmode", dict(mode=None), "settings"),
    ("require", dict(mode="require"), "settings"),
    ("verify-ca", dict(mode="verify-ca"), "settings"),
    ("local socket", dict(socket=True), "settings"),
    ("wrong authority", dict(ca="other"), "link"),
    ("no authority named", dict(ca=""), "link"),
    ("wrong server name", dict(serve="wrong_name"), "link"),
]
BAD_IDS = [b[0] for b in BAD]
LINK_WORDS = ("CERTIFICATE_VERIFY_FAILED", "SSLCertVerificationError", "certificate verify failed", "mismatch")


@pytest.fixture(scope="module")
def cluster():
    c = T.TlsCluster(BIN)
    try:
        c.start()
    except Exception as e:      # noqa: BLE001 - a machine that cannot run it skips, with the reason
        log = ""
        try:
            log = open(os.path.join(c.root, "server.log")).read()[-400:]
        except OSError:
            pass
        c.stop()
        pytest.skip("R99 real-TLS tests: the private PostgreSQL 18 cluster could not start here (%s %s)" % (type(e).__name__, log))
    yield c
    c.stop()


class World:
    """The cluster with the platform's database made the way an installation is: migrated by the platform's account,
    then `oap secure-audit` run by the owner, then every part run as that account over TLS."""

    def __init__(self, cluster, tmp):
        self.c, self.tmp = cluster, str(tmp)
        self.record = os.path.join(self.tmp, "setup.json")
        with open(self.record, "w") as fh:
            json.dump(complete(), fh)
        self.pepper = os.path.join(self.tmp, "pepper")
        self.files = os.path.join(self.tmp, "files")
        self.keep = os.path.join(self.tmp, "keep")
        self.shared = os.path.join(self.tmp, "shared")
        for d in (self.keep, self.shared):
            os.mkdir(d, 0o700)

    def settings(self, name, role=T.RUNTIME, mode="verify-full", ca=None, socket=False, serve=None, extra=""):
        c = self.c
        if socket:
            url = "postgresql:///%s?host=%s" % (T.DATABASE, self.tmp)
        else:
            url = c.url(role, mode=mode, ca=c.other_ca if ca == "other" else ca)
        path = os.path.join(self.tmp, name + ".env")
        # This world is about the database connection, not the first write-lock credential (#111 R72 (1)): its record
        # is that of an installation past its first start, so the start-up check for a first credential has nothing to ask.
        wl = os.path.join(self.tmp, "write-lock-record.json")
        with open(wl, "w") as fh:
            fh.write('{"current": null, "ended": [1]}')
        extra = "OAP_WRITE_LOCK_RECORD_FILE=%s\n%s" % (wl, extra)
        with open(path, "w") as fh:
            fh.write("OAP_DATABASE_URL=%s\nOAP_DATABASE_PASSWORD_FILE=%s\nOAP_SETUP_RECORD_FILE=%s\n"
                     "OAP_BASE_URL=https://oap.customer.example\nOAP_SESSION_COOKIE_HOST_PREFIX=1\n"
                     "OAP_API_KEY_PEPPER_FILE=%s\nOAP_FILES_ROOT=%s\nOAP_TIMEZONE=America/Chicago\n"
                     "OAP_DB_WAIT_SECONDS=2\n%s" % (url, c.pwfiles[role], self.record, self.pepper, self.files, extra))
        return path

    def env(self, settings):
        return {"PATH": BIN + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.tmp, "OAP_ENV_FILE": settings,
                "PYTHONPATH": ROOT, "LANG": "C.UTF-8"}

    def cli(self, settings, *args, timeout=90):
        return subprocess.run([sys.executable, "-m", "oap.cli", *args], cwd=ROOT, env=self.env(settings),
                              capture_output=True, text=True, timeout=timeout)

    def sessions(self):
        """How many sessions the server has let in, from its own log."""
        try:
            with open(os.path.join(self.c.root, "server.log"), errors="replace") as fh:
                return len(re.findall(r"connection authorized", fh.read()))
        except OSError:
            return 0


@pytest.fixture(scope="module")
def world(cluster, tmp_path_factory):
    w = World(cluster, tmp_path_factory.mktemp("r99w"))
    good = w.settings("good")
    assert w.cli(good, "init-pepper").returncode == 0
    r = w.cli(good, "migrate")
    assert r.returncode == 0, r.stdout + r.stderr
    own = w.settings("owner", role=T.OWNER)
    r = w.cli(own, "secure-audit", "--runtime-role", T.RUNTIME, "--owner-role", T.OWNER)
    assert r.returncode == 0, r.stdout + r.stderr
    return w


@pytest.fixture
def served(cluster):
    """Presents the server certificate a case names, and puts the right one back."""
    def use(which):
        cluster.serve(which)
    yield use
    cluster.serve("good")


def _refused_by(kind, out):
    if kind == "settings":
        assert "R99" in out, out[-600:]
    else:
        assert any(w in out for w in LINK_WORDS), out[-600:]


# ------------------------------------------------------------------------------------------------------------------
# The client's checks, on the connection the product itself makes
def test_the_cluster_listens_on_loopback_only_and_takes_tls_alone(cluster):
    import socket
    with socket.create_connection(("127.0.0.1", cluster.port), timeout=5) as s:
        s.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")           # SSLRequest
        assert s.recv(1) == b"S"
    out = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True).stdout
    mine = [ln for ln in out.splitlines() if ":%d " % cluster.port in ln + " "]
    assert mine and all("127.0.0.1:%d" % cluster.port in ln for ln in mine)


def test_the_right_authority_and_name_connect_and_the_session_is_encrypted(cluster):
    from oap import db
    con = db.connect(cluster.params())
    try:
        assert con.run("SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()")[0][0] is True
    finally:
        con.close()


def test_a_wrong_authority_is_refused(cluster):
    from oap import db
    with pytest.raises(Exception, match="CERTIFICATE_VERIFY_FAILED|issuer"):
        db.connect(cluster.params(ca=cluster.other_ca))


def test_no_authority_named_is_refused(cluster):
    from oap import db
    with pytest.raises(Exception, match="CERTIFICATE_VERIFY_FAILED|issuer"):
        db.connect(cluster.params(ca=""))


def test_a_wrong_server_name_is_refused(cluster, served):
    from oap import db
    served("wrong_name")
    with pytest.raises(Exception, match="mismatch"):
        db.connect(cluster.params())


@pytest.mark.parametrize("mode", ["disable", None, "require", "verify-ca"])
def test_the_modes_that_do_not_check_both_are_refused_before_any_connection(cluster, mode):
    before = _count(cluster)
    with pytest.raises(ValueError, match="R99"):
        cluster.params(mode=mode)
    assert _count(cluster) == before


def _count(cluster):
    try:
        with open(os.path.join(cluster.root, "server.log"), errors="replace") as fh:
            return len(re.findall(r"connection authorized", fh.read()))
    except OSError:
        return 0


def test_the_server_itself_refuses_a_link_without_encryption(cluster):
    """A client that asked for no encryption is turned away by the server too (the server side is Dev/Ops's, R99 (3); here
    it makes the refusal two-sided). Run with psql, which obeys sslmode=disable exactly."""
    env = {"PATH": BIN + ":/usr/bin:/bin", "PGSSLMODE": "disable", "PGPASSWORD": cluster.pw[T.RUNTIME]}
    r = subprocess.run(["psql", "-h", "127.0.0.1", "-p", str(cluster.port), "-U", T.RUNTIME, "-d", T.DATABASE, "-Atc", "select 1"],
                       env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode != 0 and "no encryption" in r.stderr, r.stderr


# ------------------------------------------------------------------------------------------------------------------
# Each part, as its own process, from its own settings file
def test_the_commands_work_with_the_right_settings(world):
    good = world.settings("good")
    before = world.sessions()
    st = world.cli(good, "status")
    assert st.returncode == 0, st.stdout + st.stderr
    chk = world.cli(good, "audit-protection-check")
    assert chk.returncode == 0, chk.stdout + chk.stderr
    assert json.loads(chk.stdout)["protected"] is True
    assert world.sessions() > before


@pytest.mark.parametrize("name,case,kind", BAD, ids=BAD_IDS)
@pytest.mark.parametrize("command", [("status",), ("audit-protection-check",)], ids=["status", "audit-protection-check"])
def test_a_command_refuses_each_bad_case(world, served, name, case, kind, command):
    case = dict(case)
    if case.pop("serve", None):
        served("wrong_name")
    s = world.settings("bad", **case)
    before = world.sessions()
    r = world.cli(s, *command)
    assert r.returncode != 0, r.stdout + r.stderr
    _refused_by(kind, r.stdout + r.stderr)
    assert world.sessions() == before            # the server never let a session in


def test_the_worker_starts_with_the_right_settings(world):
    good = world.settings("good")
    before = world.sessions()
    r = world.cli(good, "worker", "--once")
    assert r.returncode == 0, r.stdout + r.stderr
    assert world.sessions() > before


@pytest.mark.parametrize("name,case,kind", BAD, ids=BAD_IDS)
def test_the_worker_refuses_each_bad_case(world, served, name, case, kind):
    case = dict(case)
    if case.pop("serve", None):
        served("wrong_name")
    s = world.settings("bad", **case)
    before = world.sessions()
    r = world.cli(s, "worker", "--once")
    assert r.returncode != 0, r.stdout + r.stderr
    _refused_by(kind, r.stdout + r.stderr)
    assert world.sessions() == before


def test_the_backup_command_works_with_the_right_settings_and_its_dump_is_made_over_tls(world):
    good = world.settings("good")
    r = world.cli(good, "platform-step", "backup:r99-good", "--dir", world.shared, "--keep", world.keep, timeout=180)
    assert r.returncode == 0, r.stdout + r.stderr
    dump = os.path.join(world.keep, "dumps", "r99-good")
    assert os.path.getsize(dump) > 0
    rec = json.load(open(os.path.join(world.keep, "digests", "r99-good.json")))
    assert rec["size"] == os.path.getsize(dump)


@pytest.mark.parametrize("name,case,kind", BAD, ids=BAD_IDS)
def test_the_backup_command_refuses_each_bad_case(world, served, name, case, kind):
    case = dict(case)
    if case.pop("serve", None):
        served("wrong_name")
    s = world.settings("bad", **case)
    before = world.sessions()
    r = world.cli(s, "platform-step", "backup:r99-bad", "--dir", world.shared, "--keep", world.keep, timeout=180)
    assert r.returncode != 0, r.stdout + r.stderr
    _refused_by(kind, r.stdout + r.stderr)
    assert world.sessions() == before
    assert not os.path.exists(os.path.join(world.keep, "dumps", "r99-bad"))
    assert not os.path.exists(os.path.join(world.keep, "digests", "r99-bad.json"))


def _dump_tool(cluster, **kw):
    """pg_dump as the backup runs it: the arguments and environment the product's own link gives it."""
    from oap import db
    reach, env = db.pg_tool(cluster.params(**kw))
    env = dict(env, PATH=BIN + ":" + env.get("PATH", ""))
    return subprocess.run(["pg_dump", "--schema-only", "--schema=oap", "--dbname=" + T.DATABASE] + reach, env=env,
                          capture_output=True, text=True)


def test_the_backups_dump_tool_connects_with_the_right_authority_and_name(cluster):
    r = _dump_tool(cluster)
    assert r.returncode == 0, r.stderr


def test_the_backups_dump_tool_refuses_a_wrong_authority(cluster):
    r = _dump_tool(cluster, ca=cluster.other_ca)
    assert r.returncode != 0 and "certificate verify failed" in r.stderr


def test_the_backups_dump_tool_refuses_a_wrong_server_name(cluster, served):
    served("wrong_name")
    r = _dump_tool(cluster)
    assert r.returncode != 0 and ("does not match" in r.stderr or "certificate" in r.stderr), r.stderr


# ------------------------------------------------------------------------------------------------------------------
# The API's start
def _start_api(world, settings):
    port = T.free_port()
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "oap.main:app", "--host", "127.0.0.1", "--port", str(port),
                          "--log-level", "warning"], cwd=ROOT, env=world.env(settings), stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, start_new_session=True)
    return p, port


def _stop_api(p):
    if p.poll() is None:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            p.wait(timeout=15)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
    out = p.stdout.read() if p.stdout else ""
    return out


def _ready(p, port, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end and p.poll() is None:
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/readyz" % port, timeout=2) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
        except OSError:
            time.sleep(0.3)
    return None, None


def test_the_api_starts_with_the_right_settings_and_reaches_its_database_over_tls(world):
    p, port = _start_api(world, world.settings("good"))
    before = world.sessions()
    try:
        status, body = _ready(p, port, 60)
        out = ""
    finally:
        out = _stop_api(p)
    assert status is not None, "the API did not start: " + out[-800:]
    assert body["checks"]["database"] == "ok", body
    assert world.sessions() > before


@pytest.mark.parametrize("name,case,kind", BAD, ids=BAD_IDS)
def test_the_api_refuses_to_start_on_each_bad_case(world, served, name, case, kind):
    case = dict(case)
    if case.pop("serve", None):
        served("wrong_name")
    s = world.settings("bad", **case)
    before = world.sessions()
    p, port = _start_api(world, s)
    try:
        status, body = _ready(p, port, 40)
        gone = p.wait(timeout=40) if p.poll() is None and status is None else p.returncode
    finally:
        out = _stop_api(p)
    assert status is None, "the API answered with a database link that must be refused: %s" % body
    assert gone not in (0, None), out[-800:]
    _refused_by(kind, out)
    assert world.sessions() == before


def test_the_platforms_account_reads_the_audit_sequences_for_the_dump_and_cannot_change_them(world):
    """The backup's dump needs SELECT on each audit sequence; the account still may not set one (R103 holds)."""
    from oap import db
    pool = db.Pool(world.c.params(), size=1)
    try:
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT last_value FROM oap.audit_events_id_seq") is not None
        with pytest.raises(Exception, match="permission denied"):
            with pool.tx() as tx:
                tx.run("SELECT setval('oap.audit_events_id_seq', 1)")
    finally:
        pool.close()
