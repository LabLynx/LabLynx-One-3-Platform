# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (test setup only; it refuses to reach any database and starts nothing)
"""The tests run against a private PostgreSQL cluster, never the shared one.

The shared cluster listens on /var/run/postgresql (or /run/postgresql) and on port 5432. A test, or a tool run under
pytest, that would connect there, or that names no host at all (so the default is the shared socket), fails at once with
a message that says how to point the run at a private cluster:

    OAP_TEST_PG_SOCKET_DIR=<the private cluster's socket folder>   (the tests' own connections go there)

Two places are watched: every connection the database library opens, and every pg_dump, pg_restore, psql or
pg_dumpall command a test starts. Nothing here changes what a test does against a private cluster."""
import os
import subprocess

SHARED_DIRS = ("/var/run/postgresql", "/run/postgresql")
LOCAL_NAMES = ("localhost", "127.0.0.1", "::1")
TOOLS = ("pg_dump", "pg_restore", "psql", "pg_dumpall")
HOW = ("Run the tests with tests/run_tests.py, which starts a private cluster of its own (tests/scratch_pg.py), or point "
       "the run at a private PostgreSQL cluster (socket only, trust authentication, because the tests sign in as roles "
       "they make): start one with its own data folder and socket folder, and set OAP_DATABASE_URL=postgresql:///<database>?host=<its socket folder> and "
       "OAP_TEST_PG_SOCKET_DIR=<its socket folder>. Never use the shared PostgreSQL.")


class SharedPostgresRefused(RuntimeError):
    """A test run tried to reach the shared PostgreSQL, or a database with no host named."""


def _shared_dir(folder):
    f = os.path.normpath(str(folder or "")).rstrip("/")
    return f in SHARED_DIRS


def check_connection(kwargs):
    """Refuse a connection that would reach the shared cluster or names no host. kwargs are the library's own."""
    sock, host, port = kwargs.get("unix_sock"), kwargs.get("host"), kwargs.get("port")
    if sock:
        if _shared_dir(os.path.dirname(str(sock))):
            raise SharedPostgresRefused("This test run would connect to the shared PostgreSQL at %s. %s"
                                        % (os.path.dirname(str(sock)), HOW))
        return
    if not host:
        raise SharedPostgresRefused("This test run would connect to a database with no host set (the default is the "
                                    "shared PostgreSQL). %s" % HOW)
    if _shared_dir(host) or (str(host) in LOCAL_NAMES and int(port or 5432) == 5432):
        raise SharedPostgresRefused("This test run would connect to the shared PostgreSQL at %s:%s. %s"
                                    % (host, port or 5432, HOW))


def check_tool(argv, env=None):
    """Refuse a pg_dump, pg_restore, psql or pg_dumpall command that would reach the shared cluster or names no host."""
    if not argv or not isinstance(argv, (list, tuple)):
        return
    if os.path.basename(str(argv[0])) not in TOOLS:
        return
    args = [str(a) for a in argv[1:]]
    host = None
    for i, a in enumerate(args):
        if a.startswith("--host="):
            host = a[len("--host="):]
        elif a in ("-h", "--host") and i + 1 < len(args):
            host = args[i + 1]
        elif a.startswith("-h") and len(a) > 2 and not a.startswith("--"):
            host = a[2:]
    if host is None:
        host = (env or os.environ).get("PGHOST")
    if not host:
        raise SharedPostgresRefused("This test run would start %s with no host set (the default is the shared "
                                    "PostgreSQL). %s" % (os.path.basename(str(argv[0])), HOW))
    if _shared_dir(host):
        raise SharedPostgresRefused("This test run would start %s against the shared PostgreSQL at %s. %s"
                                    % (os.path.basename(str(argv[0])), host, HOW))


_installed = False


def install():
    """Watch every connection and every PostgreSQL tool command for the rest of the run. Safe to call twice."""
    global _installed
    if _installed:
        return
    _installed = True
    import pg8000.native as pgn
    real_init = pgn.Connection.__init__

    def init(self, *a, **k):
        check_connection(k)
        return real_init(self, *a, **k)
    pgn.Connection.__init__ = init
    real_run, real_popen = subprocess.run, subprocess.Popen.__init__

    def run(*a, **k):
        check_tool(k.get("args") if "args" in k else (a[0] if a else None), k.get("env"))
        return real_run(*a, **k)

    def popen(self, args, *a, **k):
        check_tool(args, k.get("env"))
        return real_popen(self, args, *a, **k)
    subprocess.run = run
    subprocess.Popen.__init__ = popen


def redirect_default_socket():
    """When OAP_TEST_PG_SOCKET_DIR names the private cluster's socket folder, the tests' own settings (which name no
    host) reach that folder's socket. It is refused as itself if it is a shared folder."""
    folder = os.environ.get("OAP_TEST_PG_SOCKET_DIR")
    if not folder:
        return
    if _shared_dir(folder):
        raise SharedPostgresRefused("OAP_TEST_PG_SOCKET_DIR names the shared PostgreSQL's folder. %s" % HOW)
    from oap import settings as s
    real = s.Settings.db_params

    def db_params(self):
        p = real(self)
        if p.get("unix_sock") and _shared_dir(os.path.dirname(p["unix_sock"])):
            p["unix_sock"] = os.path.join(folder, os.path.basename(p["unix_sock"]))
        return p
    db_params.unredirected = real          # a test of the product's own setting reads the product's answer
    s.Settings.db_params = db_params
