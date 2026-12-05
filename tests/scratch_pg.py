# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (it makes and removes its own PostgreSQL server in a temporary folder, reachable only by its own socket)
"""A database server made by the test run itself (release step 5.4).

The tests make a scratch database (oap_scratch_*) with CREATE DATABASE. Until now that went to whatever server the
default socket (/var/run/postgresql) reached: the machine's own, shared server. With the test safety guard on, that
socket is refused. This module starts a throwaway PostgreSQL server in a temporary folder, listening on a Unix socket
there and nowhere else (no TCP), and redirects every connection the tests would have made to the shared socket to it.
The server and its folder are removed when the run ends.

Nothing here can reach the shared server: the redirect happens in the driver before a socket is opened, and the guard
refuses the shared socket if anything reaches it anyway."""
import atexit
import getpass
import glob
import os
import shutil
import subprocess
import tempfile

SHARED_SOCKET_DIRS = ("/var/run/postgresql", "/run/postgresql")
SOCK_VAR = "LABLYNX_SCRATCH_PG_SOCK"
_server = {}


def _bin(name):
    for folder in sorted(glob.glob("/usr/lib/postgresql/*/bin"), reverse=True):
        if os.path.exists(os.path.join(folder, name)):
            return os.path.join(folder, name)
    return shutil.which(name)


def available():
    return bool(_bin("initdb") and _bin("pg_ctl"))


def ensure():
    """The folder holding the throwaway server's socket, starting the server the first time."""
    if "sock" in _server:
        return _server["sock"]
    if os.environ.get(SOCK_VAR) and os.path.isdir(os.environ[SOCK_VAR]):      # the run's server, made by a parent process
        return os.environ[SOCK_VAR]
    root = tempfile.mkdtemp(prefix="oap-scratch-pg-")
    data, sock = os.path.join(root, "data"), os.path.join(root, "s")
    os.mkdir(sock)
    user = getpass.getuser()
    subprocess.run([_bin("initdb"), "-D", data, "-U", user, "-A", "trust", "-E", "UTF8", "--no-sync"],
                   check=True, capture_output=True)
    options = "-c listen_addresses= -c unix_socket_directories=%s -c fsync=off -c synchronous_commit=off " \
              "-c full_page_writes=off -c port=5432" % sock
    subprocess.run([_bin("pg_ctl"), "-D", data, "-o", options, "-l", os.path.join(root, "log"), "-w", "-t", "60",
                    "start"], check=True, capture_output=True)

    # The tests open their first (administration) connection to the database the shared server calls lablynx_one; here it
    # is an empty database of the throwaway server, which is only a place to connect from.
    subprocess.run([_bin("createdb"), "-h", sock, "-U", user, "lablynx_one"], check=True, capture_output=True)

    def stop():
        subprocess.run([_bin("pg_ctl"), "-D", data, "-m", "immediate", "-w", "stop"], capture_output=True)
        shutil.rmtree(root, ignore_errors=True)
    atexit.register(stop)
    _server.update(sock=sock, root=root, stop=stop)
    os.environ[SOCK_VAR] = sock                    # Python processes the tests start use this server too
    return sock


def redirect_shared_socket():
    """Make every connection the tests would send to the shared server's socket go to the throwaway server."""
    try:
        import pg8000.native as pgn
    except ImportError:
        return False
    if getattr(pgn.Connection, "_lablynx_redirected", False):
        return True
    original = pgn.Connection.__init__

    def init(self, *args, **kwargs):
        path = kwargs.get("unix_sock")
        if path and os.path.dirname(path) in SHARED_SOCKET_DIRS:
            kwargs["unix_sock"] = os.path.join(ensure(), os.path.basename(path))
            kwargs["user"] = getpass.getuser()
        return original(self, *args, **kwargs)
    pgn.Connection.__init__ = init
    pgn.Connection._lablynx_redirected = True
    _redirect_tools()
    return True


PG_TOOLS = {"pg_dump", "pg_restore", "psql", "createdb", "dropdb"}


def _redirect_tools():
    """pg_dump, pg_restore and psql reach a server through libpq, not through Python's sockets, so their arguments are
    rewritten the same way: the shared socket folder and the shared role become the throwaway server's."""
    original = subprocess.Popen.__init__

    def init(self, args, *a, **k):
        if isinstance(args, (list, tuple)) and args and os.path.basename(os.fspath(args[0])) in PG_TOOLS and any(
                isinstance(w, str) and w.startswith("--host=") and w[7:] in SHARED_SOCKET_DIRS for w in args):
            # only a command aimed at the shared server is rewritten; one aimed at a server a test made (a TCP port,
            # its own socket) keeps its own host and role
            args = list(args)
            for i, word in enumerate(args):
                if isinstance(word, str) and word.startswith("--host=") and word[7:] in SHARED_SOCKET_DIRS:
                    args[i] = "--host=" + ensure()
                elif isinstance(word, str) and word.startswith("--username="):
                    args[i] = "--username=" + getpass.getuser()
        return original(self, args, *a, **k)
    subprocess.Popen.__init__ = init
