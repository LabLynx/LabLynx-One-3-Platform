# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a database server this test makes in a temporary folder; the shared server's socket is refused)
"""The scratch databases of the tests live on a server the test run makes, never on the shared one (release step 5.4).

    python3 tests/unit/test_scratch_pg.py            (or under pytest)

  redirected   a connection the tests would have sent to the shared server's socket reaches the throwaway server, which
               listens on a socket in a temporary folder and on no TCP port
  refused      the shared server's socket, reached directly, is refused by the test safety guard
  cleaned      a scratch database made and dropped leaves no leftover, and the throwaway server's folder is removed when
               the run ends (checked in a child process, which ends)"""
import os
import socket
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.dirname(HERE)
sys.path.insert(0, TESTS)
sys.path.insert(0, os.path.dirname(TESTS))
import safety_guard  # noqa: E402
import scratch_pg  # noqa: E402

try:
    import pg8000.native as pgn
except ImportError:
    pgn = None

SHARED = "/var/run/postgresql/.s.PGSQL.5432"


@unittest.skipIf(pgn is None or not scratch_pg.available(), "needs pg8000 and a PostgreSQL install to make a server from")
class ScratchServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        safety_guard.install()
        scratch_pg.redirect_shared_socket()

    def test_a_connection_to_the_shared_socket_reaches_the_throwaway_server(self):
        # In a process of its own: under pytest the private-cluster guard (tests/private_cluster_guard.py) refuses the
        # shared socket before any redirect, so the redirect is proved where only the safety guard and it are installed.
        code = ("import sys\nsys.path.insert(0, %r)\nimport safety_guard, scratch_pg\nsafety_guard.install()\n"
                "scratch_pg.redirect_shared_socket()\nimport pg8000.native as pgn\n"
                "import os\ncon = pgn.Connection(user='oapowner', database='lablynx_one', unix_sock=os.environ['SHARED_UNDER_TEST'])\n"
                "print(con.run('SHOW unix_socket_directories')[0][0])\nprint(repr(con.run('SHOW listen_addresses')[0][0]))\n"
                "con.close()\n" % TESTS)
        # the socket's name goes in the environment: the guard refuses a command line that names the shared socket
        p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120,
                           env=dict(os.environ, SHARED_UNDER_TEST=SHARED))
        self.assertEqual(p.returncode, 0, p.stderr)
        folder, tcp = p.stdout.strip().splitlines()[-2:]
        self.assertNotIn(folder, ("/var/run/postgresql", "/run/postgresql"))
        self.assertTrue(os.path.realpath(folder).startswith(os.path.realpath(os.environ.get("TMPDIR", "/tmp"))), folder)
        self.assertEqual(tcp, "''", "the throwaway server must listen on no TCP address")

    def test_the_shared_socket_reached_directly_is_refused(self):
        s = socket.socket(socket.AF_UNIX)
        try:
            with self.assertRaises(safety_guard.GuardRefusal):
                s.connect(SHARED)
        finally:
            s.close()

    def test_the_server_and_its_folder_are_gone_when_the_run_ends(self):
        code = ("import sys, os\nsys.path.insert(0, %r)\nimport safety_guard, scratch_pg\nsafety_guard.install()\n"
                "print(scratch_pg.ensure())\n" % TESTS)
        p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120,
                           env={k: v for k, v in os.environ.items() if k != scratch_pg.SOCK_VAR})
        self.assertEqual(p.returncode, 0, p.stderr)
        sock = p.stdout.strip().splitlines()[-1]
        self.assertFalse(os.path.exists(sock), "the throwaway server's folder is still there: " + sock)


if __name__ == "__main__":
    unittest.main()
