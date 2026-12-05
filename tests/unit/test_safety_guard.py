# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Tests for the test safety guard (safety_guard.py, release step 5.4). They BITE: each plants the forbidden thing and
proves the guard refuses it before anything is sent, opened or run.

The real network call, socket connect and file open are swapped for a spy that fails the test if it is ever reached, so
a guard that stopped working would fail here without touching anything.

    python3 tests/unit/test_safety_guard.py            (or under pytest)"""
import os
import socket
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import safety_guard as G  # noqa: E402


class Reached(AssertionError):
    pass


class GuardTest(unittest.TestCase):
    def setUp(self):
        G.install(child_processes=False)
        self.saved_env = os.environ.get(G.APPROVAL_VAR)
        self.saved_log = os.environ.pop(G.LOG_VAR, None)      # the planted cases below are not this run's own records
        os.environ.pop(G.APPROVAL_VAR, None)
        self.saved_orig = dict(G._ORIG)
        self.reached = []

        def spy(name):
            def go(*a, **k):
                self.reached.append((name, a[1:2] if name.endswith("connect") else a[:1]))
                raise Reached("the guard let %s through" % name)
            return go
        for name in ("connect", "connect_ex"):
            G._ORIG[name] = spy(name)
        G._ORIG["sendto"] = spy("sendto")

        def file_spy(name):                                   # real for ordinary paths; a trip-wire for key folders
            real = self.saved_orig[name]

            def go(path, *a, **k):
                if not isinstance(path, int) and not getattr(G._busy, "on", False) and G._KEY_RE.match(os.path.abspath(os.fspath(path))):
                    self.reached.append((name, path))
                    raise Reached("the guard let a read of %s through" % path)
                return real(path, *a, **k)
            return go
        for name in ("open", "os.open", "listdir", "scandir", "stat", "lstat"):
            G._ORIG[name] = file_spy(name)
        G._ORIG["sqlite3.connect"] = spy("sqlite3.connect")
        G._ORIG["Popen.__init__"] = spy("Popen")
        before = (len(G.REFUSED), len(G.SKIPPED), len(G.LIVE_RUNS))
        self.before = before

    def tearDown(self):
        G._ORIG.clear()
        G._ORIG.update(self.saved_orig)
        if self.saved_env is None:
            os.environ.pop(G.APPROVAL_VAR, None)
        else:
            os.environ[G.APPROVAL_VAR] = self.saved_env
        G._live_depth = 0
        if self.saved_log is not None:
            os.environ[G.LOG_VAR] = self.saved_log

    # -- an outbound connect is refused ---------------------------------------------------------------------------

    def test_outbound_connect_is_refused(self):
        for address in (("93.184.216.34", 443), ("10.0.0.5", 80), ("192.0.2.1", 25), ("db.example.com", 5432)):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            with self.assertRaises(G.GuardRefusal, msg=address):
                s.connect(address)
            s.close()
        self.assertEqual(self.reached, [], "an outbound connect reached the real connect")
        self.assertGreaterEqual(len(G.REFUSED) - self.before[0], 4)

    def test_outbound_connect_ex_create_connection_and_udp_are_refused(self):
        s = socket.socket()
        with self.assertRaises(G.GuardRefusal):
            s.connect_ex(("8.8.8.8", 53))
        s.close()
        with self.assertRaises(G.GuardRefusal):
            socket.create_connection(("203.0.113.9", 443), timeout=1)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with self.assertRaises(G.GuardRefusal):
            u.sendto(b"x", ("198.51.100.7", 53))
        u.close()
        self.assertEqual(self.reached, [])

    def test_a_datagram_connect_sends_nothing_but_a_send_to_it_is_refused(self):
        G._ORIG["connect"] = self.saved_orig["connect"]       # a real UDP connect: it sends nothing
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            try:
                u.connect(("203.0.113.9", 9))                 # only asks the kernel for a route: nothing is sent
            except OSError as ex:
                if isinstance(ex, G.GuardRefusal):
                    raise
                self.skipTest("this machine has no route to ask about")
            with self.assertRaises(G.GuardRefusal):
                u.send(b"x")                                    # this WOULD send: refused (the spy never connected)
        finally:
            u.close()

    def test_a_name_is_refused_before_it_is_looked_up(self):
        with self.assertRaises(G.GuardRefusal):
            socket.getaddrinfo("www.example.com", 443)

    def test_a_refusal_is_an_oserror_so_offline_handling_runs(self):
        self.assertTrue(issubclass(G.GuardRefusal, OSError))

    def test_loopback_to_a_server_the_test_started_is_allowed(self):
        G._ORIG.update(self.saved_orig)                      # a real connect this time: to a real local server
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=2)
            c.close()
        finally:
            server.close()

    def test_loopback_to_a_listener_this_run_does_not_own_is_refused(self):
        # A listener held by a process outside this run's tree: it is the PARENT of the run's root, or init.
        # Planted by faking the ownership answer, because a real foreign listener is exactly what must not be touched.
        real_owns = G._owns_listener
        G._owns_listener = lambda port: False
        try:
            s = socket.socket()
            with self.assertRaises(G.GuardRefusal):
                s.connect(("127.0.0.1", 8080))
            s.close()
        finally:
            G._owns_listener = real_owns
        self.assertEqual(self.reached, [])

    # -- a shared database is refused -----------------------------------------------------------------------------

    def test_planted_shared_database_connect_is_refused(self):
        for address, family in ((("/var/run/postgresql/.s.PGSQL.5432"), socket.AF_UNIX),
                                (("/run/postgresql/.s.PGSQL.5432"), socket.AF_UNIX),
                                (("10.1.2.3", 5432), socket.AF_INET),
                                (("db.internal", 5432), socket.AF_INET)):
            s = socket.socket(family, socket.SOCK_STREAM)
            with self.assertRaises(G.GuardRefusal, msg=address):
                s.connect(address)
            s.close()
        self.assertEqual(self.reached, [], "a shared-database connect reached the real connect")

    def test_a_database_socket_in_a_temporary_folder_is_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, ".s.PGSQL.5432")
            s = socket.socket(socket.AF_UNIX)
            with self.assertRaises(Reached):                 # passed the guard, stopped at the spy
                s.connect(path)
            s.close()

    def test_a_sqlite_file_outside_a_temporary_folder_is_refused(self):
        import sqlite3
        with self.assertRaises(G.GuardRefusal):
            sqlite3.connect("/var/lib/shared-app.db")
        home = os.path.expanduser("~")
        if G._under(os.path.realpath(home), G._temp_roots()):     # a run whose home is itself a scratch folder
            home = "/home/oap-test-not-a-scratch-folder"
        with self.assertRaises(G.GuardRefusal):
            sqlite3.connect(os.path.join(home, "real.db"))
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(Reached):
                sqlite3.connect(os.path.join(d, "mine.db"))

    # -- real key folders are refused -----------------------------------------------------------------------------

    def test_real_key_folders_cannot_be_read(self):
        ssh = os.path.join(os.path.expanduser("~"), ".ssh", "id_ed25519")
        for path in ("/etc/lablynx/eln-ai.env", "/etc/lablynxone/keys/sealing.key", "/opt/lablynx/runtime/eln-ai/push.json", ssh):
            with self.assertRaises(G.GuardRefusal, msg=path):
                open(path)
            with self.assertRaises(G.GuardRefusal, msg=path):
                os.stat(path)
        with self.assertRaises(G.GuardRefusal):
            os.listdir("/opt/lablynx/runtime")
        self.assertEqual(self.reached, [], "a read of a key folder reached the real file system")
        with self.assertRaises(G.GuardRefusal):
            os.open("/etc/lablynx/x", os.O_RDONLY)
        # a symlink in a scratch folder that points into a key folder is followed to its target and refused
        with tempfile.TemporaryDirectory() as d:
            link = os.path.join(d, "innocent")
            os.symlink("/etc/lablynx", link)
            with self.assertRaises(G.GuardRefusal):
                open(os.path.join(link, "eln-ai.env"))

    def test_ordinary_files_are_still_readable(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.txt")
            with open(p, "w") as fh:
                fh.write("ok")
            with open(p) as fh:
                self.assertEqual(fh.read(), "ok")
        with open(__file__) as fh:
            self.assertTrue(fh.read())

    # -- programs that reach outward -----------------------------------------------------------------------------

    def test_programs_that_reach_outward_are_refused(self):
        import subprocess
        for argv in (["docker", "ps"], ["gh", "issue", "list"], ["ssh", "host", "true"], ["curl", "http://x"],
                     ["git", "push", "origin", "main"], ["git", "-C", "/tmp", "fetch"], ["git", "ls-remote", "origin"],
                     ["git", "clone", "https://github.com/x/y.git", "/tmp/y"], ["/usr/bin/docker", "build", "."]):
            with self.assertRaises(G.GuardRefusal, msg=argv):
                subprocess.run(argv)
        self.assertEqual(self.reached, [])

    def test_local_git_and_other_programs_are_not_refused(self):
        import subprocess
        for argv in (["git", "--version"], ["git", "clone", "/tmp/local-repo", "/tmp/copy"], ["echo", "hi"]):
            with self.assertRaises(Reached, msg=argv):       # passed the guard, stopped at the spy
                subprocess.run(argv)

    # -- live tests: skipped without permission, allowed with it ------------------------------------------------

    def test_live_test_without_permission_is_skipped_and_listed(self):
        ran = []

        @G.live_system("the demo site's API")
        def reaches_the_site():
            ran.append(1)
            s = socket.socket()
            s.connect(("203.0.113.50", 443))

        with self.assertRaises(unittest.SkipTest) as cm:
            reaches_the_site()
        self.assertEqual(ran, [], "a live test ran without permission")
        self.assertIn("needs permission", str(cm.exception))
        self.assertTrue(any("the demo site's API" in r for r in G.SKIPPED), "the skip was not listed")
        self.assertEqual(self.reached, [])

    def test_a_malformed_permission_is_no_permission(self):
        @G.live_system("a live thing")
        def t():
            return "ran"
        for bad in ("", "  ", "x", "id with spaces", "../../etc", "a" * 80, ";rm"):
            os.environ[G.APPROVAL_VAR] = bad
            with self.assertRaises(unittest.SkipTest, msg=repr(bad)):
                t()

    def test_live_test_with_permission_is_allowed_and_recorded(self):
        os.environ[G.APPROVAL_VAR] = "home-q542"

        @G.live_system("the demo site's API")
        def reaches_the_site():
            s = socket.socket()
            try:
                s.connect(("203.0.113.50", 443))
            finally:
                s.close()

        with self.assertRaises(Reached):                      # the guard stood aside: the spy was reached
            reaches_the_site()
        self.assertEqual(len(self.reached), 1)
        self.assertTrue(any("home-q542" in r for r in G.LIVE_RUNS), "the permitted run was not recorded")
        # and the lift ended with the test: the same connect, outside the live test, is refused again
        s = socket.socket()
        with self.assertRaises(G.GuardRefusal):
            s.connect(("203.0.113.50", 443))
        s.close()

    def test_a_permission_alone_does_not_lift_the_guard_for_an_unmarked_test(self):
        os.environ[G.APPROVAL_VAR] = "home-q542"
        s = socket.socket()
        with self.assertRaises(G.GuardRefusal):
            s.connect(("203.0.113.50", 443))
        s.close()
        self.assertEqual(self.reached, [])

    def test_a_marked_class_skips_each_test_without_permission(self):
        @G.live_system("the shared database")
        class Marked(unittest.TestCase):
            def test_one(self):
                raise AssertionError("ran")

            def test_two(self):
                raise AssertionError("ran")
        result = unittest.TestResult()
        unittest.defaultTestLoader.loadTestsFromTestCase(Marked).run(result)
        self.assertEqual((result.testsRun, len(result.skipped), len(result.failures), len(result.errors)), (2, 2, 0, 0))

    def test_a_marked_script_file_ends_as_skipped_exit_77(self):
        import subprocess
        env = {k: v for k, v in os.environ.items() if k != G.APPROVAL_VAR}
        env["PYTHONPATH"] = os.path.dirname(os.path.abspath(G.__file__))
        code = "import safety_guard as G\nG.require_live('the live site', '__main__')\nprint('RAN')\n"
        G._ORIG["Popen.__init__"] = self.saved_orig["Popen.__init__"]
        p = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 77, p.stderr)
        self.assertIn("SKIPPED needs permission", p.stdout)
        self.assertNotIn("RAN", p.stdout)
        env[G.APPROVAL_VAR] = "home-q542"
        p = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("RAN", p.stdout)

    def test_child_python_processes_are_guarded_too(self):
        import shutil
        import subprocess
        G._ORIG["Popen.__init__"] = self.saved_orig["Popen.__init__"]
        site = G._make_child_site()                        # what install() puts on a child's PYTHONPATH
        try:
            env = dict(os.environ, PYTHONPATH=site)
            env.pop(G.LOG_VAR, None)
            code = ("import socket\ntry:\n    socket.socket().connect(('203.0.113.50', 443))\n"
                    "except OSError as e:\n    print(type(e).__name__)\n")
            p = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(p.stdout.strip(), "GuardRefusal", p.stdout + p.stderr)
        finally:
            shutil.rmtree(site, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
