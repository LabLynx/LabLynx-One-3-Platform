# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The test setup refuses the shared PostgreSQL (tests/private_cluster_guard.py): a connection or a PostgreSQL tool
command that would reach /var/run/postgresql or port 5432, or that names no host, fails at once with a clear message."""
import subprocess
import sys

import pytest

import private_cluster_guard as G
from oap import db


@pytest.mark.parametrize("params", [
    {"unix_sock": "/var/run/postgresql/.s.PGSQL.5432", "user": "u", "database": "d"},
    {"unix_sock": "/run/postgresql/.s.PGSQL.5432", "user": "u", "database": "d"},
    {"user": "u", "database": "d"},                                   # no host at all
    {"host": "/var/run/postgresql", "user": "u", "database": "d"},
    {"host": "127.0.0.1", "user": "u", "database": "d"},              # the shared cluster's own port
])
def test_a_connection_to_the_shared_cluster_or_with_no_host_fails_at_once(params):
    with pytest.raises(G.SharedPostgresRefused, match="shared PostgreSQL|no host") as e:
        db.connect(params)                                            # refused before anything is sent
    assert "OAP_TEST_PG_SOCKET_DIR" in str(e.value)


def test_a_private_cluster_passes_the_connection_check():
    G.check_connection({"unix_sock": "/home/x/private/sock/.s.PGSQL.5432", "user": "u"})
    G.check_connection({"host": "127.0.0.1", "port": 54871, "user": "u"})


@pytest.mark.parametrize("argv", [
    ["pg_dump", "--host=/var/run/postgresql", "--schema-only", "d"],
    ["psql", "-h", "/run/postgresql", "d"],
    ["pg_restore", "d"],                                              # no host: the default is the shared socket
])
def test_a_postgresql_tool_aimed_at_the_shared_cluster_or_with_no_host_fails_at_once(argv, monkeypatch):
    monkeypatch.delenv("PGHOST", raising=False)
    with pytest.raises(G.SharedPostgresRefused):
        subprocess.run(argv, capture_output=True)
    with pytest.raises(G.SharedPostgresRefused):
        subprocess.Popen(argv, stdout=subprocess.PIPE)


def test_a_tool_aimed_at_a_private_cluster_is_not_refused():
    G.check_tool(["pg_dump", "--host=/home/x/private/sock", "d"])
    G.check_tool(["echo", "no host"])
    G.check_tool(["psql", "d"], {"PGHOST": "/home/x/private/sock"})


def test_a_run_with_no_private_cluster_named_stops_at_the_first_connection():
    """The whole path, in a fresh process: the test setup loaded with no private cluster named fails with the message."""
    import os
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("OAP_", "PG"))}
    env["PYTHONPATH"] = os.pathsep.join([os.path.join(root, "tests"), root])
    code = ("import conftest\n"
            "from oap import db, settings\n"
            "db.connect(settings.load(env_file='/nonexistent').db_params())\n")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, cwd=root, timeout=120)
    assert r.returncode != 0
    assert "SharedPostgresRefused" in r.stderr and "shared PostgreSQL" in r.stderr


def test_naming_the_shared_folder_as_the_private_one_is_refused(monkeypatch):
    monkeypatch.setenv("OAP_TEST_PG_SOCKET_DIR", "/var/run/postgresql")
    with pytest.raises(G.SharedPostgresRefused):
        G.redirect_default_socket()
