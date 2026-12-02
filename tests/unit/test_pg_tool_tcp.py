# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""pg_dump and pg_restore reach the database the Platform's own connections reach, over the local socket as before and
over TCP as the lablynxone stack's database is reached (a comparison over TCP once raised KeyError 'unix_sock' on
the stack's db:5432)."""
import subprocess

import pytest

from oap import db
from oap import platform_step as step
from oap import settings as S
from oap.db import scratch

SOCKET = {"database": "lablynx_one", "user": "oapowner", "unix_sock": "/var/run/postgresql/.s.PGSQL.5432"}
TCP = {"database": "lablynx_one", "user": "oap", "host": "db", "port": 5432, "password": "p" * 64}


def test_over_the_socket_the_tools_get_its_folder_and_no_password(monkeypatch):
    monkeypatch.setenv("PGPASSWORD", "left-over")
    args, env = db.pg_tool(SOCKET)
    assert args == ["--host=/var/run/postgresql", "--port=5432", "--username=oapowner"]
    assert "PGPASSWORD" not in env, "a password from the caller's environment reached a peer-only connection"


def test_over_tcp_the_tools_get_host_port_and_the_password_only_in_their_environment():
    args, env = db.pg_tool(TCP)
    assert args == ["--host=db", "--port=5432", "--username=oap"]
    assert env["PGPASSWORD"] == "p" * 64
    assert not any("p" * 64 in a for a in args), "the password is on the command line"


def test_the_settings_tcp_params_are_what_pg_tool_takes(tmp_path):
    f = tmp_path / "pw"
    f.write_text("q" * 64)
    s = S.Settings()
    s.database_url, s.database_password_file = "postgresql://oap@db:6543/lablynx_one", str(f)
    args, env = db.pg_tool(s.db_params())
    assert args[:2] == ["--host=db", "--port=6543"] and env["PGPASSWORD"] == "q" * 64


def test_settings_naming_neither_are_refused():
    with pytest.raises(ValueError, match="neither a socket nor a host"):
        db.pg_tool({"database": "x", "user": "y"})


class Ran:
    def __init__(self, monkeypatch, module):
        self.calls = []
        monkeypatch.setattr(module.subprocess, "run", self)

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0, stdout="CREATE TABLE oap.t (a int);\n", stderr="")


@pytest.mark.parametrize("params,host,password", [(SOCKET, "/var/run/postgresql", None), (TCP, "db", "p" * 64)])
def test_the_schema_dump_fresh_compare_reads_runs_over_either(monkeypatch, params, host, password):
    ran = Ran(monkeypatch, scratch)
    out = scratch.schema_dump(params, "oap_scratch_x")
    argv, kw = ran.calls[0]
    assert argv[0] == "pg_dump" and "--host=" + host in argv and "--dbname=oap_scratch_x" in argv
    assert kw["env"].get("PGPASSWORD") == password
    assert out == "CREATE TABLE oap.t (a int);\n"


@pytest.mark.parametrize("params,host,password", [(SOCKET, "/var/run/postgresql", None), (TCP, "db", "p" * 64)])
def test_the_platform_steps_backup_runs_over_either(monkeypatch, tmp_path, params, host, password):
    keep = tmp_path / "keep"
    keep.mkdir(mode=0o700)

    def run(argv, **kw):
        ran.append((argv, kw))
        open([a for a in argv if a.startswith("--file=")][0][7:], "wb").write(b"dump")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
    ran = []
    monkeypatch.setattr(step.subprocess, "run", run)
    monkeypatch.setattr(step, "hold_audit_checkpoints", lambda p: ran.append(("hold", p)))     # #103 R90 (e)
    record = step.backup(params, str(keep), "before-update")
    assert ran[0] == ("hold", params)                       # checkpoints are held before the dump is made
    ran.pop(0)
    argv, kw = ran[0]
    assert argv[0] == "pg_dump" and "--host=" + host in argv and kw["env"].get("PGPASSWORD") == password
    assert record["size"] == 4
