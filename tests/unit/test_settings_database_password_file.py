# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The database connection settings: the local socket with peer authentication, or, under the lablynxone stack, a TCP
host with the password read from a file. A password in the URL is refused either way (2026-11-05: on lablynxone-test the
api and worker refused to start with the stack's TCP database)."""
import pytest

from oap import settings as S


def _settings(url, password_file=""):
    s = S.Settings()
    s.database_url, s.database_password_file = url, password_file
    return s


def test_the_socket_is_peer_only_as_before():
    # the product's own answer, not the test run's redirect to its private cluster (tests/private_cluster_guard.py)
    db_params = getattr(S.Settings.db_params, "unredirected", S.Settings.db_params)
    p = db_params(_settings("postgresql:///lablynx_one"))
    assert p["unix_sock"] == "/var/run/postgresql/.s.PGSQL.5432" and "password" not in p and "host" not in p


def test_a_password_in_the_url_is_refused_even_with_a_password_file(tmp_path):
    f = tmp_path / "pw"
    f.write_text("x" * 64)
    with pytest.raises(ValueError, match="must not carry a password"):
        _settings("postgresql://oap:" + "secret" + "@db:5432/lablynx_one", str(f)).db_params()


def test_a_tcp_host_without_a_password_file_is_refused():
    with pytest.raises(ValueError, match="OAP_DATABASE_PASSWORD_FILE"):
        _settings("postgresql://oap@db:5432/lablynx_one").db_params()


def test_a_tcp_host_with_a_password_file_connects_with_that_password(tmp_path):
    f = tmp_path / "pw"
    f.write_text("a" * 64)          # as lablynx-api writes it: no newline
    p = _settings("postgresql://oap@db:5432/lablynx_one", str(f)).db_params()
    assert p == {"database": "lablynx_one", "user": "oap", "host": "db", "port": 5432, "password": "a" * 64}


def test_a_trailing_newline_in_the_file_is_not_part_of_the_password(tmp_path):
    f = tmp_path / "pw"
    f.write_text("b" * 64 + "\n")
    assert _settings("postgresql://oap@db/lablynx_one", str(f)).db_params()["password"] == "b" * 64


def test_an_unreadable_or_empty_password_file_is_refused(tmp_path):
    with pytest.raises(ValueError, match="cannot be read"):
        _settings("postgresql://oap@db/lablynx_one", str(tmp_path / "missing")).db_params()
    empty = tmp_path / "empty"
    empty.write_text("")
    with pytest.raises(ValueError, match="is empty"):
        _settings("postgresql://oap@db/lablynx_one", str(empty)).db_params()


def test_the_process_environment_overrides_the_settings_file(tmp_path, monkeypatch):
    """How the stack fixes an already provisioned oap.env: its api and worker set the URL and the password file in their
    environment, which win over the file's."""
    env = tmp_path / "oap.env"
    env.write_text("OAP_DATABASE_URL=postgresql://oap:" + "old" + "@db:5432/lablynx_one\nOAP_BASE_URL=https://x-platform.example.test\n")
    pw = tmp_path / "pw"
    pw.write_text("c" * 64)
    monkeypatch.setenv("OAP_DATABASE_URL", "postgresql://oap@db:5432/lablynx_one")
    monkeypatch.setenv("OAP_DATABASE_PASSWORD_FILE", str(pw))
    s = S.load(str(env))
    assert s.db_params()["password"] == "c" * 64 and s.db_params()["host"] == "db"
