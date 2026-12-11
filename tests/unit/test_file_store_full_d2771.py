# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server (no network)
"""D.2771 (DR-16): a write refused because the file store is full says so, instead of a bare "Something went wrong".

With the file store's writes failing ENOSPC, an upload and a signature answered 500 "Something went wrong on the
server." Nothing was half saved, but nobody could tell why. Now any request whose failure comes from a full disk (ENOSPC,
or EDQUOT for a quota) answers 507 "The server's file store is full. Nothing was saved.", readiness says the file store
is full, and a queued job that fails the same way records that sentence. Any other failure answers as before."""
import errno
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FULL = "The server's file store is full. Nothing was saved."


@pytest.fixture(scope="module")
def client(cfg):
    from fastapi.testclient import TestClient
    from oap.main import create_app
    app = create_app(cfg)

    @app.get("/d2771/full")
    def _full():
        raise OSError(errno.ENOSPC, "No space left on device")

    @app.get("/d2771/quota")
    def _quota():
        raise OSError(errno.EDQUOT, "Disk quota exceeded")

    @app.get("/d2771/wrapped")
    def _wrapped():
        try:
            raise OSError(errno.ENOSPC, "No space left on device")
        except OSError as e:
            raise RuntimeError("the upload could not be kept") from e

    @app.get("/d2771/other")
    def _other():
        raise OSError(errno.EACCES, "Permission denied")

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def test_a_full_file_store_answers_507_with_its_own_sentence(client):
    for path in ("/d2771/full", "/d2771/quota", "/d2771/wrapped"):
        r = client.get(path)
        assert r.status_code == 507, (path, r.status_code, r.text)
        body = r.json()
        assert body["message"] == FULL and body["code"] == 507, body
        assert "request id" in body["description"]


def test_any_other_failure_still_answers_500(client):
    r = client.get("/d2771/other")
    assert r.status_code == 500 and r.json()["message"] == "Something went wrong on the server."


def test_readiness_says_the_file_store_is_full(client, monkeypatch):
    import oap.main as M

    def no_space(*_a, **_k):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(M.os, "makedirs", no_space)
    r = client.get("/readyz")
    assert r.status_code == 503
    assert r.json()["checks"]["file_store"].startswith("full"), r.json()["checks"]


def test_a_job_that_fails_for_space_records_the_sentence():
    from oap.worker import jobs
    try:
        raise OSError(errno.ENOSPC, "No space left on device")
    except OSError as e:
        text = jobs.error_text(e)
    assert FULL in text, text
    try:
        raise ValueError("something else")
    except ValueError as e:
        assert FULL not in jobs.error_text(e)
