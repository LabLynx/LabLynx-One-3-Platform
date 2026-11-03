# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Readiness: /readyz answers 200 when the database is reachable, every migration file is applied
and the file store is writable, and 503 naming the migrations when the newest file is not applied.
Works only on this file's scratch database; the removed history row is put back before the end."""


def test_readyz_is_ready_on_a_fully_migrated_database(client):
    r = client.get("/readyz")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    assert body["checks"]["migrations"].startswith("ok")


def test_readyz_answers_503_when_the_newest_migration_is_not_applied(client, pool):
    with pool.tx() as tx:
        saved = tx.one("SELECT version, name, sha256, duration_ms, applied_at FROM oap.schema_migrations "
                       "ORDER BY version DESC LIMIT 1")
        tx.run("DELETE FROM oap.schema_migrations WHERE version = :v", v=saved["version"])
    try:
        r = client.get("/readyz")
        assert r.status_code == 503, r.text
        body = r.json()
        assert body["ok"] is False
        assert body["checks"]["migrations"].startswith("behind")
        assert body["checks"]["database"] == "ok"
    finally:
        with pool.tx() as tx:
            tx.run("INSERT INTO oap.schema_migrations (version, name, sha256, duration_ms, applied_at) "
                   "VALUES (:v, :n, :s, :ms, :at)", v=saved["version"], n=saved["name"],
                   s=saved["sha256"], ms=saved["duration_ms"], at=saved["applied_at"])
    assert client.get("/readyz").status_code == 200
