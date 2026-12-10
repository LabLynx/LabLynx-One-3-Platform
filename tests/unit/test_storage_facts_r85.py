# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R85 / A90 (5.19, D.4801): GET /api/v2/oap/storage-facts answers the Platform's own storage facts to a site
administrator only, from a read-only transaction, never a stored value, and writes nothing.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import pytest

from oap import storage_facts as SF
from oap.auth import principal as P

URL = "/api/v2/oap/storage-facts"
AUDIT_TRIGGERS = {"audit_events": ["audit_events_chain", "audit_events_no_truncate", "audit_events_no_update"],
                  "audit_checkpoints": ["audit_checkpoints_no_truncate", "audit_checkpoints_no_update"]}


def _rowcounts(pool):
    """Every oap table's exact row count (access recording's own tables left out: a read may be recorded)."""
    with pool.tx() as tx:
        names = [r["t"] for r in tx.all("SELECT table_name AS t FROM information_schema.tables WHERE table_schema = 'oap' "
                                        "AND table_type = 'BASE TABLE' ORDER BY 1")]
        return {n: tx.val('SELECT count(*) FROM oap."%s"' % n) for n in names
                if not n.startswith(("audit_", "access_"))}


def test_a_site_administrators_site_key_reads_every_fact(client, world, pool):
    r = client.get(URL, headers=world.h("sys_site"))
    assert r.status_code == 200, r.text
    f = r.json()
    with pool.tx() as tx:
        tables = tx.val("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'oap' AND table_type = 'BASE TABLE'")
    assert f["schema"] == {"name": "oap", "exists": True, "base_tables": tables}
    assert f["password_columns"] == [] and f["ip_columns"] == []
    assert all(s["sealed"] is True and s["plain_value_stored"] is False for s in f["sealed_settings"])
    for table, names in AUDIT_TRIGGERS.items():
        assert set(names) <= set(f["triggers"][table]), (table, f["triggers"][table])
    assert f["queued_per_dedupe_key"] in (0, 1)
    assert f["identifiers_per_provider"] == 0
    assert "host_key_stored" in f and "latest_application_session" in f
    assert "record_uuid" not in f


def test_an_experiments_uuid_is_version_7_and_a_missing_one_is_404(client, world):
    made = client.post("/api/v2/experiments", json={"title": "R85 uuid"}, headers=world.h("alice"))
    assert made.status_code == 201, made.text
    eid = int(made.headers["location"].rstrip("/").split("/")[-1])
    r = client.get(URL, params={"experiment": eid}, headers=world.h("sys_site"))
    assert r.status_code == 200, r.text
    u = r.json()["record_uuid"]
    assert u["experiment"] == eid and u["version"] == 7 and len(u["uuid"]) == 36
    assert client.get(URL, params={"experiment": 999999}, headers=world.h("sys_site")).status_code == 404


def test_a_planted_password_column_is_named(client, world, pool):
    with pool.tx() as tx:
        tx.run("ALTER TABLE oap.teams ADD COLUMN r85_passcode text")
    try:
        assert "teams.r85_passcode" in client.get(URL, headers=world.h("sys_site")).json()["password_columns"]
    finally:
        with pool.tx() as tx:
            tx.run("ALTER TABLE oap.teams DROP COLUMN r85_passcode")


def test_only_a_site_administrator_may_ask(client, world):
    for who in ("admin", "alice", "alice_ro", "bea", "out", "sys"):     # "sys": a sysadmin's key that is not site scope
        assert client.get(URL, headers=world.h(who)).status_code == 403, who


def test_acting_application_job_grant_and_host_keys_are_refused():
    base = dict(user_id=1, team_id=1, is_sysadmin=True, site_scope=True)
    assert SF.may_ask(P.Principal(**base))
    assert SF.may_ask(P.Principal(user_id=1, team_id=1, is_sysadmin=True, via="session"))
    for extra in ({"acting": True}, {"job": True}, {"limit": {"role": "host"}}, {"limit": {"role": "app", "app": "x"}},
                  {"grant": {"id": 1, "routes": []}}):
        assert not SF.may_ask(P.Principal(**dict(base, **extra))), extra
    assert not SF.may_ask(P.Principal(user_id=1, team_id=1, is_sysadmin=False, site_scope=True))


def test_no_value_hash_or_host_key_is_answered_and_nothing_is_written(client, world, pool, cfg):
    before = _rowcounts(pool)
    text = client.get(URL, headers=world.h("sys_site")).text
    after = _rowcounts(pool)
    with pool.tx() as tx:
        hashes = [r["h"] for r in tx.all("SELECT hash::text AS h FROM oap.api_keys WHERE hash IS NOT NULL")]
        values = [r["v"] for r in tx.all("SELECT value AS v FROM oap.site_config WHERE value IS NOT NULL AND length(value) > 3")]
    for h in hashes:
        assert h not in text
    for v in values:
        assert ('"%s"' % v) not in text
    if getattr(cfg, "host_key", ""):
        assert cfg.host_key not in text
    assert before == after, {k: (before[k], after.get(k)) for k in before if before[k] != after.get(k)}
