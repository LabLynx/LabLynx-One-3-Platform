# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server
"""Shared app storage (3.0.3, D.5805, specification R11, acceptance A10): the store stays fast when it is full.

R11: with one million app records across 1,000 teams, a team's paged list of one collection, filtered on one declared
field, answers in under 300 ms at the 95th percentile, and a write in under 200 ms, including its audit and index rows.

The scratch store is filled straight from SQL (RECORDS records spread evenly over TEAMS teams, one installed app whose
package declares the collection and its searchable field), analyzed, and then timed through the real API (TestClient:
routes, permission checks, the row filter, the access log entry each read writes, and the audit row each write writes):
LISTS paged, filtered lists by a team member across the teams that person is in, and WRITES new records.

The everyday suite runs it small (20,000 records, 100 teams) so the machinery is always proved. The A10 run is the same
file with the full size and a record of the run:

    OAP_TEST_STORE_RECORDS=1000000 OAP_TEST_STORE_TEAMS=1000 OAP_TEST_STORE_RUN_FILE=/path/run.json \\
        nice -n 19 python3 tests/run_tests.py tests/unit/test_app_storage_load_d5805.py

The record names the server's load before and after (os.getloadavg), its processors and memory, the PostgreSQL version,
the counts, and the 50th, 95th and highest time of each. Scratch database only; never a live one."""
import json
import os
import platform
import random
import time

import pytest

from oap.appstore import store as S

from test_packages_api import approve, uploaded, want

RECORDS = int(os.environ.get("OAP_TEST_STORE_RECORDS", "20000"))
TEAMS = int(os.environ.get("OAP_TEST_STORE_TEAMS", "100"))
RECORD = os.environ.get("OAP_TEST_STORE_RUN_FILE")
LISTS, WRITES = 300, 300
LIST_P95_MS, WRITE_P95_MS = 300.0, 200.0
APP, COLL = "load-notes", "samples"
STATUSES = ("received", "testing", "review", "approved", "rejected", "hold", "retest", "shipped", "archived", "void")


def _ms(samples):
    s = sorted(samples)
    return {"p50": round(s[len(s) // 2], 2), "p95": round(s[int(len(s) * 0.95) - 1], 2), "max": round(s[-1], 2), "n": len(s)}


def _meminfo():
    try:
        with open("/proc/meminfo") as fh:
            return fh.readline().split()[1] + " kB"
    except OSError:
        return None


@pytest.fixture(scope="module")
def full(client, pool, world):
    started = time.time()
    pkg = uploaded(client, world, APP, "1.0.0", (S.permission(COLL, "read"), S.permission(COLL, "write")),
                   extra={"storage": {"collections": {COLL: {"scope": "team", "searchable": ["status"], "write": "member"}}}})
    assert approve(client, world, pkg).status_code == 200
    assert want(client, world, APP, pkg).status_code == 200
    alice = world.users["alice"]
    per_team = RECORDS // TEAMS
    with pool.tx() as tx:
        first = tx.val("SELECT coalesce(max(id), 0) FROM oap.teams")
        tx.run("INSERT INTO oap.teams (name) SELECT 'Load team ' || g FROM generate_series(1, :n) g", n=TEAMS)
        teams = [r["id"] for r in tx.all("SELECT id FROM oap.teams WHERE id > :f ORDER BY id", f=first)]
        assert len(teams) == TEAMS
        # alice is a member of fifty of them (every TEAMS/50th), as a person in many teams would be
        mine = teams[::max(1, TEAMS // 50)][:50]
        for t in mine:
            tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, false)", u=alice, t=t)
        tx.run("INSERT INTO oap.app_records (app, collection, scope, team_id, key, content, created_by, updated_by) "
               "SELECT :a, :c, 'team', t.id, 'K-' || g, jsonb_build_object('name', 'Sample ' || g, 'n', g, "
               "'status', (CAST(:st AS text[]))[1 + (g % 10)], 'note', repeat('x', 40 + g % 60)), :u, :u "
               "FROM unnest(CAST(:teams AS int[])) AS t(id) CROSS JOIN generate_series(1, :per) g",
               a=APP, c=COLL, st=list(STATUSES), u=alice, teams=teams, per=per_team)
    with pool.tx() as tx:
        tx.run("ANALYZE oap.app_records")
        total = tx.val("SELECT count(*) FROM oap.app_records WHERE app = :a", a=APP)
        n_teams = tx.val("SELECT count(DISTINCT team_id) FROM oap.app_records WHERE app = :a", a=APP)
    return {"teams": teams, "mine": mine, "total": total, "n_teams": n_teams, "fill_seconds": round(time.time() - started, 1)}


def test_a10_a_full_store_answers_lists_and_writes_in_time(client, pool, world, full):
    assert full["total"] == RECORDS and full["n_teams"] == TEAMS
    load_before = os.getloadavg()
    h = world.h("alice")
    rnd = random.Random(11)
    base = "/api/v2/apps/%s/collections/%s/records" % (APP, COLL)
    for t in full["mine"][:5]:                                   # warm the pool and the plans, not counted
        client.get(base, params={"team": t, "field.status": "review"}, headers=h)
    lists, sizes = [], []
    for _ in range(LISTS):
        t = rnd.choice(full["mine"])
        q = {"team": t, "field.status": rnd.choice(STATUSES), "limit": 20, "offset": rnd.choice((0, 20, 40, 60)),
             "sort": rnd.choice(("id", "-updated_at"))}
        t0 = time.perf_counter()
        r = client.get(base, params=q, headers=h)
        lists.append((time.perf_counter() - t0) * 1000)
        assert r.status_code == 200, r.text
        body = r.json()
        assert all(x["team"] == t and x["content"]["status"] == q["field.status"] for x in body["records"])
        sizes.append(body["total"])
    writes = []
    for i in range(WRITES):
        t = rnd.choice(full["mine"])
        t0 = time.perf_counter()
        r = client.post(base, params={"team": t}, json={"content": {"name": "New %d" % i, "status": "received", "n": i}}, headers=h)
        writes.append((time.perf_counter() - t0) * 1000)
        assert r.status_code == 201, r.text
    load_after = os.getloadavg()
    with pool.tx(readonly=True) as tx:
        audits = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'app_record.create' AND detail->>'app' = :a", a=APP)
        pg = tx.val("SHOW server_version")
    assert audits == WRITES                                      # each write left its audit row
    result = {"what": "D.5805 R11 / A10 load run, scratch database (tests/unit/test_app_storage_load_d5805.py)",
              "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "records": full["total"], "teams": full["n_teams"],
              "records_per_team": RECORDS // TEAMS, "fill_seconds": full["fill_seconds"],
              "list_ms": _ms(lists), "list_matches_mean": round(sum(sizes) / len(sizes), 1), "write_ms": _ms(writes),
              "limits_ms": {"list_p95": LIST_P95_MS, "write_p95": WRITE_P95_MS},
              "server": {"load_before": [round(x, 2) for x in load_before], "load_after": [round(x, 2) for x in load_after],
                         "cpus": os.cpu_count(), "memory": _meminfo(), "host": platform.node(), "postgresql": pg,
                         "niceness": os.nice(0)}}
    result["passed"] = result["list_ms"]["p95"] < LIST_P95_MS and result["write_ms"]["p95"] < WRITE_P95_MS
    print(json.dumps(result, indent=1))
    if RECORD:
        with open(RECORD, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=1)
    assert result["list_ms"]["p95"] < LIST_P95_MS, result
    assert result["write_ms"]["p95"] < WRITE_P95_MS, result
