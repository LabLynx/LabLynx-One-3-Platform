# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""GET /api/v2/oap/jobs: the background work a site administrator reads (plan 1, "every admin function is in the API").

Written before the route. The shape, as the endpoint catalog states it:

  GET /api/v2/oap/jobs   Site administrator only. 200, {counts, schedules, jobs}:
                         counts     {queued, running, done, failed, dead}: every job by state;
                         schedules  [{name, cron, job_kind, enabled, last_run_at, next_run_at, last_job_id,
                                      last_job_state}]: the scheduled work, by name;
                         jobs       [{id, kind, state, priority, attempts, max_attempts, run_at, created_at,
                                      finished_at, last_error}]: newest first, at most `limit` (default 50,
                                      at most 500), filtered by `state` and `kind` when given.
                         A job's payload is never answered: it can hold what a handler was given.

Assumed: refused means 403 for a signed-in caller who is not a site administrator and 401 with no credentials; it
is a read, so it answers while the installation is read-only. Scratch database only, from conftest.
"""
import pytest

from oap.worker import jobs as jobs_mod

JOBS = "/api/v2/oap/jobs"


@pytest.fixture(scope="module")
def queued(pool):
    with pool.tx() as tx:
        a = jobs_mod.enqueue(tx, "p1adm-test", {"secret_marker": "never-answered-7731"})
        b = jobs_mod.enqueue(tx, "p1adm-test-dead", {})
        tx.run("UPDATE oap.jobs SET state = 'dead', attempts = 5, last_error = 'boom at x.py:1: no', "
               "finished_at = now() WHERE id = :id", id=b)
        tx.run("INSERT INTO oap.job_schedules (name, cron, job_kind, next_run_at, last_job_id) "
               "VALUES ('p1adm-nightly', '30 2 * * *', 'p1adm-test-dead', now(), :j) ON CONFLICT (name) DO NOTHING", j=b)
    yield a, b
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.job_schedules WHERE name = 'p1adm-nightly'")
        tx.run("DELETE FROM oap.jobs WHERE id IN (:a, :b)", a=a, b=b)


def test_an_administrator_reads_the_background_work(client, world, queued):
    a, b = queued
    r = client.get(JOBS, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {"counts", "schedules", "jobs"}
    assert set(body["counts"]) >= {"queued", "running", "done", "failed", "dead"}
    assert body["counts"]["dead"] >= 1 and body["counts"]["queued"] >= 1
    ids = [j["id"] for j in body["jobs"]]
    assert a in ids and b in ids
    assert ids == sorted(ids, reverse=True)
    dead = next(j for j in body["jobs"] if j["id"] == b)
    assert dead["state"] == "dead" and dead["attempts"] == 5 and dead["last_error"].startswith("boom")
    assert {"id", "kind", "state", "priority", "attempts", "max_attempts", "run_at", "created_at", "finished_at",
            "last_error"} == set(dead)
    sched = next(s for s in body["schedules"] if s["name"] == "p1adm-nightly")
    assert sched["cron"] == "30 2 * * *" and sched["last_job_id"] == b and sched["last_job_state"] == "dead"


def test_a_jobs_payload_is_never_answered(client, world, queued):
    r = client.get(JOBS, headers=world.h("sys"))
    assert "never-answered-7731" not in r.text and "payload" not in r.text


def test_the_list_filters_by_state_kind_and_limit(client, world, queued):
    a, b = queued
    r = client.get(JOBS, params={"state": "dead"}, headers=world.h("sys"))
    assert r.status_code == 200 and all(j["state"] == "dead" for j in r.json()["jobs"]) and b in [j["id"] for j in r.json()["jobs"]]
    r = client.get(JOBS, params={"kind": "p1adm-test"}, headers=world.h("sys"))
    assert [j["id"] for j in r.json()["jobs"]] == [a]
    r = client.get(JOBS, params={"limit": 1}, headers=world.h("sys"))
    assert len(r.json()["jobs"]) == 1
    assert client.get(JOBS, params={"state": "nonsense"}, headers=world.h("sys")).status_code == 400
    assert client.get(JOBS, params={"limit": "x"}, headers=world.h("sys")).status_code == 400


@pytest.mark.parametrize("who", ["admin", "alice", "alice_ro", "bea", "out"])
def test_the_list_is_refused_for_anyone_else(client, world, who):
    assert client.get(JOBS, headers=world.h(who)).status_code == 403


def test_the_list_is_refused_with_no_credentials(client):
    assert client.get(JOBS).status_code == 401


def test_the_list_is_answered_on_a_read_only_installation(client, world, pool, queued):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        assert client.get(JOBS, headers=world.h("sys")).status_code == 200
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")
