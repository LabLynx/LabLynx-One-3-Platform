# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""Plan 1: the rulings of 2026-11-10 on the administration functions left open.

q186 "Build it"                   a team admin changes a procurement request's state through the API, as 2.x;
                                  every change audited with who and the old and new state; anyone else refused 403.
q187 "Drop it"                    the remote directory lookup is dropped: its settings answer as 2.x, inert.
q188 "Yes, site admins, audited"  a site admin runs a failed or dead job again, with a reason; audited; anyone else
                                  refused; a job that is not failed or dead refused in plain words.
"""
import os
import re

from oap.people import config as config_mod
from oap.records import kinds as K
from oap.worker import jobs as jobs_mod

PR = "/api/v2/teams/%s/procurement_requests/%s"


def _audit(pool, category):
    with pool.tx() as tx:
        return tx.all("SELECT * FROM oap.audit_events WHERE category = :c ORDER BY id", c=category)


def _request(client, world, pool, team="A", who="alice"):
    r = client.post("/api/v2/items", json={"title": "procured thing"}, headers=world.h(who))
    assert r.status_code == 201, r.text
    item = int(r.headers["location"].rsplit("/", 1)[-1])
    with pool.tx() as tx:
        rid = tx.val("SELECT rid FROM oap.records WHERE id = :i AND kind_id = :k", i=item, k=K.KINDS["items"].id)
        return tx.val("INSERT INTO oap.procurement_requests (team_id, requester_id, rid, qty_ordered) "
                      "VALUES (:t, :u, :r, 3) RETURNING id", t=world.teams[team], u=world.users[who], r=rid)


# ------------------------------------------------------------------------------------- q186
def test_q186_team_admin_changes_a_procurement_state_as_2x_and_it_is_audited(client, world, pool):
    pid = _request(client, world, pool)
    A = world.teams["A"]
    r = client.patch(PR % (A, pid), json={"state": 20}, headers=world.h("admin"))
    assert r.status_code == 200, r.text
    assert r.json()["id"] == pid and r.json()["state"] == 20
    # 2.x's own path (teams/current) and its other targets
    r = client.patch(PR % ("current", pid), json={"state": "30", "qty_received": 1, "action": "update"},
                     headers=world.h("admin"))
    assert r.status_code == 200 and r.json()["state"] == 30 and r.json()["qty_received"] == 1
    listed = client.get("/api/v2/teams/current/procurement_requests", headers=world.h("alice")).json()
    assert [x["state"] for x in listed if x["id"] == pid] == [30]
    ev = [e for e in _audit(pool, "procurement.update") if e["detail"]["procurement_request_id"] == pid]
    states = [e for e in ev if e["target"] == "state"]
    assert [(e["old_value"], e["new_value"]) for e in states] == [("10", "20"), ("20", "30")]
    assert all(e["actor_user_id"] == world.users["admin"] and e["team_id"] == A for e in ev)
    assert states[0]["detail"]["old_state"] == "Pending" and states[0]["detail"]["new_state"] == "Validated"
    assert [e for e in ev if e["target"] == "qty_received"][0]["new_value"] == "1"
    # DELETE cancels, never deletes, as 2.x
    assert client.delete(PR % (A, pid), headers=world.h("admin")).status_code == 204
    assert [x["state"] for x in client.get("/api/v2/teams/current/procurement_requests",
                                           headers=world.h("alice")).json() if x["id"] == pid] == [60]
    assert _audit(pool, "procurement.update")[-1]["new_value"] == "60"


def test_q189_any_team_member_changes_a_procurement_state_as_2x(client, world, pool):
    """Ruled 2026-11-10: any member of the team, as 2.x, and it is audited with who."""
    pid = _request(client, world, pool)
    A = world.teams["A"]
    r = client.patch(PR % (A, pid), json={"state": 20}, headers=world.h("alice"))
    assert r.status_code == 200 and r.json()["state"] == 20, r.text
    ev = [e for e in _audit(pool, "procurement.update") if e["detail"]["procurement_request_id"] == pid]
    assert ev[-1]["actor_user_id"] == world.users["alice"] and ev[-1]["new_value"] == "20"


def test_q186_refusals(client, world, pool):
    pid = _request(client, world, pool)
    A = world.teams["A"]
    n = len(_audit(pool, "procurement.update"))
    for who in ("bea", "out"):                            # other teams' people (q189: any member of A may change it): 403
        assert client.patch(PR % (A, pid), json={"state": 20}, headers=world.h(who)).status_code == 403, who
        assert client.delete(PR % (A, pid), headers=world.h(who)).status_code == 403, who
    assert client.patch(PR % (A, pid), json={"state": 20}, headers=world.h("alice_ro")).status_code == 403
    r = client.patch(PR % (A, pid), json={"state": 25}, headers=world.h("admin"))
    assert r.status_code == 400 and "procurement state" in r.text      # LabLynx's own words since migration 0023
    r = client.patch(PR % (A, pid), json={"quote": 2}, headers=world.h("admin"))
    assert r.status_code == 400 and "Incorrect target parameter." in r.text
    assert client.patch(PR % (A, 999999), json={"state": 20}, headers=world.h("admin")).status_code == 404
    assert client.patch(PR % (A, 99999999999), json={"state": 20}, headers=world.h("admin")).status_code == 404
    # a request of another team is not found from this one
    assert client.patch(PR % (world.teams["B"], pid), json={"state": 20}, headers=world.h("sys")).status_code == 404
    assert len(_audit(pool, "procurement.update")) == n          # nothing refused was changed or audited
    assert [x["state"] for x in client.get("/api/v2/teams/current/procurement_requests",
                                           headers=world.h("alice")).json() if x["id"] == pid] == [10]


# ------------------------------------------------------------------------------------- q187
def test_q187_remote_directory_is_dropped_and_its_settings_answer_as_2x_inert(client, world):
    assert {"admins_create_users_remote_dir", "remote_dir_service", "remote_dir_config"} <= config_mod.INERT
    cfg = client.get("/api/v2/config", headers=world.h("sys")).json()
    for name in config_mod.INERT:
        assert name in cfg, name                              # still answered, for the Compatibility API
    assert cfg["admins_create_users_remote_dir"] == "0"
    r = client.patch("/api/v2/config", json={"remote_dir_service": "x", "remote_dir_config": "{}"},
                     headers=world.h("sys"))
    assert r.status_code == 200                               # 2.x stores it; so does the Platform
    assert client.get("/api/v2/config", headers=world.h("sys")).json()["remote_dir_service"] == "x"
    client.patch("/api/v2/config", json={"remote_dir_service": "", "remote_dir_config": ""}, headers=world.h("sys"))
    # inert: no Platform code reads these settings except the settings store itself, and its admin screens never offer them
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    pat = re.compile(r"remote_dir")
    users = []
    for top in ("oap", "admin"):
        for d, _subs, files in os.walk(os.path.join(here, top)):
            for f in files:
                if f.endswith((".py", ".js", ".html")):
                    path = os.path.join(d, f)
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        if pat.search(fh.read()):
                            users.append(os.path.relpath(path, here))
    assert sorted(users) == [os.path.join("oap", "people", "config.py")], users


# ------------------------------------------------------------------------------------- q188
def _job(pool, state, dedupe=None, kind="probe-kind"):
    with pool.tx() as tx:
        return tx.val("INSERT INTO oap.jobs (kind, payload, state, attempts, max_attempts, dedupe_key, last_error, "
                      "finished_at) VALUES (:k, '{}', :s, 5, 5, :d, 'boom', now()) RETURNING id",
                      k=kind, s=state, d=dedupe)


def test_q188_site_admin_runs_a_failed_or_dead_job_again_with_a_reason(client, world, pool):
    for state in jobs_mod.RETRYABLE:
        jid = _job(pool, state)
        r = client.post("/api/v2/oap/jobs/%d/retry" % jid, json={"reason": "the mail server is back"},
                        headers=world.h("sys"))
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["id"] == jid and d["state"] == "queued" and d["attempts"] == 0 and d["finished_at"] is None
        assert "payload" not in d
        with pool.tx() as tx:
            row = tx.one("SELECT state, attempts, locked_by FROM oap.jobs WHERE id = :i", i=jid)
        assert row["state"] == "queued" and row["attempts"] == 0 and row["locked_by"] is None
        ev = [e for e in _audit(pool, "job.retry") if e["detail"]["job_id"] == jid]
        assert len(ev) == 1
        e = ev[0]
        assert e["actor_user_id"] == world.users["sys"] and e["at"] is not None          # who, when
        assert e["detail"]["reason"] == "the mail server is back"                                 # why
        assert e["old_value"] == state and e["new_value"] == "queued" and e["detail"]["kind"] == "probe-kind"
        assert e["detail"]["attempts_before"] == 5 and e["detail"]["last_error"] == "boom"
    # the audit log read answers it to a site administrator
    rows = client.get("/api/v2/oap/audit", params={"category": "job.retry"}, headers=world.h("sys")).json()["events"]
    assert rows and rows[0]["category"] == "job.retry"


def test_q188_refusals(client, world, pool):
    jid = _job(pool, "dead")
    n = len(_audit(pool, "job.retry"))
    url = "/api/v2/oap/jobs/%d/retry" % jid
    for who in ("admin", "alice", "bea", "out"):                     # a team admin is not a site admin
        assert client.post(url, json={"reason": "x"}, headers=world.h(who)).status_code == 403, who
    assert client.post(url, json={"reason": "x"}, headers=world.h("sys_site")).status_code == 403   # read-only key
    for body in (None, {}, {"reason": ""}, {"reason": "   "}, {"reason": "x" * 501}):
        r = client.post(url, json=body, headers=world.h("sys"))
        assert r.status_code == 400, (body, r.text)
    assert "reason" in client.post(url, json={}, headers=world.h("sys")).text
    assert client.post("/api/v2/oap/jobs/999999/retry", json={"reason": "x"}, headers=world.h("sys")).status_code == 404
    assert client.post("/api/v2/oap/jobs/abc/retry", json={"reason": "x"}, headers=world.h("sys")).status_code == 404
    for state in ("queued", "running", "done"):
        other = _job(pool, state)
        r = client.post("/api/v2/oap/jobs/%d/retry" % other, json={"reason": "x"}, headers=world.h("sys"))
        assert r.status_code == 409 and ("is %s, not failed or dead" % state) in r.text, r.text
    # the same work already queued under its dedupe key: refused, not doubled
    dead = _job(pool, "dead", dedupe="p1r-same-work")
    with pool.tx() as tx:
        live = jobs_mod.enqueue(tx, "probe-kind", {}, dedupe_key="p1r-same-work")
    r = client.post("/api/v2/oap/jobs/%d/retry" % dead, json={"reason": "x"}, headers=world.h("sys"))
    assert r.status_code == 409 and ("job %d" % live) in r.text
    with pool.tx() as tx:
        assert tx.val("SELECT state FROM oap.jobs WHERE id = :i", i=jid) == "dead"
    assert len(_audit(pool, "job.retry")) == n                       # nothing refused was audited
