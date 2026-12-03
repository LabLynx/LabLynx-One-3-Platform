# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R104: correcting a record entered on the wrong patient keeps the evidence. (1) nothing is removed: the record,
its versions, its signatures and its audit rows read as before; (2) afterwards only the people the lab approved can open
the wrong copy, by any route; (3) there is no full removal; (4) the lab decides who approves; (5) each correction is
audited with who asked, who approved and why. Runs against this file's own scratch database; touches no live system."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402

WHY = "Entered on patient 4471; it belongs to patient 4417"


def _entry(client, world, who="alice", title="Sample for the wrong patient"):
    r = client.post("/api/v2/experiments", json={"title": title, "body": "WRONG-PATIENT-BODY"}, headers=world.h(who))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rstrip("/").rsplit("/", 1)[-1])


def _ask(client, world, rec, who="alice", **extra):
    return client.post("/api/v2/oap/entries/%d/corrections" % rec, json=dict({"reason": WHY}, **extra), headers=world.h(who))


def _decide(client, world, cid, what="approve", who="sys", **body):
    return client.post("/api/v2/oap/corrections/%d/%s" % (cid, what), json=body, headers=world.h(who))


def _setting(client, world, value):
    r = client.patch("/api/v2/config", json={"correction_approvers": value}, headers=world.h("sys"))
    assert r.status_code in (200, 204), r.text


@pytest.fixture(autouse=True)
def _starting_setting(client, world):
    yield
    _setting(client, world, "sysadmin")


def _audit(pool, rec, like="correction.%"):
    with pool.tx() as tx:
        return tx.all("SELECT category, actor_user_id, detail FROM oap.audit_events WHERE record_id = :r "
                      "AND category LIKE :c ORDER BY id", r=rec, c=like)


def test_a_correction_is_asked_then_approved_and_audited_with_who_and_why(client, world, pool):
    rec = _entry(client, world)
    r = _ask(client, world, rec)
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    assert r.json()["status"] == "requested" and r.json()["reason"] == WHY
    assert client.get("/api/v2/experiments/%d" % rec, headers=world.h("bob")).status_code == 200   # nothing yet
    assert _ask(client, world, rec).status_code == 409                       # one waiting request at a time
    got = _decide(client, world, cid, reason="Checked with the lab manager")
    assert got.status_code == 200, got.text
    assert got.json()["status"] == "approved" and got.json()["decided_by"] == world.users["sys"]
    assert _decide(client, world, cid).status_code == 409                    # decided once
    rows = _audit(pool, rec)
    assert [x["category"] for x in rows] == ["correction.request", "correction.approve"]
    assert rows[0]["actor_user_id"] == world.users["alice"] and rows[0]["detail"]["reason"] == WHY
    assert rows[1]["actor_user_id"] == world.users["sys"]
    assert rows[1]["detail"]["requested_by"] == world.users["alice"] and rows[1]["detail"]["approved_by"] == world.users["sys"]
    assert rows[1]["detail"]["reason"] == WHY and rows[1]["detail"]["decision_reason"] == "Checked with the lab manager"


def test_the_original_signatures_and_audit_history_are_kept(client, world, pool):
    rec = _entry(client, world)
    assert client.patch("/api/v2/experiments/%d" % rec, json={"title": "Second version"}, headers=world.h("alice")).status_code in (200, 204)
    with pool.tx() as tx:
        before = {
            "rec": tx.one("SELECT title, body, modified_at, signature_count FROM oap.records WHERE kind_id = 1 AND id = :i", i=rec),
            "revs": tx.val("SELECT count(*) FROM oap.revisions r JOIN oap.records x ON x.rid = r.rid WHERE x.id = :i AND x.kind_id = 1", i=rec),
            "audit": tx.val("SELECT count(*) FROM oap.audit_events WHERE record_id = :i AND category NOT LIKE 'correction.%'", i=rec)}
    cid = _ask(client, world, rec).json()["id"]
    assert _decide(client, world, cid).status_code == 200
    with pool.tx() as tx:
        after = {
            "rec": tx.one("SELECT title, body, modified_at, signature_count FROM oap.records WHERE kind_id = 1 AND id = :i", i=rec),
            "revs": tx.val("SELECT count(*) FROM oap.revisions r JOIN oap.records x ON x.rid = r.rid WHERE x.id = :i AND x.kind_id = 1", i=rec),
            "audit": tx.val("SELECT count(*) FROM oap.audit_events WHERE record_id = :i AND category NOT LIKE 'correction.%'", i=rec)}
        assert tx.val("SELECT count(*) FROM oap.records WHERE kind_id = 1 AND id = :i", i=rec) == 1
    assert before == after                                         # same record, versions and history: nothing removed
    # the record's audit history is still readable to a reviewer, and the chain still verifies
    assert client.get("/api/v2/oap/audit/verify", headers=world.h("sys")).status_code == 200


def test_afterwards_only_reviewers_open_the_wrong_copy_by_any_route(client, world):
    rec = _entry(client, world, title="Wrong copy KEEPAWAY")
    cid = _ask(client, world, rec).json()["id"]
    assert _decide(client, world, cid).status_code == 200
    base = "/api/v2/experiments"
    for who in ("alice", "bob", "admin", "bea", "out"):
        h = world.h(who)
        assert client.get("%s/%d" % (base, rec), headers=h).status_code in (403, 404), who
        assert rec not in [x["id"] for x in client.get(base, headers=h).json()], who
        assert "KEEPAWAY" not in client.get(base + "?q=KEEPAWAY", headers=h).text, who
        assert client.patch("%s/%d" % (base, rec), json={"title": "x"}, headers=h).status_code in (403, 404), who
        q = client.post("/api/v2/oap/query", json={"from": "experiments", "select": ["id", "title"]}, headers=h)
        assert "KEEPAWAY" not in q.text, who
    # a person's own key, acting for them, an application's limited key never reach it; an application key acting is closed
    # the gate only stops closing it for the lab's reviewers; the record's own permissions still apply, so a site
    # administrator reads it with the site-scope key, as they read any record
    h = world.h("sys_site")
    assert client.get("%s/%d" % (base, rec), headers=h).status_code == 200
    assert "KEEPAWAY" in client.get(base + "?q=KEEPAWAY", headers=h).text
    assert rec in [x["id"] for x in client.get(base, headers=h).json()]
    # the correction stays listed for the person who asked and the one who decided; to nobody else
    assert cid in [x["id"] for x in client.get("/api/v2/oap/corrections", headers=world.h("alice")).json()]
    assert cid not in [x["id"] for x in client.get("/api/v2/oap/corrections", headers=world.h("bob")).json()]
    assert client.get("/api/v2/oap/corrections/%d" % cid, headers=world.h("bob")).status_code == 404


def test_the_lab_decides_who_approves_by_a_setting(client, world):
    rec = _entry(client, world, title="Team A KEEPAWAY2")
    cid = _ask(client, world, rec).json()["id"]
    # starting value: site administrators only
    assert _decide(client, world, cid, who="admin").status_code == 404        # not theirs to see: no hint it exists
    assert cid not in [x["id"] for x in client.get("/api/v2/oap/corrections", headers=world.h("admin")).json()]
    _setting(client, world, "team_admin")
    assert cid in [x["id"] for x in client.get("/api/v2/oap/corrections", headers=world.h("admin")).json()]
    assert _decide(client, world, cid, who="alice").status_code == 403          # a member never decides
    assert _decide(client, world, cid, who="bea").status_code == 404            # nor does another team's person
    assert _decide(client, world, cid, who="admin").status_code == 200
    rec_url = "/api/v2/experiments/%d" % rec
    assert client.get(rec_url, headers=world.h("admin")).status_code == 200      # the team's reviewer opens it
    assert client.get(rec_url, headers=world.h("alice")).status_code in (403, 404)
    _setting(client, world, "sysadmin")
    assert client.get(rec_url, headers=world.h("admin")).status_code in (403, 404)   # the setting says who, at once
    assert client.get(rec_url, headers=world.h("sys_site")).status_code == 200
    r = client.patch("/api/v2/config", json={"correction_approvers": "everyone"}, headers=world.h("sys"))
    assert r.status_code == 400


def test_nobody_approves_their_own_request_and_a_refusal_needs_a_reason(client, world):
    _setting(client, world, "team_admin")
    rec = _entry(client, world, who="admin")
    cid = _ask(client, world, rec, who="admin").json()["id"]
    assert _decide(client, world, cid, who="admin").status_code == 403
    assert _decide(client, world, cid, what="refuse").status_code == 400          # a reason is required to refuse
    r = _decide(client, world, cid, what="refuse", reason="It was the right patient")
    assert r.status_code == 200 and r.json()["status"] == "refused"
    assert client.get("/api/v2/experiments/%d" % rec, headers=world.h("alice")).status_code == 200   # unchanged
    assert _ask(client, world, rec, who="admin").status_code == 201               # a refused one may be asked again


def test_asking_needs_the_right_to_change_the_record_and_a_reason(client, world):
    rec = _entry(client, world)
    assert _ask(client, world, rec, who="bob").status_code == 403                  # reads it, cannot change it
    assert _ask(client, world, rec, who="bea").status_code in (403, 404)
    assert client.post("/api/v2/oap/entries/%d/corrections" % rec, json={}, headers=world.h("alice")).status_code == 400
    assert _ask(client, world, rec, who="alice_ro").status_code == 403
    other = _entry(client, world, title="The right one")
    r = _ask(client, world, rec, replacement_id=other)
    assert r.status_code == 201 and r.json()["replacement"] == {"kind": "entries", "id": other}
    assert _ask(client, world, rec, replacement_id=999999999).status_code == 400


def test_a_corrected_record_is_never_purged_and_has_no_removal_route(client, world, pool):
    rec = _entry(client, world, title="Never purge me")
    cid = _ask(client, world, rec).json()["id"]
    assert _decide(client, world, cid).status_code == 200
    with pool.tx() as tx:
        with pytest.raises(Exception):
            tx.run("DELETE FROM oap.records WHERE kind_id = 1 AND id = :i", i=rec)      # the database refuses it too
    import json
    catalog = json.load(open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                                          "docs", "design", "endpoints.json")))
    mine = [e for e in catalog if "corrections" in e["path"]]
    assert len(mine) == 5 and not any(e["method"] == "DELETE" for e in mine)
    for method in ("delete", "put", "patch"):
        assert getattr(client, method)("/api/v2/oap/corrections/1", headers=world.h("sys")).status_code in (404, 405)


def test_a_team_purge_refuses_while_a_correction_holds_a_record(client, world, pool):
    rec = _entry(client, world, title="Held by a correction")
    cid = _ask(client, world, rec).json()["id"]
    assert _decide(client, world, cid).status_code == 200
    assert client.patch("/api/v2/config", json={"allow_purge": "1"}, headers=world.h("sys")).status_code in (200, 204)
    try:
        r = client.post("/api/v2/oap/teams/%d/purge" % world.teams["A"], json={"kinds": ["entries"], "confirm": "Team A"},
                        headers=world.h("sys"))
        assert r.status_code == 400 and "part of a correction" in r.text, r.text
        with pool.tx() as tx:
            assert tx.val("SELECT count(*) FROM oap.records WHERE kind_id = 1 AND id = :i", i=rec) == 1
    finally:
        client.patch("/api/v2/config", json={"allow_purge": "0"}, headers=world.h("sys"))


def test_a_reviewer_opening_the_wrong_copy_is_recorded_as_any_view_is(client, world, pool):
    from test_charter_v11_gaps import _top
    rec = _entry(client, world)
    assert _decide(client, world, _ask(client, world, rec).json()["id"]).status_code == 200
    top = _top(pool)
    assert client.get("/api/v2/experiments/%d" % rec, headers=world.h("alice")).status_code in (403, 404)
    assert client.get("/api/v2/experiments/%d" % rec, headers=world.h("sys_site")).status_code == 200
    with pool.tx() as tx:
        rows = tx.all("SELECT actor_user_id, detail FROM oap.audit_events WHERE id > :t AND category = 'read.access'", t=top)
    mine = [r for r in rows if [1, rec] in [list(x) for x in r["detail"].get("records", [])]]
    assert len(mine) == 1 and mine[0]["actor_user_id"] == world.users["sys"] and mine[0]["detail"]["access"] == "view"
