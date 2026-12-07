# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The access report (H-24) and the record of audit searches and exports (H-03), release row 5.10c.

(a) GET /api/v2/oap/audit/access-report answers who saw a record and what a person saw, paged, with a date range and a
CSV export; only a site administrator reads it. (b) Each audit search and each export leaves one entry of its own; the next
page of a search, opening the screen with no filter and a refused try leave none; if the entry can't be saved nothing is sent.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import csv
import io

import pytest

from oap.audit import report

from test_acting_reads import ENTRIES, Sealed, sealed  # noqa: F401  (sealed is a fixture)
from test_access_recording import _kind, _since
from test_charter_v11_gaps import _top

REPORT = "/api/v2/oap/audit/access-report"
LOG = "/api/v2/oap/audit"


def _view(sealed, world, who, eid):
    r = sealed.client.get("/api/v2/experiments/%d" % eid, headers=world.h(who))
    assert r.status_code == 200, r.text


def test_the_report_says_who_saw_a_record_and_what_a_person_saw(sealed, pool, world):
    e1 = sealed.reach.record("Report one", "alice", ENTRIES, 30, 30)
    e2 = sealed.reach.record("Report two", "alice", ENTRIES, 30, 30)
    _view(sealed, world, "bob", e1)
    _view(sealed, world, "admin", e1)
    _view(sealed, world, "bob", e2)
    h = world.h("sys")
    r = sealed.client.get(REPORT, params={"record": "entries:%d" % e1}, headers=h)
    assert r.status_code == 200, r.text
    rows = r.json()["rows"]
    people = {x["person_id"] for x in rows}
    assert {world.users["bob"], world.users["admin"]} <= people
    assert all(x["record_id"] == e1 and x["kind"] == "entries" and x["access"] == "view" for x in rows)
    r = sealed.client.get(REPORT, params={"person": world.users["bob"]}, headers=h)
    seen = {x["record_id"] for x in r.json()["rows"]}
    assert {e1, e2} <= seen and all(x["person_id"] == world.users["bob"] for x in r.json()["rows"])
    assert "Report one" not in r.text                  # never a record's contents


def test_the_report_pages_and_narrows_by_date(sealed, pool, world):
    eid = sealed.reach.record("Paged", "alice", ENTRIES, 30, 30)
    for _ in range(3):
        _view(sealed, world, "bob", eid)
    h = world.h("sys")
    q = {"record": "entries:%d" % eid, "limit": 2}
    first = sealed.client.get(REPORT, params=q, headers=h).json()
    assert len(first["rows"]) == 2 and first["next"]
    second = sealed.client.get(REPORT, params=dict(q, cursor=first["next"]), headers=h).json()
    ids = [x["event_id"] for x in first["rows"] + second["rows"]]
    assert len(ids) == len(set(ids)) and ids == sorted(ids, reverse=True)
    none = sealed.client.get(REPORT, params={"record": "entries:%d" % eid, "until": "2000-01-01"}, headers=h).json()
    assert none["rows"] == []
    today = sealed.client.get(REPORT, params={"record": "entries:%d" % eid, "since": "2000-01-01", "until": "2999-01-01"},
                              headers=h).json()
    assert len(today["rows"]) >= 3


def test_the_report_needs_a_record_or_a_person_and_refuses_bad_values(sealed, world):
    h = world.h("sys")
    assert sealed.client.get(REPORT, headers=h).status_code == 400
    assert sealed.client.get(REPORT, params={"record": "nonsense:1"}, headers=h).status_code == 400
    assert sealed.client.get(REPORT, params={"person": "x"}, headers=h).status_code == 400
    assert sealed.client.get(REPORT, params={"person": 1, "limit": 5000}, headers=h).status_code == 400
    assert sealed.client.get(REPORT, params={"person": 1, "cursor": "1;DROP"}, headers=h).status_code == 400


def test_only_a_site_administrator_reads_the_report(sealed, pool, world):
    eid = sealed.reach.record("Closed", "alice", ENTRIES, 30, 30)
    top = _top(pool)
    for who in ("admin", "alice", "bob", "out"):          # a team admin, members, an outsider
        r = sealed.client.get(REPORT, params={"record": "entries:%d" % eid}, headers=world.h(who))
        assert r.status_code == 403, who
        r = sealed.client.get(REPORT, params={"record": "entries:%d" % eid, "format": "csv"}, headers=world.h(who))
        assert r.status_code == 403, who
    assert sealed.client.get(REPORT, params={"record": "entries:%d" % eid}).status_code in (401, 403)
    assert _since(pool, top, report.SEARCH) == [] and _since(pool, top, report.EXPORT) == []    # a refusal is no search


def test_a_search_of_the_report_is_recorded_once_and_the_next_page_is_not(sealed, pool, world):
    eid = sealed.reach.record("Recorded", "alice", ENTRIES, 30, 30)
    for _ in range(3):
        _view(sealed, world, "bob", eid)
    top = _top(pool)
    q = {"record": "entries:%d" % eid, "limit": 2}
    first = sealed.client.get(REPORT, params=q, headers=world.h("sys")).json()
    rows = _since(pool, top, report.SEARCH)
    assert len(rows) == 1
    d = rows[0]["detail"]
    assert rows[0]["actor_user_id"] == world.users["sys"]
    assert d["filters"] == {"record": "entries:%d" % eid} and d["count"] == 2
    sealed.client.get(REPORT, params=dict(q, cursor=first["next"]), headers=world.h("sys"))
    assert len(_since(pool, top, report.SEARCH)) == 1                  # one entry per search, not per page


def test_an_export_is_recorded_once_with_its_row_count_and_is_proper_csv(sealed, pool, world):
    eid = sealed.reach.record("Exported", "alice", ENTRIES, 30, 30)
    _view(sealed, world, "bob", eid)
    _view(sealed, world, "admin", eid)
    top = _top(pool)
    r = sealed.client.get(REPORT, params={"record": "entries:%d" % eid, "format": "csv"}, headers=world.h("sys"))
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    table = list(csv.reader(io.StringIO(r.text)))
    assert table[0] == list(report.HEAD) and len(table) - 1 == 2
    rows = _since(pool, top, report.EXPORT)
    assert len(rows) == 1 and rows[0]["detail"]["count"] == 2 and rows[0]["detail"]["format"] == "csv"
    assert _since(pool, top, report.SEARCH) == []


def test_the_file_is_written_through_the_platforms_safe_csv_writer():
    from oap import csvsafe
    assert report.csvsafe is csvsafe
    for bad in ("=1+1", "+cmd", "-2+3", "@SUM(A1)", "\tx", "\rx"):
        assert csvsafe.cell(bad) == "'" + bad


def test_a_name_that_looks_like_a_formula_is_prefixed_in_the_file(sealed, pool, world):
    eid = sealed.reach.record("Formula", "alice", ENTRIES, 30, 30)
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET firstname = '=HYPERLINK(\"x\")', lastname = 'Quote,\"d' WHERE id = :i", i=world.users["bob"])
    try:
        _view(sealed, world, "bob", eid)
        r = sealed.client.get(REPORT, params={"record": "entries:%d" % eid, "format": "csv"}, headers=world.h("sys"))
        who = [row[2] for row in list(csv.reader(io.StringIO(r.text)))[1:]]
        assert who and all(w.startswith("'=HYPERLINK") for w in who)
        assert "\"'=HYPERLINK(\"\"x\"\") Quote,\"\"d\"" in r.text          # escaped by the CSV rules
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET firstname = 'Bob', lastname = 'Test' WHERE id = :i", i=world.users["bob"])


def test_a_report_that_cant_be_recorded_sends_nothing(sealed, pool, world, monkeypatch):
    eid = sealed.reach.record("Cant", "alice", ENTRIES, 30, 30)
    _view(sealed, world, "bob", eid)

    def broken(*a, **k):
        raise RuntimeError("the chain is full")
    monkeypatch.setattr(report.audit, "write", broken)
    for extra in ({}, {"format": "csv"}):
        r = sealed.client.get(REPORT, params=dict({"record": "entries:%d" % eid}, **extra), headers=world.h("sys"))
        assert r.status_code == 503 and "Report" not in r.text and "bob" not in r.text.lower()


# ---------------------------------------------------------------- (b) the audit list's own searches
def test_a_filtered_search_of_the_audit_log_by_a_site_administrator_is_recorded(sealed, pool, world):
    top = _top(pool)
    r = sealed.client.get(LOG, params={"category": "auth", "since": "2000-01-01"}, headers=world.h("sys"))
    assert r.status_code == 200
    rows = _since(pool, top, report.SEARCH)
    assert len(rows) == 1 and rows[0]["detail"]["filters"] == {"category": "auth", "since": "2000-01-01"}
    assert rows[0]["detail"]["count"] == len(r.json()["events"])
    assert rows[0]["actor_user_id"] == world.users["sys"]


def test_opening_the_audit_screen_and_paging_are_not_searches(sealed, pool, world):
    top = _top(pool)
    first = sealed.client.get(LOG, params={"limit": 5}, headers=world.h("sys")).json()
    assert first["next"]
    sealed.client.get(LOG, params={"limit": 5, "cursor": first["next"], "category": "auth"}, headers=world.h("sys"))
    assert _since(pool, top, report.SEARCH) == []
    sealed.client.get(LOG, params={"limit": 5, "search": 1}, headers=world.h("sys"))       # the Filter button, nothing typed
    assert len(_since(pool, top, report.SEARCH)) == 1


def test_a_team_administrator_search_is_recorded_and_a_members_own_search_is_not(sealed, pool, world):
    top = _top(pool)
    sealed.client.get(LOG, params={"category": "record"}, headers=world.h("admin"))
    assert len(_since(pool, top, report.SEARCH)) == 1
    top = _top(pool)
    r = sealed.client.get(LOG, params={"category": "record"}, headers=world.h("bob"))
    assert r.status_code == 200 and _since(pool, top, report.SEARCH) == []      # a member sees only what is theirs


def test_an_audit_search_that_cant_be_recorded_sends_nothing(sealed, pool, world, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("the chain is full")
    monkeypatch.setattr(report.audit, "write", broken)
    r = sealed.client.get(LOG, params={"category": "auth"}, headers=world.h("sys"))
    assert r.status_code == 503 and "events" not in r.text


# ---------------------------------------------------------------- planted faults: the checks above can see a breach
def test_planted_fault_a_person_wrongly_made_an_administrator_is_seen_by_the_admin_only_check(sealed, pool, world):
    eid = sealed.reach.record("Planted admin", "alice", ENTRIES, 30, 30)
    assert sealed.client.get(REPORT, params={"record": "entries:%d" % eid}, headers=world.h("alice")).status_code == 403
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET is_sysadmin = true WHERE id = :i", i=world.users["alice"])
    try:
        # with the fault planted the same request is answered, so the 403 check in the admin-only test would fail
        assert sealed.client.get(REPORT, params={"record": "entries:%d" % eid}, headers=world.h("alice")).status_code == 200
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET is_sysadmin = false WHERE id = :i", i=world.users["alice"])
    assert sealed.client.get(REPORT, params={"record": "entries:%d" % eid}, headers=world.h("alice")).status_code == 403


def test_planted_fault_a_search_that_leaves_no_entry_is_seen_by_the_recorded_check(sealed, pool, world, monkeypatch):
    eid = sealed.reach.record("Planted search", "alice", ENTRIES, 30, 30)
    _view(sealed, world, "bob", eid)
    monkeypatch.setattr(report, "_leave", lambda *a, **k: None)          # the fault: the entry is never written
    top = _top(pool)
    assert sealed.client.get(REPORT, params={"record": "entries:%d" % eid}, headers=world.h("sys")).status_code == 200
    assert sealed.client.get(LOG, params={"category": "auth"}, headers=world.h("sys")).status_code == 200
    assert _since(pool, top, report.SEARCH) == []          # the test above wants exactly one for each, so it would fail
    monkeypatch.undo()
    top = _top(pool)
    sealed.client.get(REPORT, params={"record": "entries:%d" % eid}, headers=world.h("sys"))
    assert len(_since(pool, top, report.SEARCH)) == 1
