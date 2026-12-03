# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Every access to records is recorded (#103 R107).

(1) Each successful view, search, download, export and printable copy, by every credential: a session, a person's own key,
a site-scope key, an application acting for a person, a queued export's creation and each download of it. (2) An entry names
the person or key, the time, the kind of access, the team and every record disclosed, and a long answer uses as many
entries as it needs; the index built from the entries finds who saw a record, and is checked against them and rebuilt from
them. (3) No search words or record contents are recorded. (4) If the entry can't be saved, nothing is returned, in read-only
mode too. (7) The wait for the chain's lock is published on /metrics. (9) A read route with no kind of access is closed, and
the table and the endpoint catalog agree. (10) The access-recording route checks and records in one step, and works in read-only mode and under the write lock.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import json
import os

import pytest

from oap.api import deps
from oap.audit import access, copies
from oap.db import lockwait

from test_acting_reads import (ENTRIES, EVERYTHING, Sealed, _read_only, sealed)  # noqa: F401  (sealed is a fixture)
from test_charter_v11_gaps import _rows, _top
from test_charter_v12_gaps import CATALOG

RECORDS = "/api/v2/oap/access-records"


def _since(pool, top, category=None):
    rows = _rows(pool, "id > :t" + (" AND category = :c" if category else ""), t=top, **({"c": category} if category else {}))
    return [dict(r) for r in rows]


def _named(rows):
    return [tuple(x) for r in rows for x in r["detail"]["records"]]


def _kind(code="experiments"):
    from oap.records import kinds as K
    return K.KINDS[code].id


def _walk(routes):
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:
            yield from _walk(inner.routes)
        else:
            yield r


def _read_routes(app):
    import re
    out = set()
    for r in _walk(app.routes):
        ep = getattr(r, "endpoint", None)
        for m in (getattr(r, "methods", None) or set()) - {"HEAD", "OPTIONS"}:
            if m == "GET" or getattr(ep, "oap_reads_only", False):
                out.add("%s %s" % (m, re.sub(r":\w+}", "}", r.path)))
    return out


# ------------------------------------------------------------------------------------------------ (9) the table
def test_every_read_route_has_a_kind_of_access_and_the_table_names_no_route_that_isnt_served(client):
    served = _read_routes(client.app)
    assert served - set(access.ROUTES) - access.OUTSIDE == set()
    assert set(access.ROUTES) - served == set()
    assert all(k in access.KINDS and (k == access.NONE) == (how is None) for k, how in access.ROUTES.values())


def test_the_catalog_names_the_same_kind_of_access_as_the_table():
    if not os.path.exists(CATALOG):
        pytest.skip("a published copy: the endpoint catalog is not part of it")
    import re
    with open(CATALOG, encoding="utf-8") as fh:
        catalog = json.load(fh)

    def norm(key):
        m, p = key.split(" ", 1)
        p = re.sub(r"/(experiments|items)_links$", "/{links}", p)
        return m + " " + re.sub(r"\{\w+\}", "{}", p)
    table = {norm(k): v[0] for k, v in access.ROUTES.items()}
    marked = {norm("%s %s" % (e["method"], e["path"])): e.get("access") for e in catalog if not e.get("withdrawn")}
    for key, kind in table.items():
        assert marked.get(key) == kind, key
    assert marked[norm("POST /api/v2/exports")] == "export"


def test_a_read_route_with_no_kind_of_access_is_closed(client, world, sealed, monkeypatch):
    monkeypatch.delitem(access.ROUTES, "GET /api/v2/{kind}/{rec_id}")
    r = client.get("%s/%d" % (ENTRIES, sealed.entry), headers=world.h("alice"))
    assert r.status_code == 403 and r.json()["message"] == deps.CLOSED_UNRECORDED
    assert sealed.client.get(ENTRIES, headers=world.h("alice")).status_code == 200


# ------------------------------------------------------------------------------------------- (1), (2) what an entry holds
def test_a_sessions_view_is_one_entry_with_the_person_time_kind_team_and_record(sealed, pool, world):
    top = _top(pool)
    url = "%s/%d" % (ENTRIES, sealed.entry)
    assert sealed.cast.by_session("alice", "GET", url).status_code == 200
    rows = _since(pool, top)
    assert len(rows) == 1
    row = rows[0]
    assert (row["category"], row["actor_kind"], row["actor_user_id"], row["api_key_id"]) == \
        ("read.access", "user", world.users["alice"], None)
    assert row["at"] is not None and row["team_id"] == sealed.a and row["record_id"] == sealed.entry
    assert row["detail"]["access"] == "view" and row["detail"]["records"] == [[_kind(), sealed.entry]]


def test_a_keys_list_names_every_record_in_it_and_the_key_by_its_number(sealed, pool, world):
    top = _top(pool)
    r = sealed.client.get(ENTRIES, params={"limit": 0}, headers=world.h("alice"))
    assert r.status_code == 200 and len(r.json()) >= 1
    rows = _since(pool, top)
    assert [x["category"] for x in rows] == ["read.access"]
    with pool.tx() as tx:
        kid = tx.val("SELECT api_key_id FROM oap.audit_events WHERE id = :i", i=rows[0]["id"])
    assert kid is not None and rows[0]["api_key_id"] == kid
    assert rows[0]["detail"]["access"] == "list"
    assert sorted(_named(rows)) == sorted((_kind(), x["id"]) for x in r.json())
    assert rows[0]["detail"]["count"] == len(r.json())


def test_a_site_scope_keys_read_is_recorded(sealed, pool, world):
    top = _top(pool)
    assert sealed.client.get(ENTRIES, params={"team": sealed.a}, headers=world.h("sys_site")).status_code == 200
    rows = _since(pool, top)
    assert len(rows) == 1 and rows[0]["category"] == "read.access" and rows[0]["api_key_id"] is not None


def test_an_applications_read_for_a_person_names_its_records_too(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    top = _top(pool)
    r = sealed.client.get(ENTRIES, headers=opened.h)
    assert r.status_code == 200
    rows = _since(pool, top)
    assert [x["category"] for x in rows] == ["read.act_for"]
    assert sorted(_named(rows)) == sorted((_kind(), x["id"]) for x in r.json())


def test_a_long_list_uses_as_many_entries_as_it_needs_all_saved_first(sealed, pool, world, monkeypatch):
    for n in range(4):
        sealed.reach.record("Long list %d" % n, "alice", ENTRIES, 30, 30)
    monkeypatch.setattr(access, "MOST_PER_ENTRY", 2)
    top = _top(pool)
    r = sealed.client.get(ENTRIES, params={"limit": 0}, headers=world.h("alice"))
    shown = [(_kind(), x["id"]) for x in r.json()]
    rows = _since(pool, top)
    assert len(shown) >= 5 and len(rows) == (len(shown) + 1) // 2
    assert [x["detail"]["part"] for x in rows] == [[n + 1, len(rows)] for n in range(len(rows))]
    assert _named(rows) == shown and all(x["detail"]["count"] == len(shown) for x in rows)


def test_who_saw_this_record_finds_every_access_from_the_index(sealed, pool, world):
    eid = sealed.reach.record("Seen by two", "alice", ENTRIES, 30, 30)
    url = "%s/%d" % (ENTRIES, eid)
    assert sealed.client.get(url, headers=world.h("alice")).status_code == 200
    assert sealed.client.get(url, headers=world.h("bob")).status_code == 200
    r = sealed.client.get("/api/v2/oap/audit", params={"accessed": "entries:%d" % eid}, headers=world.h("sys"))
    assert r.status_code == 200
    seen = [(e["category"], e["actor_user_id"]) for e in r.json()["events"]]
    assert ("read.access", world.users["alice"]) in seen and ("read.access", world.users["bob"]) in seen
    assert all(e["category"].startswith("read.") for e in r.json()["events"])


def test_the_index_is_checked_against_the_entries_and_rebuilt_from_them(sealed, pool, world):
    assert sealed.client.get(ENTRIES, headers=world.h("alice")).status_code == 200
    with pool.tx() as tx:
        assert access.check_index(tx)["ok"]
        n = tx.val("SELECT count(*) FROM oap.access_index")
        gone = tx.one("SELECT event_id, kind_id, record_id FROM oap.access_index ORDER BY event_id DESC LIMIT 1")
        tx.run("DELETE FROM oap.access_index WHERE event_id = :e AND kind_id = :k AND record_id = :r", e=gone["event_id"],
               k=gone["kind_id"], r=gone["record_id"])
        tx.run("INSERT INTO oap.access_index (event_id, kind_id, record_id) VALUES (1, 1, 999999)")
    with pool.tx() as tx:
        found = access.check_index(tx)
    assert not found["ok"] and found["missing"] == [dict(gone)] and found["extra"] == [{"event_id": 1, "kind_id": 1,
                                                                                            "record_id": 999999}]
    with pool.tx() as tx:
        assert access.rebuild_index(tx) == n
    with pool.tx() as tx:
        assert access.check_index(tx)["ok"]


@pytest.mark.parametrize("fmt, kind", (("csv", "export"), ("pdf", "print")))
def test_an_export_or_printable_copy_is_recorded_with_its_records(sealed, pool, world, fmt, kind):
    top = _top(pool)
    r = sealed.client.get("%s/%d" % (ENTRIES, sealed.entry), params={"format": fmt}, headers=world.h("alice"))
    assert r.status_code == 200
    rows = _since(pool, top)
    assert len(rows) == 1 and rows[0]["detail"]["access"] == kind and _named(rows) == [(_kind(), sealed.entry)]
    assert rows[0]["detail"]["format"] == fmt


def test_a_files_bytes_are_a_download_of_its_record(sealed, pool, world):
    top = _top(pool)
    r = sealed.client.get("%s/%d/uploads/%d" % (ENTRIES, sealed.entry, sealed.upload), params={"format": "binary"},
                          headers=world.h("alice"))
    assert r.status_code == 200 and r.content == b"a small file"
    rows = _since(pool, top)
    assert len(rows) == 1 and rows[0]["detail"]["access"] == "download" and _named(rows) == [(_kind(), sealed.entry)]


def test_a_queued_exports_creation_and_each_download_are_recorded(sealed, pool, world, cfg):
    from oap.worker import runner
    top = _top(pool)
    r = sealed.client.post("/api/v2/exports", json={"format": "csv", "experiments": [sealed.entry]}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    made = _since(pool, top, "read.access")
    assert len(made) == 1 and made[0]["detail"]["access"] == "export" and _named(made) == [(_kind(), sealed.entry)]
    runner.run(cfg, once=True)
    url = r.headers["location"].split("testserver", 1)[-1]
    top = _top(pool)
    assert sealed.client.get(url, headers=world.h("alice")).json()["state"] == 3     # its status shows no record
    assert _since(pool, top) == []
    for _ in range(2):
        got = sealed.client.get(url, params={"format": "binary"}, headers=world.h("alice"))
        assert got.status_code == 200, got.text
    rows = _since(pool, top)
    assert [x["detail"]["access"] for x in rows] == ["download", "download"]
    assert _named(rows) == [(_kind(), sealed.entry)] * 2


def test_a_search_is_recorded_with_its_records_and_never_its_words(sealed, pool, world):
    word = "Zanzibar%d" % os.getpid()
    eid = sealed.reach.record("Notes on " + word, "alice", ENTRIES, 30, 30)
    top = _top(pool)
    r = sealed.client.get(ENTRIES, params={"q": word}, headers=world.h("alice"))
    assert [x["id"] for x in r.json()] == [eid]
    found = sealed.client.post("/api/v2/oap/entries/where-found", json={"word": word, "teams": [sealed.a]},
                               headers=world.h("alice"))
    assert found.status_code == 200 and list(found.json()["found"]) == [str(eid)]
    rows = _since(pool, top)
    assert [x["detail"]["access"] for x in rows] == ["search", "search"] and _named(rows) == [(_kind(), eid)] * 2
    assert word not in json.dumps(rows, default=str) and "Notes on" not in json.dumps(rows, default=str)


def test_the_structured_query_names_its_records_without_changing_its_answer(sealed, pool, world):
    top = _top(pool)
    r = sealed.client.post("/api/v2/oap/query", json={"from": "entries", "select": ["title"], "limit": 5},
                           headers=world.h("alice"))
    assert r.status_code == 200 and r.json()["columns"] == ["title"] and all(len(x) == 1 for x in r.json()["rows"])
    rows = _since(pool, top)
    assert len(rows) == 1 and rows[0]["detail"]["access"] == "search" and len(_named(rows)) == len(r.json()["rows"])


# ------------------------------------------------------------------------------------------------ (4) nothing unrecorded
def _fail(monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("the audit log is not writable")
    monkeypatch.setattr(access, "write", broken)


@pytest.mark.parametrize("how", ("session", "key", "site key", "file", "export"))
def test_if_the_entry_cant_be_saved_nothing_is_returned(sealed, world, monkeypatch, how):
    url = "%s/%d" % (ENTRIES, sealed.entry)
    _fail(monkeypatch)
    if how == "session":
        r = sealed.cast.by_session("alice", "GET", url)
    elif how == "key":
        r = sealed.client.get(ENTRIES, headers=world.h("alice"))
    elif how == "site key":
        r = sealed.client.get(ENTRIES, params={"team": sealed.a}, headers=world.h("sys_site"))
    elif how == "file":
        r = sealed.client.get("%s/uploads/%d" % (url, sealed.upload), params={"format": "binary"}, headers=world.h("alice"))
    else:
        r = sealed.client.get(url, params={"format": "pdf"}, headers=world.h("alice"))
    assert r.status_code == 503 and r.json() == {"code": 503, "message": access.REFUSED_MESSAGE,
                                                 "description": access.REFUSED_WHY}
    assert b"A record" not in r.content and b"a small file" not in r.content


def test_read_only_mode_still_records_and_still_refuses_when_it_cant(sealed, pool, world, monkeypatch):
    with _read_only(pool):
        top = _top(pool)
        assert sealed.client.get("%s/%d" % (ENTRIES, sealed.entry), headers=world.h("alice")).status_code == 200
        assert len(_since(pool, top, "read.access")) == 1
        _fail(monkeypatch)
        assert sealed.client.get("%s/%d" % (ENTRIES, sealed.entry), headers=world.h("alice")).status_code == 503


def test_a_refused_read_leaves_no_entry(sealed, pool, world):
    top = _top(pool)
    assert sealed.client.get("%s/%d" % (ENTRIES, sealed.entry), headers=world.h("bea")).status_code in (403, 404)
    assert _since(pool, top) == []


def test_a_route_that_returns_no_record_leaves_no_entry_for_a_person(sealed, pool, world):
    top = _top(pool)
    assert sealed.client.get("/api/v2/teams", headers=world.h("alice")).status_code == 200
    assert _since(pool, top) == []


# ------------------------------------------------------------------------------------------------ (7) the lock's wait
def test_the_wait_for_the_chains_lock_is_published_on_metrics(sealed, world):
    before = lockwait.WAITS.n
    assert sealed.client.get("%s/%d" % (ENTRIES, sealed.entry), headers=world.h("alice")).status_code == 200
    assert lockwait.WAITS.n > before
    text = sealed.client.get("/metrics").text
    assert "oap_audit_lock_wait_seconds_count %d" % lockwait.WAITS.n in text
    assert 'oap_audit_lock_wait_seconds_bucket{le="+Inf"}' in text and "oap_audit_lock_wait_seconds_max " in text


# ------------------------------------------------------------------------------------------------ (10) the route
def _copy(sealed, h, copy, records, access_kind="report"):
    return sealed.client.post(RECORDS, json={"copy": copy, "access": access_kind,
                                              "records": [{"kind": "entries", "id": i} for i in records]}, headers=h)


def test_a_servers_copy_is_recorded_before_it_is_shown(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    top = _top(pool)
    r = _copy(sealed, opened.h, "rpt-1", [sealed.entry])
    assert r.status_code == 201, r.text
    assert r.json()["recorded"] == 1 and r.json()["rechecked"] == 0 and len(r.json()["entries"]) == 1
    rows = _since(pool, top)
    assert [x["category"] for x in rows] == ["read.copy"] and _named(rows) == [(_kind(), sealed.entry)]
    assert rows[0]["detail"]["access"] == "report" and rows[0]["detail"]["copy_ref"] == "%s rpt-1" % sealed.site["app"]
    assert rows[0]["detail"]["app_session"] == opened.row(pool)["id"] and rows[0]["team_id"] == sealed.a


def test_a_record_the_person_cant_open_saves_nothing_from_the_call(sealed, pool, world):
    hidden = sealed.reach.record("Owner only", "alice", ENTRIES, 10, 10)
    opened = sealed.opened(sealed.site, "bob")
    top = _top(pool)
    r = _copy(sealed, opened.h, "rpt-2", [sealed.entry, hidden])
    assert r.status_code == 403 and r.json()["message"] == copies.REFUSED
    assert _since(pool, top) == []


def test_a_later_call_checks_again_every_record_earlier_calls_named(sealed, pool, world):
    eid = sealed.reach.record("Shared, then closed", "alice", ENTRIES, 30, 30)
    opened = sealed.opened(sealed.site, "bob")
    assert _copy(sealed, opened.h, "doc-3", [eid]).status_code == 201
    first = _top(pool)
    sealed.reach.permit(ENTRIES, eid, 10, 10)                     # now only its owner, alice, may open it
    top = _top(pool)
    r = _copy(sealed, opened.h, "doc-3", [sealed.entry])
    assert r.status_code == 403
    assert _since(pool, top) == [] and _top(pool) == top >= first      # nothing saved; the first entry stays
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.access_index WHERE copy_ref = :c", c="%s doc-3" % sealed.site["app"]) == 1


def test_a_second_view_of_the_same_copy_makes_a_new_entry(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    assert _copy(sealed, opened.h, "rpt-4", [sealed.entry]).status_code == 201
    r = _copy(sealed, opened.h, "rpt-4", [sealed.entry], "cached")
    assert r.status_code == 201 and r.json()["rechecked"] == 0
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.access_index WHERE copy_ref = :c", c="%s rpt-4" % sealed.site["app"]) == 2


def test_one_call_names_one_teams_records(sealed, pool):
    other = sealed.reach.record("In team B", "bea", ENTRIES, 30, 30)          # bea's team is B; dana is in A and B
    opened = sealed.opened(sealed.site, "dana")
    top = _top(pool)
    assert _copy(sealed, opened.h, "rpt-5", [sealed.entry, other]).status_code == 400
    assert _since(pool, top) == []


def test_only_an_application_acting_for_a_person_may_call_it(sealed, world):
    assert _copy(sealed, world.h("alice"), "rpt-6", [sealed.entry]).status_code == 403
    assert _copy(sealed, sealed.site["h"], "rpt-6", [sealed.entry]).status_code == 403
    assert _copy(sealed, sealed.named(sealed.site, "alice"), "rpt-6", [sealed.entry]).status_code == 403   # no session


def test_the_route_works_in_read_only_mode(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    with _read_only(pool):
        assert _copy(sealed, opened.h, "rpt-7", [sealed.entry], "print").status_code == 201


def test_the_route_works_under_the_write_lock_while_writes_are_refused(sealed, pool, cfg):
    """R107 (10), R115 (3): the route records reads and changes no customer data, so it is open under the lock; the same
    application's write is refused, and the entry is saved just the same."""
    from conftest import open_write_lock
    from oap import writelock
    opened = sealed.opened(sealed.site, "alice")
    open_write_lock(cfg, "now")
    try:
        top = _top(pool)
        r = _copy(sealed, opened.h, "rpt-lock", [sealed.entry], "document")
        assert r.status_code == 201, r.text
        assert [x["category"] for x in _since(pool, top, "read.copy")] == ["read.copy"]
        w = sealed.client.post(ENTRIES, json={"title": "Not while locked"}, headers=opened.h)
        assert w.status_code == 403 and writelock.LOCKED_MESSAGE in w.text, w.text
    finally:
        open_write_lock(cfg)


def test_an_ended_application_session_saves_nothing(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    sealed.end_platform_session(opened.cookie, "revoked_at = now()")
    top = _top(pool)
    assert _copy(sealed, opened.h, "rpt-8", [sealed.entry]).status_code == 403
    assert _since(pool, top) == []


@pytest.mark.parametrize("body", ({"copy": "", "access": "report", "records": [{"kind": "entries", "id": 1}]},
                                  {"copy": "a b", "access": "report", "records": [{"kind": "entries", "id": 1}]},
                                  {"copy": "x", "access": "view", "records": [{"kind": "entries", "id": 1}]},
                                  {"copy": "x", "access": "report", "records": []},
                                  {"copy": "x", "access": "report", "records": [{"kind": "experiments", "id": 1}]},
                                  {"copy": "x", "access": "report", "records": [{"kind": "entries", "id": "one"}]}))
def test_a_body_that_isnt_one_answers_400(sealed, body):
    opened = sealed.opened(sealed.site, "alice")
    assert sealed.client.post(RECORDS, json=body, headers=opened.h).status_code == 400
