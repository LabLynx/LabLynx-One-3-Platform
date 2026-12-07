# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: any (the Platform's own unit test, on its scratch database; touches no application)
"""GET /api/v2/oap/{kind}/field-names (X-97): the field names of an area in every team, with record counts, for a site
administrator (LabLynx.One's Field Rename and Merge report across teams, #99 R16, work list D.2935).

(1) A site administrator, acting through an application, gets every team's field names with how many records use each.
(2) The answer holds names and counts and NEVER a value, a type or a record number.
(3) Nobody else gets it: a team administrator, a member, an application's key naming nobody.
(4) Every successful run is one audit entry (read.field_names) with the person and the application session; a refused run
    leaves none; if the entry can't be saved nothing is returned.
(5) Each rule is proved able to fail: the checks below are run against a version with one fault planted (a value leaks, a
    team administrator is let in, the run is not recorded) and each must catch it.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import json

import pytest

from oap.audit import writer as audit_writer
from oap.records import field_names

from test_acting_reads import ENTRIES, Sealed, sealed  # noqa: F401  (sealed is a fixture)
from test_charter_v11_gaps import _rows, _top

URL = "/api/v2/oap/entries/field-names"
SECRET = "SECRETVALUE-zq7731"
ALLOWED = {"name", "records", "teams"}
ALLOWED_TEAM = {"id", "name", "records"}


@pytest.fixture(scope="module")
def planted(sealed, pool):
    """Two teams' records carrying the same field name, and one field in one team only. Every value is the secret."""
    reach = sealed.reach
    one = reach.record("fn-a", "alice", ENTRIES, 10, 10)
    two = reach.record("fn-a2", "alice", ENTRIES, 10, 10)
    three = reach.record("fn-b", "bea", ENTRIES, 10, 10)
    meta = lambda *names: json.dumps({"extra_fields": {n: {"type": "text", "value": SECRET} for n in names}})  # noqa: E731
    with pool.tx() as tx:
        for rid_id, names in ((one, ("Zq Shared", "Zq Only A")), (two, ("Zq Shared",)), (three, ("Zq Shared",))):
            tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb) WHERE kind_id = 1 AND id = :i", m=meta(*names), i=rid_id)
    return {"a": sealed.a, "b": sealed.b}


def _sys(sealed, world):
    """The site administrator (a member of Team C only) in an open application session."""
    return sealed.opened(sealed.site, "sys", team=world.teams["C"])


def _count_by_team(answer, name):
    f = [x for x in answer["fields"] if x["name"] == name]
    assert len(f) == 1, "field %r appears %d times" % (name, len(f))
    return f[0]["records"], {t["id"]: t["records"] for t in f[0]["teams"]}


def check_report(sealed, world, planted, get):
    """The rules of (1) and (2), against whatever `get(headers)` answers for a site administrator."""
    opened = _sys(sealed, world)
    r = get(opened.h)
    assert r.status_code == 200, r.text
    assert SECRET not in r.text, "a value was sent"
    answer = r.json()
    assert set(answer) == {"fields"}
    for f in answer["fields"]:
        assert set(f) == ALLOWED, "a field entry carries more than names and counts: %s" % sorted(f)
        for t in f["teams"]:
            assert set(t) == ALLOWED_TEAM, "a team entry carries more than names and counts: %s" % sorted(t)
    total, by_team = _count_by_team(answer, "Zq Shared")
    assert total == 3 and by_team == {planted["a"]: 2, planted["b"]: 1}
    assert _count_by_team(answer, "Zq Only A") == (1, {planted["a"]: 1})
    return answer


def _get(sealed):
    return lambda h: sealed.client.get(URL, headers=h)


def test_a_site_administrator_sees_every_teams_field_names_and_counts_and_no_value(sealed, world, planted):
    check_report(sealed, world, planted, _get(sealed))


def check_refused(sealed, pool, who):
    opened = sealed.opened(sealed.site, who)
    top = _top(pool)
    r = sealed.client.get(URL, headers=opened.h)
    assert r.status_code == 403 and '"fields":' not in r.text, "%s was let in (%d)" % (who, r.status_code)
    assert _rows(pool, "id > :t AND category = :c", t=top, c=field_names.CATEGORY) == []


@pytest.mark.parametrize("who", ["alice", "bea", "dora", "admin"])
def test_nobody_but_a_site_administrator_gets_it(sealed, planted, pool, who):
    check_refused(sealed, pool, who)


def test_an_application_key_naming_nobody_gets_nothing(sealed, planted):
    r = sealed.client.get(URL, headers=sealed.site["h"])
    assert r.status_code in (401, 403) and '"fields":' not in r.text


def check_recorded(sealed, world, pool):
    opened = _sys(sealed, world)
    top = _top(pool)
    assert sealed.client.get(URL, headers=opened.h).status_code == 200
    assert sealed.client.get(URL, headers=opened.h).status_code == 200
    rows = _rows(pool, "id > :t AND category = :c", t=top, c=field_names.CATEGORY)
    assert len(rows) == 2, "%d entries for two runs" % len(rows)
    for row in rows:
        assert row["actor_user_id"] == sealed.reach.uid("sys")
        d = row["detail"]
        assert d["app_session"] == opened.row(pool)["id"] and d["route"] == "GET /api/v2/oap/{kind}/field-names"
        assert d["fields"] >= 2 and d["teams"] >= 2
        assert SECRET not in json.dumps(d) and "Zq Shared" not in json.dumps(d)


def test_every_successful_run_is_one_audit_entry(sealed, world, planted, pool):
    check_recorded(sealed, world, pool)


def test_if_the_entry_cant_be_saved_nothing_is_returned(sealed, world, planted, monkeypatch):
    opened = _sys(sealed, world)

    def broken(*a, **k):
        raise RuntimeError("the chain is closed")
    monkeypatch.setattr(audit_writer, "write", broken)
    try:
        r = sealed.client.get(URL, headers=opened.h)
    except RuntimeError:
        return                                     # the server's error reached the test client: nothing was answered
    assert r.status_code >= 500 and '"fields":' not in r.text


# ------------------------------------------------------------------------------------- (5) a planted fault is caught
def test_a_planted_value_leak_is_caught(sealed, world, planted, monkeypatch):
    real = field_names.read

    def leaky(tx, p, actor, kind, audit):
        out = real(tx, p, actor, kind, audit)
        for f in out["fields"]:
            f["sample"] = SECRET
        return out
    monkeypatch.setattr(field_names, "read", leaky)
    with pytest.raises(AssertionError):
        check_report(sealed, world, planted, _get(sealed))


def test_a_planted_non_administrator_is_caught(sealed, planted, pool, monkeypatch):
    monkeypatch.setattr(field_names, "allowed", lambda p: not p.job)       # the fault: a team administrator is let in
    with pytest.raises(AssertionError):
        check_refused(sealed, pool, "dora")


def test_a_planted_unrecorded_run_is_caught(sealed, world, planted, pool, monkeypatch):
    monkeypatch.setattr(audit_writer, "write", lambda *a, **k: None)       # the fault: the run leaves no entry
    with pytest.raises(AssertionError):
        check_recorded(sealed, world, pool)
