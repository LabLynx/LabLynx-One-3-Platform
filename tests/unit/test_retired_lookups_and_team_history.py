# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives statuses, categories and records through the Compatibility API (Charter Article 8), whose paths, bodies and fields are eLabFTW's names; the audit log read is the platform's own route
"""A retired status stays readable, and a team's history is read in pages.

  * GET /api/v2/teams/{id}/experiments_status with state=all also lists the team's retired statuses and categories,
    archived or deleted, each marked retired. Without it, the answer is the live rows only, as on 2.x.
  * GET /api/v2/oap/audit takes target, an exact field name. Its team filter also finds a record's events by the
    record's team, so a row copied from 2.x, which carries no team, is found. Who reads what is unchanged.

Rows copied from 2.x are planted the way the import writes them: through the chain's own append, with no team."""
import json

import pytest

from oap.auth import apikeys
from oap.db import jsonb

STATUS = "/api/v2/teams/%s/experiments_status"
CATEGORY = "/api/v2/teams/%s/experiments_categories"
AUDIT = "/api/v2/oap/audit"


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rstrip("/").rsplit("/", 1)[1])


def _lookup(client, h, path, name):
    return _id(client.post(path % "current", json={"name": name, "color": "29AEB9"}, headers=h))


def _record(client, h, title):
    return _id(client.post("/api/v2/experiments", json={"title": title}, headers=h))


def _rid(pool, eid):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT rid FROM oap.records WHERE kind_id = 1 AND id = :i", i=eid)


def _imported(pool, eid, target, new, old=None):
    """A history row as the import from 2.x writes it: origin elabftw-import, an original date, no team."""
    payload = {"actor_kind": "system", "category": "record.update", "kind_id": 1, "record_id": eid,
               "rid": _rid(pool, eid), "target": target, "new_value": str(new), "origin": "elabftw-import",
               "orig_at": "2026-01-05T10:00:00+00:00"}
    if old is not None:
        payload["old_value"] = str(old)
    with pool.tx() as tx:
        aid = tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))", p=jsonb(payload))
        assert tx.val("SELECT team_id FROM oap.audit_events WHERE id = :i", i=aid) is None
    return aid


def _key_for_admin_of(world, cfg, pool, team, who):
    """A team admin of the given team, made once for this file."""
    if who in world.keys:
        return {"Authorization": world.keys[who]}
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, 'Other', 'Admin', true) "
                     "RETURNING id", e=who + "@example.com")
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, true)", u=uid, t=team)
        _kid, world.keys[who] = apikeys.create(tx, pepper, uid, team, who, can_write=True)
    return {"Authorization": world.keys[who]}


# --------------------------------------------------------------------------------- a retired status
@pytest.fixture(scope="module")
def retired(client, world):
    """A status a record moved onto before it was archived, one deleted, and one archived category, in team A."""
    h = world.h("admin")
    moved_onto = _lookup(client, h, STATUS, "Retired after use")
    deleted = _lookup(client, h, STATUS, "Deleted status")
    live = _lookup(client, h, STATUS, "Still live")
    category = _lookup(client, h, CATEGORY, "Archived category")
    eid = _record(client, world.h("alice"), "moves onto a status that is then retired")
    assert client.patch("/api/v2/experiments/%d" % eid, json={"status": moved_onto}, headers=world.h("alice")).status_code == 200
    assert client.patch(STATUS % "current" + "/%d" % moved_onto, json={"state": 2}, headers=h).status_code == 200
    assert client.delete(STATUS % "current" + "/%d" % deleted, headers=h).status_code == 204
    assert client.patch(CATEGORY % "current" + "/%d" % category, json={"state": 2}, headers=h).status_code == 200
    return {"moved_onto": moved_onto, "deleted": deleted, "live": live, "category": category, "record": eid}


def test_without_state_all_a_status_list_holds_live_rows_only(client, world, retired):
    rows = client.get(STATUS % world.teams["A"], headers=world.h("alice")).json()
    ids = [x["id"] for x in rows]
    assert retired["live"] in ids
    assert retired["moved_onto"] not in ids and retired["deleted"] not in ids
    assert all(x["state"] == 1 and "retired" not in x for x in rows)       # the answer 2.x gives, field for field


def test_with_state_all_a_retired_status_is_listed_and_marked_retired(client, world, retired):
    plain = client.get(STATUS % world.teams["A"], headers=world.h("alice")).json()
    rows = client.get(STATUS % world.teams["A"], params={"state": "all"}, headers=world.h("alice")).json()
    by_id = {x["id"]: x for x in rows}
    assert by_id[retired["moved_onto"]]["retired"] == 1 and by_id[retired["moved_onto"]]["state"] == 2
    assert by_id[retired["deleted"]]["retired"] == 1 and by_id[retired["deleted"]]["state"] == 3
    assert by_id[retired["live"]]["retired"] == 0
    assert by_id[retired["moved_onto"]]["title"] == "Retired after use"
    # every live row is still there, first and in its own order, with the same fields and one more
    assert [x["id"] for x in rows][:len(plain)] == [x["id"] for x in plain]
    assert [dict(x, retired=0) for x in plain] == rows[:len(plain)]
    assert all(x["retired"] == 1 for x in rows[len(plain):])


def test_with_state_all_a_retired_category_is_listed_too(client, world, retired):
    rows = client.get(CATEGORY % "current", params={"state": "all"}, headers=world.h("alice")).json()
    assert {x["id"]: x["retired"] for x in rows}.get(retired["category"]) == 1
    assert retired["category"] not in [x["id"] for x in client.get(CATEGORY % "current", headers=world.h("alice")).json()]


def test_the_records_history_move_names_the_retired_status(client, world, retired):
    h = world.h("alice")
    log = client.get("/api/v2/experiments/%d" % retired["record"], headers=h).json()["changelog"]
    move = next(e for e in log if e["target"] == "status")
    named = {str(x["id"]): x["title"] for x in client.get(STATUS % "current", params={"state": "all"}, headers=h).json()}
    assert named.get(move["content"]) == "Retired after use"
    assert move["content"] not in {str(x["id"]) for x in client.get(STATUS % "current", headers=h).json()}


def test_state_all_lists_no_other_teams_retired_row(client, world, pool, retired):
    with pool.tx() as tx:
        other = tx.val("INSERT INTO oap.statuses (lookup_group, team_id, title, state) VALUES (1, :t, 'B retired', 2) "
                       "RETURNING id", t=world.teams["B"])
    rows = client.get(STATUS % world.teams["A"], params={"state": "all"}, headers=world.h("alice")).json()
    assert other not in [x["id"] for x in rows]
    assert other in [x["id"] for x in client.get(STATUS % "current", params={"state": "all"}, headers=world.h("bea")).json()]


@pytest.mark.parametrize("params", ({}, {"state": "all"}), ids=("live", "state all"))
def test_a_caller_who_may_not_read_the_teams_lookups_is_refused_either_way(client, world, retired, params):
    r = client.get(STATUS % world.teams["A"], params=params, headers=world.h("bea"))
    assert r.status_code == 403
    assert "Retired" not in r.text


def test_any_other_state_reads_as_no_state(client, world, retired):
    h = world.h("alice")
    plain = client.get(STATUS % "current", headers=h).json()
    assert client.get(STATUS % "current", params={"state": "2"}, headers=h).json() == plain


# --------------------------------------------------------------------------- a team's history
@pytest.fixture(scope="module")
def history(client, world, pool, retired):
    """Two of team A's records with status moves made here and copied from 2.x, and one of team B's."""
    h = world.h("alice")
    a1, a2 = _record(client, h, "history one"), _record(client, h, "history two")
    s = retired["live"]
    for eid in (a1, a2):
        assert client.patch("/api/v2/experiments/%d" % eid, json={"status": s}, headers=h).status_code == 200
        client.patch("/api/v2/experiments/%d" % eid, json={"title": "renamed %d" % eid}, headers=h)
    imported = [_imported(pool, a1, "status", 7), _imported(pool, a1, "status", 8, 7), _imported(pool, a2, "status", 9),
                _imported(pool, a2, "title", "old title")]
    b1 = _record(client, world.h("bea"), "team B's record")
    b_imported = _imported(pool, b1, "status", 5)
    return {"team_a": (a1, a2, retired["record"]), "imported": imported, "b1": b1, "b_imported": b_imported}


def _pages(client, h, **params):
    """Every page of the audit log read, following next; the pages and the calls it took."""
    events, calls, cursor = [], 0, None
    while True:
        r = client.get(AUDIT, params=dict(params, **({"cursor": cursor} if cursor else {})), headers=h)
        assert r.status_code == 200, r.text
        calls += 1
        events += r.json()["events"]
        cursor = r.json()["next"]
        if not cursor:
            return events, calls


def _changelog_status_moves(client, h, eids):
    out = set()
    for eid in eids:
        r = client.get("/api/v2/oap/entries/%d/changelog" % eid, params={"limit": 1000}, headers=h)
        assert r.status_code == 200, r.text
        out |= {e["id"] for e in r.json()["entries"] if e["target"] == "status"}
    return out


def test_team_and_target_return_every_status_move_of_the_teams_records_imported_included(client, world, history):
    h = world.h("sys")
    events, calls = _pages(client, h, team=world.teams["A"], target="status", limit=2)
    ids = {e["id"] for e in events}
    assert calls > 1                                       # it really was read in pages
    assert len(ids) == len(events)                         # no row twice across pages
    assert set(history["imported"][:3]) <= ids             # rows copied from 2.x, which carry no team
    assert history["imported"][3] not in ids               # a title change is not a status move
    assert history["b_imported"] not in ids                # another team's record
    assert all(e["target"] == "status" for e in events)
    assert ids == _changelog_status_moves(client, world.h("admin"), history["team_a"])     # the same as one read per record


def test_the_team_filter_alone_finds_imported_rows_by_their_records_team(client, world, history):
    events, _ = _pages(client, world.h("sys"), team=world.teams["A"], limit=1000)
    ids = {e["id"] for e in events}
    assert set(history["imported"]) <= ids and history["b_imported"] not in ids


def test_a_team_admin_reads_their_own_teams_history_the_same(client, world, history):
    mine, _ = _pages(client, world.h("admin"), team=world.teams["A"], target="status", limit=3)
    every, _ = _pages(client, world.h("sys"), team=world.teams["A"], target="status", limit=3)
    assert [e["id"] for e in mine] == [e["id"] for e in every]


def test_a_team_admin_of_another_team_reads_none_of_them(client, world, cfg, pool, history):
    h = _key_for_admin_of(world, cfg, pool, world.teams["B"], "badmin")
    events, _ = _pages(client, h, team=world.teams["A"], target="status", limit=1000)
    assert events == []
    everything, _ = _pages(client, h, limit=1000)
    assert not set(history["imported"]) & {e["id"] for e in everything}
    # and their own team's copied row, which carries no team, is theirs
    assert history["b_imported"] in {e["id"] for e in _pages(client, h, team=world.teams["B"], target="status")[0]}


def test_a_site_administrator_reads_all_of_them(client, world, history):
    events, _ = _pages(client, world.h("sys"), target="status", limit=1000)
    ids = {e["id"] for e in events}
    assert set(history["imported"][:3]) | {history["b_imported"]} <= ids


def test_target_is_an_exact_field_name(client, world, history):
    h = world.h("sys")
    assert _pages(client, h, team=world.teams["A"], target="stat")[0] == []
    assert _pages(client, h, team=world.teams["A"], target="STATUS")[0] == []
    titles, _ = _pages(client, h, team=world.teams["A"], target="title")
    assert history["imported"][3] in {e["id"] for e in titles} and all(e["target"] == "title" for e in titles)


def test_a_target_too_long_is_refused(client, world):
    r = client.get(AUDIT, params={"target": "x" * 201}, headers=world.h("sys"))
    assert r.status_code == 400 and "target" in r.text


def test_a_copied_row_still_says_where_it_came_from(client, world, history):
    events, _ = _pages(client, world.h("sys"), team=world.teams["A"], target="status", limit=1000)
    row = next(e for e in events if e["id"] == history["imported"][1])
    assert (row["origin"], row["team_id"], row["new_value"], row["old_value"]) == ("elabftw-import", None, "8", "7")
    assert row["orig_at"] and json.dumps(row)
