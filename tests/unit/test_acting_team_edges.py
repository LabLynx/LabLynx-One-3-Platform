# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""What the build found that the first tests did not name, all about where a team-scope key stops.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import pytest

from oap.auth import principal as P
from oap.perms import engine

from test_acting_team_and_actions import ENTRIES, ITEMS, NO_SUCH_ID, Reach, _next
from test_charter_v11_gaps import _application_key, _top
from test_acting_second_review import _failed_update, _last_report
from test_charter_v12_gaps import MAKE_KEY, _fingerprint
from test_packages_api import report


@pytest.fixture(scope="module")
def reach(client, cfg, pool, world):
    return Reach(client, cfg, pool, world)


def test_a_link_cannot_carry_another_teams_record_in_with_it(client, pool, reach):
    """Linking with action duplicate also copies the target's own links, and those were never looked at."""
    a_item = reach.record(_next("A's item"), "alice", ITEMS, 40, 40)
    b_item = reach.record(_next("B's item"), "bea", ITEMS, 10, 10)
    other_a = reach.record(_next("A's other item"), "alice", ITEMS, 40, 40)
    with pool.tx() as tx:
        for target in (b_item, other_a):
            tx.run("INSERT INTO oap.record_links (from_rid, to_rid, created_by) "
                   "SELECT f.rid, t.rid, f.owner_id FROM oap.records f, oap.records t "
                   "WHERE f.kind_id = 2 AND f.id = :f AND t.kind_id = 2 AND t.id = :t", f=a_item, t=target)
    eid = reach.record(_next("Dana's in A"), "alice", ENTRIES, 40, 40)
    r = client.post("%s/%d/items_links/%d" % (ENTRIES, eid, a_item), json={"action": "duplicate"}, headers=reach.acting(reach.team_key, "dana"))
    assert r.status_code == 201, r.text
    with pool.tx() as tx:
        teams = tx.all("SELECT DISTINCT t.team_id FROM oap.record_links l JOIN oap.records f ON f.rid = l.from_rid "
                       "JOIN oap.records t ON t.rid = l.to_rid WHERE f.kind_id = 1 AND f.id = :e", e=eid)
    assert [t["team_id"] for t in teams] == [reach.cast.a]


def _rows_allowed(pool, who, kind_id=1):
    cond, params = engine.list_filter(who, engine.READ)
    with pool.tx() as tx:
        return {r["id"] for r in tx.all("SELECT r.id FROM oap.records r WHERE r.kind_id = :k AND " + cond, k=kind_id, **params)}


def test_the_rule_in_memory_and_the_rule_in_a_list_agree_for_a_confined_request(pool, reach):
    """A record's team stops a confined request in both renderings of the rule, or the two would disagree."""
    eid_a = reach.record(_next("Open in A"), "alice", ENTRIES, 40, 40)
    eid_b = reach.record(_next("Open in B"), "bea", ENTRIES, 40, 40)
    who = P.Principal(user_id=reach.uid("dana"), team_id=reach.cast.a, member_teams=frozenset((reach.cast.a,)), only_team=reach.cast.a)
    free = P.Principal(user_id=reach.uid("dana"), team_id=reach.cast.a, member_teams=frozenset((reach.cast.a,)))
    allowed = _rows_allowed(pool, who)
    assert eid_a in allowed and eid_b not in allowed
    assert eid_b in _rows_allowed(pool, free)
    halves, params = engine.reach(who, engine.READ)
    with pool.tx() as tx:
        seen = {r["id"] for half in halves for r in tx.all("SELECT r.id FROM oap.records r WHERE r.kind_id = 1 AND " + half, **params)}
    assert seen == allowed
    for eid, wanted in ((eid_a, True), (eid_b, False)):
        with pool.tx() as tx:
            row = tx.one("SELECT owner_id, team_id, canread_base, canwrite_base, canbook_base, state FROM oap.records WHERE kind_id = 1 AND id = :i", i=eid)
        assert engine.check(who, dict(row, access=()), engine.READ) is wanted


def test_a_key_remade_with_no_permissions_loses_what_the_last_one_had(client, pool, reach):
    """Left out means none, so what an earlier key was approved for does not come back with a new one."""
    app = _next("again")
    made = client.post(MAKE_KEY, json={"app": app, "scope": "site", "name": "first", "permissions": ["api:entries.write"]}, headers=reach.cast.keeper["h"])
    assert made.status_code == 201, made.text
    h = reach.acting({"h": {"Authorization": made.json()["key"]}}, "alice")
    assert client.post(ENTRIES, json={"title": "Allowed"}, headers=h).status_code == 201
    with pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE id = :k", k=made.json()["id"])
    again = client.post(MAKE_KEY, json={"app": app, "scope": "site", "name": "second"}, headers=reach.cast.keeper["h"])
    assert again.status_code == 201, again.text
    top = _top(pool)
    h = reach.acting({"h": {"Authorization": again.json()["key"]}}, "alice")
    assert client.post(ENTRIES, json={"title": "Refused"}, headers=h).status_code == 403
    assert _top(pool) == top


def test_a_package_that_was_only_approved_gives_an_acting_key_nothing(client, cfg, pool, reach):
    """The approval is for a package nobody has asked to run, so it is not a way past making the key."""
    app = _next("approved-only")
    key = _application_key(pool, cfg, reach.cast.a, app, ("api:entries.write",))
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.wanted WHERE app = :a", a=app)
        tx.run("UPDATE oap.key_limits SET act_for_scope = 'site' WHERE api_key_id = :k", k=key["id"])
    assert client.post(ENTRIES, json={"title": "No"}, headers=reach.acting(key, "alice")).status_code == 403


def test_a_key_taken_after_all_stops_showing_as_a_failure(client, pool, world, reach):
    """A failed key report shows because nothing else can. Once a later one says the key was taken, it has nothing left to say."""
    app, first, second, host_h = _failed_update(client, world, pool, reach)
    assert report(client, host_h["Authorization"], app, first, action="update", result="failed", step="key").status_code == 201
    assert report(client, host_h["Authorization"], app, first, action="update", step="key").status_code == 201
    last = _last_report(client, world, app)
    assert (last["sha256"], last["result"], last["step"]) == (second["sha256"], "failed", "health"), last


# Each place a person's own session can send an id no table can hold, as (name, method, path, body), with {n} for the id and
# {e} for one of their records. The code is shared with acting, so the session's answer moves too, and only from a 500.
TOO_BIG = 2 ** 40
SESSION_SENDS = (("template", "POST", ENTRIES, {"title": "x", "template": "{n}"}), ("category-new", "POST", ENTRIES, {"title": "x", "category": "{n}"}),
                 ("status-new", "POST", ENTRIES, {"title": "x", "status": "{n}"}), ("category-change", "PATCH", ENTRIES + "/{e}", {"category": "{n}"}),
                 ("status-change", "PATCH", ENTRIES + "/{e}", {"status": "{n}"}),
                 ("target", "POST", ENTRIES + "/{e}/request_actions", {"target_userid": "{n}", "target_action": 10}),
                 ("link-target", "POST", ENTRIES + "/{e}/items_links/{n}", None), ("record-change", "PATCH", ENTRIES + "/{n}", {"title": "x"}),
                 ("record-comment", "POST", ENTRIES + "/{n}/comments", {"comment": "x"}), ("record-read", "GET", ENTRIES + "/{n}", None),
                 ("list-entry", "PATCH", "/api/v2/teams/current/experiments_status/{n}", {"title": "x"}))


def _with(value, number, eid):
    if isinstance(value, dict):
        return {k: _with(v, number, eid) for k, v in value.items()}
    if value == "{n}":
        return number
    return value.format(n=number, e=eid) if isinstance(value, str) else value


@pytest.mark.parametrize("name, method, path, body", SESSION_SENDS, ids=[c[0] for c in SESSION_SENDS])
def test_a_session_gets_the_answer_for_something_that_does_not_exist(pool, reach, name, method, path, body):
    """Not a server error, and no new answer either: exactly what the same request gets for an id that fits and has no row."""
    eid = reach.record(_next("Hers"), "alice", ENTRIES, 30, 30)
    top = _top(pool)

    def send(number):
        return reach.cast.by_session("alice", method, _with(path, number, eid), json=_with(body, number, eid))
    big, missing = send(TOO_BIG), send(NO_SUCH_ID)
    assert 400 <= big.status_code < 500, big.text
    assert _fingerprint(big) == _fingerprint(missing)
    assert _top(pool) == top


@pytest.mark.parametrize("value", (TOO_BIG, -TOO_BIG), ids=("too-big", "too-small"))
def test_an_order_no_column_can_hold_is_refused(client, pool, world, reach, value):
    sid = client.post("/api/v2/teams/%d/experiments_status" % reach.cast.a, json={"name": _next("Ordered")}, headers=world.h("admin"))
    url = sid.headers["location"].split("/oap", 1)[-1] if "/oap/api" in sid.headers["location"] else sid.headers["location"]
    url = url[url.index("/api/v2/"):]
    top = _top(pool)
    r = client.patch(url, json={"ordering": value}, headers=reach.acting(reach.site_key, "admin"))
    assert r.status_code == 400, r.text
    assert _top(pool) == top
