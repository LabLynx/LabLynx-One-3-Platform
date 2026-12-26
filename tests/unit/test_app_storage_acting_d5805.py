# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server
"""Shared app storage (3.0.3, D.5805, R3 and R4): a program reading and writing a person's app records on that person's
behalf. The 'acting' case with a real person named, not an application's key alone (that one is in
test_app_storage_d5805.py).

An installed application holds storage:samples:read and :write. alice signs in to team A and opens an application session
for it; the application's server then sends its key with X-OAP-Act-For alice, X-OAP-Act-Team A and the session token.

  1  acting for alice in team A it adds, lists, reads, changes and exports team A's records; the record says alice made it,
     the audit row names the change, and each read leaves its access entry.
  2  across teams it is refused: naming team B (a team alice is not in) in the session header, or team=B on the route, or
     a team B record's number, gets nothing of team B; dana, in both teams, reads team B through a site-scope key (her own
     reach) and, through a team-scope key opened in team A, gets nothing of team B.
  3  with no application session the key naming alice reads nothing (the closed-route answer), and a second application
     holding no storage permission is refused even with an open session.

Scratch database only; nothing here reaches a live installation."""
import pytest

from oap.appstore import store as S

from test_acting_reads import IDENTITY, Sealed
from test_charter_v12_gaps import ACT_FOR, ACT_TEAM

COLL = "samples"
PERMS = (IDENTITY, S.permission(COLL, "read"), S.permission(COLL, "write"))


@pytest.fixture(scope="module")
def setup(client, cfg, pool, world, tmp_path_factory):
    sealed = Sealed(client, cfg, pool, world, tmp_path_factory.mktemp("web"))
    app = sealed.install("site", permissions=PERMS)
    bare = sealed.install("site", permissions=(IDENTITY,))
    sealed.team_app = sealed.install("team", permissions=PERMS)
    return sealed, app, bare


def url(app, tail="/records"):
    return "/api/v2/apps/%s/collections/%s%s" % (app["app"], COLL, tail)


def _audit(pool, rec_id, category):
    with pool.tx() as tx:
        return tx.all("SELECT actor_user_id, team_id, detail FROM oap.audit_events WHERE category = :c AND record_id = :r "
                      "ORDER BY id", c=category, r=rec_id)


def _access(pool, rec_id):
    with pool.tx() as tx:
        return tx.val("SELECT count(*) FROM oap.access_index WHERE kind_id = :k AND record_id = :r", k=S.APP_RECORD_KIND,
                      r=rec_id)


def test_1_acting_for_a_person_reads_and_writes_that_persons_team_records(setup):
    sealed, app, _ = setup
    c, a = sealed.client, sealed.a
    opened = sealed.opened(app, "alice")
    alice = sealed.reach.uid("alice")
    r = c.post(url(app), params={"team": a}, json={"content": {"name": "acted-1", "ph": 6}}, headers=opened.h)
    assert r.status_code == 201, r.text
    rec = r.json()
    assert rec["team"] == a and rec["created_by"] == alice          # made as alice, not as the key's owner
    rows = _audit(sealed.pool, rec["id"], "app_record.create")
    assert len(rows) == 1 and rows[0]["detail"]["changes"]["name"] == [None, "acted-1"]
    before = _access(sealed.pool, rec["id"])
    listed = c.get(url(app), params={"team": a}, headers=opened.h)
    assert listed.status_code == 200, listed.text
    assert rec["id"] in [x["id"] for x in listed.json()["records"]]
    assert all(x["team"] == a for x in listed.json()["records"])
    one = c.get(url(app, "/records/%d" % rec["id"]), params={"team": a}, headers=opened.h)
    assert one.status_code == 200 and one.json()["content"]["ph"] == 6
    changed = c.patch(url(app, "/records/%d" % rec["id"]), params={"team": a}, headers=opened.h,
                      json={"content": {"name": "acted-1", "ph": 7}, "version": 1})
    assert changed.status_code == 200 and changed.json()["updated_by"] == alice
    exported = c.get(url(app, "/export"), params={"team": a}, headers=opened.h)
    assert exported.status_code == 200 and rec["id"] in [x["id"] for x in exported.json()["records"]]
    assert _access(sealed.pool, rec["id"]) >= before + 3            # list, read, export: each names the record
    # the team is the session's team when the route names none
    assert c.get(url(app), headers=opened.h).status_code == 200


def test_2_acting_is_refused_across_teams(setup):
    sealed, app, _ = setup
    c, a, b = sealed.client, sealed.a, sealed.b
    # a record of team B, made by bea's own key
    rb = c.post(url(app), params={"team": b}, json={"content": {"name": "B-only"}}, headers=sealed.world.h("bea"))
    assert rb.status_code == 201, rb.text
    rb = rb.json()
    alice = sealed.opened(app, "alice")
    # team B in the session header: alice is not in B, so the session does not cover it and nothing is read
    h = dict(alice.h, **{ACT_TEAM: str(b)})
    for path in (url(app), url(app, "/records/%d" % rb["id"]), url(app, "/export")):
        r = c.get(path, params={"team": b}, headers=h)
        assert r.status_code in (403, 404), (path, r.status_code)
        assert "B-only" not in r.text
    # team B on the route with team A in the header: not found, never forbidden
    for path in (url(app), url(app, "/records/%d" % rb["id"]), url(app, "/export")):
        r = c.get(path, params={"team": b}, headers=alice.h)
        assert r.status_code == 404, (path, r.status_code)
    # team B's record by number inside team A: not found
    r = c.get(url(app, "/records/%d" % rb["id"]), params={"team": a}, headers=alice.h)
    assert r.status_code == 404
    r = c.patch(url(app, "/records/%d" % rb["id"]), params={"team": a}, headers=alice.h,
                json={"content": {"name": "taken"}, "version": 1})
    assert r.status_code == 404
    r = c.post(url(app), params={"team": b}, json={"content": {"name": "planted"}}, headers=alice.h)
    assert r.status_code == 404
    # dana belongs to A and B. A site-scope key keeps her memberships, so acting for her it reads team B as she would
    # herself; a team-scope key confines her to team A, and team B's records are then not found
    dana = sealed.opened(app, "dana")
    r = c.get(url(app), params={"team": b}, headers=dana.h)
    assert r.status_code == 200 and rb["id"] in [x["id"] for x in r.json()["records"]], r.text
    team_app = sealed.team_app
    rb2 = c.post(url(team_app), params={"team": b}, json={"content": {"name": "B-team-app"}}, headers=sealed.world.h("bea"))
    assert rb2.status_code == 201, rb2.text
    dana_t = sealed.opened(team_app, "dana")
    for path in (url(team_app), url(team_app, "/records/%d" % rb2.json()["id"]), url(team_app, "/export")):
        r = c.get(path, params={"team": b}, headers=dana_t.h)
        assert r.status_code == 404, (path, r.status_code, r.text)
    r = c.get(url(team_app, "/records/%d" % rb2.json()["id"]), params={"team": a}, headers=dana_t.h)
    assert r.status_code == 404
    listed = c.get(url(team_app), params={"team": a}, headers=dana_t.h)
    assert listed.status_code == 200 and rb2.json()["id"] not in [x["id"] for x in listed.json()["records"]]
    # and team B's record is unchanged
    with sealed.pool.tx() as tx:
        assert tx.val("SELECT version FROM oap.app_records WHERE id = :i", i=rb["id"]) == 1


def test_3_no_session_or_no_permission_reads_nothing(setup):
    sealed, app, bare = setup
    c, a = sealed.client, sealed.a
    named = sealed.named(app, "alice")                              # the key naming alice with no session
    r = c.get(url(app), params={"team": a}, headers=named)
    assert r.status_code == 403
    assert '"records"' not in r.text
    opened = sealed.opened(bare, "alice")                           # an open session, no storage permission
    r = c.get("/api/v2/apps/%s/collections/%s/records" % (bare["app"], COLL), params={"team": a}, headers=opened.h)
    assert r.status_code == 403 and S.NOT_APPROVED in r.text
    # nor does it reach the first application's collection
    r = c.get(url(app), params={"team": a}, headers=opened.h)
    assert r.status_code == 403
