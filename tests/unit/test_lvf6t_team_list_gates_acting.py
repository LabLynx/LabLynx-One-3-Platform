# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#64 LVF6t (review 12-30): the team's app list (#152 R3, site setting team_apps_<team>) is the switch that lets an
application into a team, and it counts on every request, not only when an application session opens.

  * An application acting for a person is refused, as a closed route, in a team whose list leaves the application out,
    from the moment the list changes: the same open application session that answered a moment before answers no more,
    and answers again once the list names the application (or the team has no list).
  * GET /api/v2/oap/team-apps is open to an application acting for a person (api:site.read): it reads the lists of that
    person's own teams only (a team-scope key only its team's), so a product's front (LabLynx.One's app gate) can refuse
    another application to a team whose list leaves it out. Each such read is audited as read.act_for.
  * The catalog marks X-165 act_for true.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import pytest

from test_acting_reads import _catalog, _rows_since
from test_charter_v11_gaps import _top
from test_signup import put
from test_team_member_names import Named

CLOSED = "This route is not open to a request made for a person."
ME = "/api/v2/users/me"
TEAM_APPS = "/api/v2/oap/team-apps"


@pytest.fixture(scope="module")
def named(client, cfg, pool, world, tmp_path_factory):
    return Named(client, cfg, pool, world, tmp_path_factory.mktemp("web"))


@pytest.fixture
def lists(pool):
    """Set team app lists for one test; every list it set is gone afterwards."""
    made = []

    def set_list(team, apps):
        made.append(team)
        put(pool, "team_apps_%d" % team, None if apps is None else ",".join(apps))
    yield set_list
    for team in made:
        put(pool, "team_apps_%d" % team, None)


def test_the_catalog_opens_x165_to_acting():
    entry = next(e for e in _catalog() if (e["method"], e["path"]) == ("GET", TEAM_APPS))
    assert entry.get("act_for") is True and "api:site.read" in entry["perm"], entry


def test_a_team_taken_off_the_list_is_refused_on_the_same_open_session(named, lists):
    opened = named.open_for(named.site, "alice")
    assert named.client.get(ME, headers=opened.h).status_code == 200
    lists(named.a, ["some-other-app"])                     # the team's list now leaves this application out
    r = named.client.get(ME, headers=opened.h)
    assert r.status_code == 403 and r.json().get("message") == CLOSED, r.text
    r = named.client.get("/api/v2/info", headers=opened.h)
    assert r.status_code == 403 and r.json().get("message") == CLOSED, r.text
    lists(named.a, ["some-other-app", named.site["app"]])  # back on the list: the same session answers again
    assert named.client.get(ME, headers=opened.h).status_code == 200
    lists(named.a, None)                                    # no list at all: every app the site offers
    assert named.client.get(ME, headers=opened.h).status_code == 200


def test_another_team_off_the_list_does_not_touch_this_one(named, lists):
    opened = named.open_for(named.site, "dana")             # dana is in A and B; the session acts in A
    lists(named.b, ["some-other-app"])
    assert named.client.get(ME, headers=opened.h).status_code == 200


def test_acting_reads_the_persons_own_teams_lists_only(named, lists, pool):
    both = [named.site["app"], named.team["app"]]
    lists(named.a, ["lab-app"] + both)
    lists(named.b, ["b-only-app"] + both)
    alice = named.open_for(named.site, "alice")              # alice: Team A only
    top = _top(pool)
    r = named.client.get(TEAM_APPS, headers=alice.h)
    assert r.status_code == 200, r.text
    assert r.json()["teams"] == {str(named.a): ["lab-app"] + both}, r.json()
    dana = named.open_for(named.site, "dana")                # dana: Teams A and B
    got = named.client.get(TEAM_APPS, headers=dana.h).json()["teams"]
    assert got == {str(named.a): ["lab-app"] + both, str(named.b): ["b-only-app"] + both}, got
    team_key = named.open_for(named.team, "dana")            # a team-scope key (Team A's) reads only its team's list
    got = named.client.get(TEAM_APPS, headers=team_key.h).json()["teams"]
    assert got == {str(named.a): ["lab-app"] + both}, got
    rows = [r for r in _rows_since(pool, top, "read.act_for") if (r.get("detail") or {}).get("route") == "GET " + TEAM_APPS]
    assert len(rows) == 3, rows


def test_a_key_naming_nobody_still_reads_only_what_it_did(named, lists):
    """A key alone is not a site administrator: it reads at most its own team's list, as before."""
    lists(named.b, ["b-only-app"])
    r = named.client.get(TEAM_APPS, headers=named.site["h"])
    assert r.status_code in (200, 403), r.text
    if r.status_code == 200:
        assert str(named.b) not in r.json()["teams"], r.json()
