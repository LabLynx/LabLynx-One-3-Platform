# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the 2.x notebook's names; a line naming one of the platform's own routes is not covered
"""GET /api/v2/oap/request_actions, open to an application acting for a person, for that person's own requests only.

On an installation with no site-scope key, the Notebook's Sign-offs ("Waiting on me", "Raised by me") could not read
anyone's open signing requests: the route was closed to acting. Now an acting read answers when it names the person as the
target or as the requester (an id or "me") and asks no scope; anything else gets the one refusal a closed route gives.
Under a team-scope key only the team named answers. It needs the read permission of the kind it asks about."""
import pytest

from test_acting_reads import IDENTITY, READ_PERMISSIONS, _catalog
from test_team_member_names import Named  # noqa: F401  (the sealed install with its people)

X07 = "/api/v2/oap/request_actions"
ENTRIES = "/api/v2/experiments"


@pytest.fixture(scope="module")
def named(client, cfg, pool, world, tmp_path_factory):
    return Named(client, cfg, pool, world, tmp_path_factory.mktemp("web"))


@pytest.fixture(scope="module")
def asked(named, world):
    """alice asks bob to sign an entry of Team A; dana asks alice to sign one of Team B."""
    c = named.client
    out = {}
    for who, team_h, target in (("alice", world.h("alice"), "bob"), ("bea", world.h("bea"), "dana")):
        r = c.post(ENTRIES, json={"title": "Sign this, %s" % target}, headers=team_h)
        assert r.status_code == 201, r.text
        eid = int(r.headers["location"].rsplit("/", 1)[-1])
        r = c.post("%s/%d/request_actions" % (ENTRIES, eid), json={"target_userid": named.uid_of(target), "target_action": 40},
                   headers=team_h)
        assert r.status_code in (200, 201), r.text
        out[who] = eid
    return out


def _ids(r):
    assert r.status_code == 200, (r.status_code, r.text)
    return sorted(x["entity_id"] for x in r.json())


def test_the_catalog_opens_x07_to_acting():
    entry = next(e for e in _catalog() if (e["method"], e["path"]) == ("GET", "/api/v2/oap/request_actions"))
    assert entry.get("act_for") is True, entry


def test_the_person_reads_the_requests_asked_of_them(named, asked):
    h = named.open_for(named.site, "bob").h
    got = _ids(named.client.get(X07, params={"target_userid": "me", "kind": "experiments", "state": 1, "action": 40}, headers=h))
    assert asked["alice"] in got
    own = named.client.get(X07, params={"target_userid": "me", "kind": "experiments", "state": 1, "action": 40},
                           headers=named.world.h("bob"))
    assert got == _ids(own)                                  # as the person's own key answers


def test_the_person_reads_the_requests_they_made(named, asked):
    h = named.open_for(named.site, "alice").h
    got = _ids(named.client.get(X07, params={"requester_userid": named.uid_of("alice"), "kind": "experiments"}, headers=h))
    assert asked["alice"] in got


@pytest.mark.parametrize("params", ({}, {"scope": "site"}, {"target_userid": "me", "scope": "site"},
                                    {"target_userid": "OTHER"}, {"requester_userid": "OTHER"},
                                    {"target_userid": "me", "requester_userid": "me"}),
                         ids=("nobody-named", "site", "me-and-site", "someone-else-target", "someone-else-requester", "both"))
def test_anything_but_the_persons_own_gets_the_one_refusal(named, asked, params):
    h = named.open_for(named.site, "bob").h
    params = {k: (named.uid_of("alice") if v == "OTHER" else v) for k, v in params.items()}
    r = named.client.get(X07, params=params, headers=h)
    closed = named.client.get("/api/v2/config", headers=h)
    assert r.status_code == 403 and r.json()["message"] == closed.json()["message"], (r.status_code, r.text)


def test_under_a_team_scope_key_only_the_keys_team(named, asked, world):
    """dana is in A and B; the team-scope key is Team A's; bea's request to dana is on a Team B entry."""
    site = _ids(named.client.get(X07, params={"target_userid": "me"}, headers=named.open_for(named.site, "dana").h))
    team = _ids(named.client.get(X07, params={"target_userid": "me"}, headers=named.open_for(named.team, "dana").h))
    assert asked["bea"] in site and asked["bea"] not in team


def test_it_needs_the_kinds_read_permission(named, asked):
    key = named.install("site", (IDENTITY,) + tuple(p for p in READ_PERMISSIONS if p != "api:entries.read"))
    h = named.open_for(key, "bob").h
    r = named.client.get(X07, params={"target_userid": "me", "kind": "experiments"}, headers=h)
    assert r.status_code == 403, r.text
    r = named.client.get(X07, params={"target_userid": "me", "kind": "items"}, headers=h)
    assert r.status_code == 200, r.text
