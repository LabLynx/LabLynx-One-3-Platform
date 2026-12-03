# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""A unit acting for a person: the application's service has the one-use ticket from the
person's browser and hands it to that team's unit, which redeems it with its own key, bound to its team.

  A unit whose kind declares act-for redeems a ticket for its own application, for a person in its own team, and the
  application session it opens acts for that person in that team alone.
  Refused: a unit of another team (the person is not in it), a unit whose kind does not declare act-for, a unit of another
  application, a unit of an application that does not hold api:identity.read, and a removed unit. A refusal spends the
  ticket, as any try at a real ticket does.

Scratch database only. Nothing here reaches a live installation.
"""
import pytest

from oap.auth import apikeys, sessions
from oap.packages import tickets
from test_packages_api import host_key  # noqa: F401  (a fixture)
from test_units import ask, running_app, unit_key, UNITS

REDEEM = "/api/v2/oap/application-tickets/redeem"
STATE = "a-state"
PERMISSIONS = ("api:identity.read", "api:entries.read")


def signed_in(cfg, pool, world, who):
    """A live platform session for this person, and a ticket for this application made under it."""
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users[who], world.teams["A" if who != "bea" else "B"])
    return pepper, cookie


def ticket(cfg, pool, world, app, who="alice"):
    pepper, cookie = signed_in(cfg, pool, world, who)
    return tickets.make(pepper, app, world.users[who], STATE, cookie)


def redeem(client, key, t, state=STATE):
    return client.post(REDEEM, json={"ticket": t, "state": state}, headers={"Authorization": key})


@pytest.fixture(scope="module")
def editing(client, world, host_key):  # noqa: F811
    """An application whose edit kind acts for a person, with one edit unit and one run unit for team A, and an edit unit for B."""
    app, key = running_app(client, world, host_key, permissions=PERMISSIONS)
    a, b = world.teams["A"], world.teams["B"]
    for kind, name, team in (("edit", "edit-a", a), ("run", "run-a", a), ("edit", "edit-b", b)):
        assert ask(client, key, kind, name, [team]).status_code == 200
    keys = {name: unit_key(client, host_key, app, name, team) for name, team in (("edit-a", a), ("run-a", a), ("edit-b", b))}
    return {"app": app, "key": key, "keys": keys}


def test_a_units_key_redeems_a_ticket_for_a_person_in_its_own_team(client, cfg, pool, world, editing):
    r = redeem(client, editing["keys"]["edit-a"], ticket(cfg, pool, world, editing["app"]))
    assert r.status_code == 200, r.text
    assert r.json()["userid"] == world.users["alice"] and r.json()["app_session"]
    events = client.get("/api/v2/oap/audit", headers=world.h("sys"), params={"category": "application.identity"}).json()["events"]
    mine = [e["detail"] for e in events if e["detail"].get("unit") == "edit-a"]
    assert mine and mine[0]["app"] == editing["app"] and mine[0]["team"] == world.teams["A"], "the audit row names the unit and its team"


def test_the_session_a_unit_opens_acts_for_the_person_in_its_team_alone(client, cfg, pool, world, editing):
    session = redeem(client, editing["keys"]["edit-a"], ticket(cfg, pool, world, editing["app"])).json()["app_session"]
    acting = {"Authorization": editing["keys"]["edit-a"], "X-OAP-App-Session": session, "X-OAP-Act-For": str(world.users["alice"])}
    r = client.get("/api/v2/experiments", headers=dict(acting, **{"X-OAP-Act-Team": str(world.teams["A"])}))
    assert r.status_code == 200, r.text
    assert client.get("/api/v2/experiments", headers=dict(acting, **{"X-OAP-Act-Team": str(world.teams["B"])})).status_code == 403
    other = {"Authorization": editing["keys"]["edit-b"], "X-OAP-App-Session": session, "X-OAP-Act-For": str(world.users["alice"]),
             "X-OAP-Act-Team": str(world.teams["B"])}
    assert client.get("/api/v2/experiments", headers=other).status_code == 403, "another unit cannot use this unit's session"


def test_a_unit_of_another_team_is_refused_and_the_ticket_is_spent(client, cfg, pool, world, editing):
    t = ticket(cfg, pool, world, editing["app"])
    assert redeem(client, editing["keys"]["edit-b"], t).status_code == 403, "alice is not in team B"
    assert redeem(client, editing["keys"]["edit-a"], t).status_code == 403, "a refused try spends the ticket"


def test_a_unit_whose_kind_does_not_act_for_a_person_is_refused(client, cfg, pool, world, editing):
    r = redeem(client, editing["keys"]["run-a"], ticket(cfg, pool, world, editing["app"]))
    assert r.status_code == 403 and "does not act for a person" in r.text


def test_a_unit_of_another_application_is_refused(client, cfg, pool, world, host_key, editing):  # noqa: F811
    other, key = running_app(client, world, host_key, permissions=PERMISSIONS)
    assert ask(client, key, "edit", "edit-a", [world.teams["A"]]).status_code == 200
    theirs = unit_key(client, host_key, other, "edit-a", world.teams["A"])
    assert redeem(client, theirs, ticket(cfg, pool, world, editing["app"])).status_code == 403


def test_a_unit_of_an_application_without_identity_is_refused(client, cfg, pool, world, host_key):  # noqa: F811
    app, key = running_app(client, world, host_key, permissions=("api:entries.read",))
    assert ask(client, key, "edit", "edit-a", [world.teams["A"]]).status_code == 200
    k = unit_key(client, host_key, app, "edit-a", world.teams["A"])
    assert redeem(client, k, ticket(cfg, pool, world, app)).status_code == 403


def test_a_removed_unit_redeems_nothing(client, cfg, pool, world, host_key):  # noqa: F811
    app, key = running_app(client, world, host_key, permissions=PERMISSIONS)
    assert ask(client, key, "edit", "gone", [world.teams["A"]]).status_code == 200
    k = unit_key(client, host_key, app, "gone", world.teams["A"])
    assert client.delete("%s/edit/gone" % UNITS, headers={"Authorization": key}).status_code == 200
    assert redeem(client, k, ticket(cfg, pool, world, app)).status_code == 401, "its key is revoked"


def test_the_application_still_redeems_its_own_tickets(client, cfg, pool, world, editing):
    assert redeem(client, editing["key"], ticket(cfg, pool, world, editing["app"])).status_code == 200
