# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - creates records through the Compatibility API (Charter Article 8), whose paths and fields keep the 2.x notebook's names
"""A team that requires a template: User Manual, Experiments in the Notebook ("Where your team requires a template,
Blank is refused") and Home ("Start an experiment from Home").

The property: while the team's setting is on, a new record with no template is refused with a sentence that says why and
is NOT created; a new record from a template is created; with the setting off again a blank one is created. The refusal
is the team's and nobody else's: another team keeps creating blank records.

Scratch database only (conftest.py).
"""
E = "/api/v2/experiments"
TPL = "/api/v2/experiments_templates"
TEAMS = "/api/v2/teams/%d"


def _count(client, world, who):
    r = client.get(E + "?limit=500", headers=world.h(who))
    assert r.status_code == 200, r.text
    return len(r.json())


def _create(client, world, who, body):
    return client.post(E, json=body, headers=world.h(who))


def test_a_team_that_requires_a_template_refuses_a_blank_record_and_makes_none(client, world):
    tpl = client.post(TPL, json={"title": "Required starter"}, headers=world.h("admin"))
    assert tpl.status_code == 201, tpl.text
    tid = int(tpl.headers["location"].rstrip("/").rsplit("/", 1)[-1])
    a = world.teams["A"]
    try:
        on = client.patch(TEAMS % a, json={"force_exp_tpl": 1}, headers=world.h("admin"))
        assert on.status_code == 200, on.text
        before = _count(client, world, "alice")
        blank = _create(client, world, "alice", {"title": "No template"})
        assert blank.status_code == 400, blank.text
        said = blank.json().get("message", "")
        assert "template" in said.lower() and "required" in said.lower(), said
        assert _count(client, world, "alice") == before, "a refused blank record must not exist afterwards"
        from_template = _create(client, world, "alice", {"template": tid})
        assert from_template.status_code == 201, from_template.text
        assert _count(client, world, "alice") == before + 1
        # the refusal belongs to the team: team B's member still makes a blank one
        other = _create(client, world, "bea", {"title": "Other team blank"})
        assert other.status_code == 201, other.text
    finally:
        client.patch(TEAMS % a, json={"force_exp_tpl": 0}, headers=world.h("admin"))
    after = _create(client, world, "alice", {"title": "Blank again"})
    assert after.status_code == 201, after.text
