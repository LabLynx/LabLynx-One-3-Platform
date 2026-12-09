# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""C59, #103 R36, step 5.12: the two cross-team sharing levels, 'every connected user' (40) and 'anyone with the link'
(50), are OFF on a new release installation. Only a site administrator turns either on, and that is recorded. A person's or
a template's default of either never makes a wide record while it is off. An installation that already holds records, or
that is not a release installation, keeps its own choices."""
import dataclasses
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import db, start  # noqa: E402
from oap.db import scratch  # noqa: E402
from test_r93_handover import cfg_with, complete  # noqa: E402

WIDE = ("allow_permission_organization", "allow_permission_full")


def _value(pool, name):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=name)


@pytest.fixture
def fresh(cfg, tmp_path):
    """A new installation: its own empty database, with a complete setup record (a release installation)."""
    with scratch.scratch(cfg.db_params(), suffix="c59_%d" % os.getpid()) as name:
        c = dataclasses.replace(cfg_with(cfg, tmp_path, complete()), database_url="postgresql:///" + name)
        p = db.Pool(c.db_params(), size=1)
        try:
            yield c, p
        finally:
            p.close()


def test_a_new_release_installation_starts_with_both_wide_levels_off_and_the_start_records_it(fresh):
    c, p = fresh
    done = start.run(c, p, lambda: b"p" * 32)
    assert sorted(done["sharing_defaults"]) == sorted(WIDE)
    assert [_value(p, n) for n in WIDE] == ["0", "0"]
    with p.tx(readonly=True) as tx:
        rows = tx.all("SELECT target, old_value, new_value, detail FROM oap.audit_events WHERE category = 'config.update' "
                      "AND target = ANY(CAST(:t AS text[])) ORDER BY id", t=list(WIDE))
    assert [r["target"] for r in rows] == sorted(WIDE, key=lambda n: WIDE.index(n))
    assert all((r["old_value"], r["new_value"]) == ("1", "0") for r in rows)


def test_a_later_start_never_undoes_a_site_administrators_choice(fresh):
    c, p = fresh
    start.run(c, p, lambda: b"p" * 32)
    with p.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'allow_permission_organization'")
    assert start.run(c, p, lambda: b"p" * 32)["sharing_defaults"] is None
    assert _value(p, "allow_permission_organization") == "1" and _value(p, "allow_permission_full") == "0"


def test_an_installation_that_already_holds_records_keeps_its_choices(fresh):
    c, p = fresh
    with p.tx() as tx:
        team = tx.val("INSERT INTO oap.teams (name) VALUES ('Old') RETURNING id")
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES ('o@x.example', 'o', 'o', true) "
                     "RETURNING id")
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=team)
        from oap.audit import writer as audit
        from oap.records import service as R, kinds as K
        from oap.auth import principal
        pr = principal.load(tx, uid, team)
        R.create(tx, pr, audit.Actor(kind="system"), K.get("experiments"), {"title": "before"})
    assert start.sharing_defaults(p) is None
    assert [_value(p, n) for n in WIDE] == [None, None]


def test_without_a_setup_record_the_start_changes_nothing(cfg, pool):
    done = start.run(cfg, pool, lambda: b"p" * 32)
    assert not done["sharing_defaults"]
    assert [_value(pool, n) for n in WIDE] == [None, None]


@pytest.fixture
def off(client, world):
    for n in WIDE:
        assert client.patch("/api/v2/config", json={n: "0"}, headers=world.h("sys")).status_code == 200
    yield
    for n in WIDE:
        client.patch("/api/v2/config", json={n: "1"}, headers=world.h("sys"))


def _make(client, world, **body):
    r = client.post("/api/v2/experiments", json=dict({"title": "wide"}, **body), headers=world.h("alice"))
    assert r.status_code == 201, r.text
    return client.get(r.headers["location"], headers=world.h("alice")).json()


def test_a_persons_default_of_a_wide_level_makes_a_team_record_while_it_is_off(client, world, pool, off):
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET default_read_base = 50, default_write_base = 40 WHERE id = :u", u=world.users["alice"])
    try:
        e = _make(client, world)
        assert (e["canread_base"], e["canwrite_base"]) == (30, 30)
        assert client.get("/api/v2/experiments/%d" % e["id"], headers=world.h("bea")).status_code in (403, 404)
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET default_read_base = 30, default_write_base = 20 WHERE id = :u", u=world.users["alice"])


def test_a_templates_default_of_a_wide_level_makes_a_team_record_while_it_is_off(client, world, pool, off):
    """D.4117 (C59 (b)): the template's targets reach a new record through the same narrowing as a person's default, and
    were untested: a template whose targets are 'anyone with the link' (read) and 'every connected user' (write) makes a
    record only the team reaches while both levels are off."""
    h = world.h("admin")
    r = client.post("/api/v2/experiments_templates", json={"title": "C59 wide template"}, headers=h)
    assert r.status_code == 201, r.text
    tid = int(r.headers["location"].rstrip("/").rsplit("/", 1)[-1])
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET canread_target = CAST(:r AS jsonb), canwrite_target = CAST(:w AS jsonb) "
               "WHERE kind_id = 3 AND id = :i", i=tid,
               r=json.dumps({"base": 50, "teams": [], "users": [], "teamgroups": []}),
               w=json.dumps({"base": 40, "teams": [], "users": [], "teamgroups": []}))
    r = client.post("/api/v2/experiments", json={"title": "from the wide template", "template": tid}, headers=h)
    assert r.status_code == 201, r.text
    e = client.get(r.headers["location"], headers=h).json()
    assert (e["canread_base"], e["canwrite_base"]) == (30, 30)
    assert client.get("/api/v2/experiments/%d" % e["id"], headers=world.h("bea")).status_code in (403, 404)


def test_the_default_is_kept_when_the_level_is_on(client, world, pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET default_read_base = 40 WHERE id = :u", u=world.users["alice"])
    try:
        assert _make(client, world)["canread_base"] == 40
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET default_read_base = 30 WHERE id = :u", u=world.users["alice"])


def test_a_request_that_names_a_wide_level_while_it_is_off_is_still_refused(client, world, off):
    r = client.post("/api/v2/experiments", json={"title": "x", "canread": {"base": 40}}, headers=world.h("alice"))
    assert r.status_code == 400 and "allow_permission_organization" in r.text


def test_only_a_site_administrator_turns_a_wide_level_on_and_it_is_recorded(client, world, pool, off):
    assert client.patch("/api/v2/config", json={"allow_permission_full": "1"}, headers=world.h("admin")).status_code == 403
    assert client.patch("/api/v2/config", json={"allow_permission_full": "1"}, headers=world.h("alice")).status_code == 403
    assert client.patch("/api/v2/config", json={"allow_permission_full": "1"}, headers=world.h("sys")).status_code == 200
    with pool.tx(readonly=True) as tx:
        row = tx.one("SELECT actor_user_id, old_value, new_value FROM oap.audit_events WHERE category = 'config.update' "
                     "AND target = 'allow_permission_full' ORDER BY id DESC LIMIT 1")
    assert row["actor_user_id"] == world.users["sys"] and (row["old_value"], row["new_value"]) == ("0", "1")
