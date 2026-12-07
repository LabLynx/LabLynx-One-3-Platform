# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Release row 5.12, #103 R114 (8) (c): a site-wide access grant for a key may name the team its key belongs to
(access.key_team_id), approved with the rest of the grant. The team must exist and the account must be an active member
of it; only a site-wide grant for a key names one. The grant's request entry (its access) and the key's entry name the
team, and the key's own row is in it. Without it the key belongs to the account's lowest-numbered team, as before.
Runs against this file's own scratch database; touches no live system."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.auth import grants as G  # noqa: E402
from test_access_grants import (_code, _ends, _mint, _setup_record_checked_elsewhere, mailbox, record,  # noqa: E402,F401
                                run)


@pytest.fixture
def sys_in_a(pool, world):
    """The site administrator (home team C) also belongs to team A, made first, so A is the lowest-numbered team."""
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t) ON CONFLICT DO NOTHING",
               u=world.users["sys"], t=world.teams["A"])
        low = tx.val("SELECT min(team_id) FROM oap.memberships WHERE user_id = :u AND NOT is_archived", u=world.users["sys"])
    yield low
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=world.users["sys"], t=world.teams["A"])


def _request(run, world, **extra):
    access = dict({"routes": [{"method": "GET", "path": "/api/v2/users/{id}"}], "scope": {"site": True},
                   "account": world.users["sys"]}, **extra)
    return run(["grant-request", "--requester", "alice@example.com", "--operator", "Olive Operator", "--identity-check",
                "called back on the number on file", "--reason", "qualification run", "--access", json.dumps(access),
                "--ends-at", _ends(60)])


def _approve(run, mailbox, gid):
    assert run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", "Olive Operator"],
               code=_code(mailbox, "bob-codes@example.com"))[0] == 0


def _key_team(pool, kid):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT team_id FROM oap.api_keys WHERE id = :k", k=kid)


def _key_entry(pool, gid):
    with pool.tx(readonly=True) as tx:
        d = tx.val("SELECT detail FROM oap.audit_events WHERE category = 'access_grant.key' AND (detail->>'grant')::int = :g",
                   g=gid)
    return d if isinstance(d, dict) else json.loads(d)


def _request_entry(pool, gid):
    with pool.tx(readonly=True) as tx:
        d = tx.val("SELECT detail FROM oap.audit_events WHERE category = 'access_grant.request' "
                   "AND (detail->>'grant')::int = :g", g=gid)
    return d if isinstance(d, dict) else json.loads(d)


def _mint_one(run, mailbox, world, tmp_path, pool, **extra):
    rc, out = _request(run, world, **extra)
    assert rc == 0, out
    gid = json.loads(out)["grant"]
    _approve(run, mailbox, gid)
    rc, out, _kf = _mint(run, gid, tmp_path)
    assert rc == 0, out
    kid = json.loads(out.strip().splitlines()[-1])["api_key_id"]
    run(["grant-end", "--grant", str(gid), "--operator", "Olive Operator"])
    return gid, kid


def test_a_named_team_is_the_keys_team_and_both_entries_name_it(run, world, record, mailbox, tmp_path, pool, sys_in_a):
    team = world.teams["C"]
    assert team != sys_in_a                          # not the team the key would get anyway
    gid, kid = _mint_one(run, mailbox, world, tmp_path, pool, key_team_id=team)
    assert _key_team(pool, kid) == team
    assert _request_entry(pool, gid)["access"]["key_team_id"] == team
    d = _key_entry(pool, gid)
    assert d["team_id"] == team and d["key_team_named"] is True and d["site_scope"] is True


def test_without_a_named_team_the_key_keeps_the_lowest_numbered_team(run, world, record, mailbox, tmp_path, pool,
                                                                     sys_in_a):
    gid, kid = _mint_one(run, mailbox, world, tmp_path, pool)
    assert _key_team(pool, kid) == sys_in_a
    d = _key_entry(pool, gid)
    assert d["team_id"] == sys_in_a and d["key_team_named"] is False


@pytest.mark.parametrize("bad, why", [
    ("team B", "number of an existing team"), (True, "number of an existing team"), (2147480000, "existing team"),
])
def test_a_named_team_must_be_an_existing_teams_number(run, world, record, pool, sys_in_a, bad, why):
    rc, out = _request(run, world, key_team_id=bad)
    assert rc != 0 and why in out, out


def test_the_account_must_be_an_active_member_of_the_named_team(run, world, record, sys_in_a):
    rc, out = _request(run, world, key_team_id=world.teams["B"])
    assert rc != 0 and "isn't an active member" in out, out


def test_only_a_site_wide_grant_for_a_key_names_a_team(run, world, record, sys_in_a):
    rc, out = run(["grant-request", "--requester", "alice@example.com", "--operator", "Olive Operator", "--identity-check",
                   "called back", "--reason", "x", "--access", json.dumps({
                       "routes": [{"method": "GET", "path": "/api/v2/users/{id}"}], "scope": {"team": world.teams["A"]},
                       "account": world.users["sys"], "key_team_id": world.teams["A"]}), "--ends-at", _ends(60)])
    assert rc != 0 and "only a site-wide grant" in out, out


def test_planted_fault_a_named_team_ignored_gives_the_lowest_team(run, world, record, mailbox, tmp_path, pool, sys_in_a,
                                                                  monkeypatch):
    """The deliberate break: if mint_for ignored the named team (the behavior before this change), the key would land in
    the lowest-numbered team. So the first test's team comes from the named team, not from chance."""
    real = G.mint_for

    class Ignoring:
        """The transaction, except that the grant it reads has no key_team_id (a grant itself can never be changed)."""
        def __init__(self, tx):
            self._tx = tx

        def __getattr__(self, name):
            return getattr(self._tx, name)

        def one(self, sql, **kw):
            row = self._tx.one(sql, **kw)
            if row is not None and "oap.access_grants" in sql:
                row = dict(row)
                acc = row["access"] if isinstance(row["access"], dict) else json.loads(row["access"])
                row["access"] = {k: v for k, v in acc.items() if k != "key_team_id"}
            return row

    def ignoring(tx, pepper, grant_id, expect_email, name=None):
        return real(Ignoring(tx), pepper, grant_id, expect_email, name)
    monkeypatch.setattr(G, "mint_for", ignoring)
    _gid, kid = _mint_one(run, mailbox, world, tmp_path, pool, key_team_id=world.teams["C"])
    assert _key_team(pool, kid) == sys_in_a != world.teams["C"]
