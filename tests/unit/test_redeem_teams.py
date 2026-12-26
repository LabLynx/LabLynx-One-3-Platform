# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The redeem answer names the application session's team reach in `teams`.

Before 0.3.0 an application learned a person's teams only by asking GET /users/me acting in each of the site's teams in
turn, and every refused probe counted against its key's shared allowance, so a first sign-in cost one request per team
before the person's own. The Platform already holds the reach when it opens the session; it now answers it:

  * teams is the session's reach exactly: the person's active memberships, under the key's scope (only the key's own
    team under scope team), as integers in ascending order, the same list oap.application_sessions.teams holds;
  * it comes only with app_session: a key with no scope opens nothing and learns no teams;
  * an archived membership is not in it;
  * the audit row is unchanged: it names the session by its id, and no token.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import json

import pytest

from test_acting_reads import FIELD, Sealed


@pytest.fixture(scope="module")
def sealed(client, cfg, pool, world, tmp_path_factory):
    return Sealed(client, cfg, pool, world, tmp_path_factory.mktemp("web"))


def _redeemed(sealed, key, who):
    r = sealed.redeem(key, sealed.ticket(key, sealed.sign_in(who)))
    assert r.status_code == 200, r.text
    return r.json()


def _stored(sealed, uid):
    with sealed.pool.tx() as tx:
        return list(tx.val("SELECT teams FROM oap.application_sessions WHERE user_id = :u ORDER BY id DESC LIMIT 1", u=uid))


def _memberships(sealed, uid):
    with sealed.pool.tx() as tx:
        return [r["team_id"] for r in tx.all("SELECT team_id FROM oap.memberships WHERE user_id = :u AND NOT is_archived "
                                             "ORDER BY team_id", u=uid)]


def test_a_site_scope_key_learns_every_team_of_the_person(sealed):
    who = _redeemed(sealed, sealed.site, "dana")
    uid = sealed.reach.uid("dana")
    assert who[FIELD] and who["teams"] == _memberships(sealed, uid) == _stored(sealed, uid)
    assert sealed.a in who["teams"] and sealed.b in who["teams"] and who["teams"] == sorted(who["teams"])
    assert all(isinstance(t, int) for t in who["teams"])


def test_a_team_scope_key_learns_only_its_own_team(sealed):
    who = _redeemed(sealed, sealed.team, "dana")
    assert who["teams"] == [sealed.a] == _stored(sealed, sealed.reach.uid("dana"))


def test_a_key_with_no_scope_learns_no_teams(sealed):
    plain = sealed.install(scope=None, permissions=("api:identity.read",))
    who = _redeemed(sealed, plain, "dana")
    assert who.get("userid") == sealed.reach.uid("dana") and FIELD not in who and "teams" not in who


def test_an_archived_membership_is_not_in_the_answer(sealed):
    uid = sealed.reach.uid("dana")
    with sealed.pool.tx() as tx:
        tx.run("UPDATE oap.memberships SET is_archived = true WHERE user_id = :u AND team_id = :t", u=uid, t=sealed.b)
    try:
        who = _redeemed(sealed, sealed.site, "dana")
        assert sealed.b not in who["teams"] and who["teams"] == _stored(sealed, uid)
    finally:
        with sealed.pool.tx() as tx:
            tx.run("UPDATE oap.memberships SET is_archived = false WHERE user_id = :u AND team_id = :t", u=uid, t=sealed.b)


def test_the_audit_row_is_unchanged_and_holds_no_token(sealed):
    who = _redeemed(sealed, sealed.site, "dana")
    with sealed.pool.tx() as tx:
        row = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'application.identity' ORDER BY id DESC LIMIT 1")
    detail = row["detail"] if isinstance(row["detail"], dict) else json.loads(row["detail"])
    assert isinstance(detail.get("app_session"), int) and who[FIELD] not in json.dumps(detail) and "teams" not in detail


# #152 T40 (D.5980): the redeem answer names the team the person's platform session is in, so the application starts its
# session there and the top bar, the Teams page's Current team and Home name one team. Before it, the application chose its
# own (the team it remembered, else the first), and a person whose platform session opened in another team (after accepting
# an invitation, or at a fresh sign-in into their latest session's team) saw two teams named as current.
def _redeemed_in(sealed, key, who, team):
    r = sealed.redeem(key, sealed.ticket(key, sealed.sign_in(who, team)))
    assert r.status_code == 200, r.text
    return r.json()


def test_the_answer_names_the_platform_sessions_team(sealed):
    assert _redeemed_in(sealed, sealed.site, "dana", sealed.b)["team"] == sealed.b
    assert _redeemed_in(sealed, sealed.site, "dana", sealed.a)["team"] == sealed.a


def test_a_session_team_outside_the_reach_is_not_named(sealed):
    who = _redeemed_in(sealed, sealed.team, "dana", sealed.b)
    assert who["teams"] == [sealed.a] and who["team"] is None
