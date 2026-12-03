# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""The last two routes open to an application acting for a person: changing a status or category and asking
someone to act on a record. A request asks and signs nothing, so the tests about it are as much about what
stays shut as what opens. Written before the routes were marked. Scratch databases only."""
import pytest

from oap.records import kinds as K

from test_charter_v11_gaps import _id, _pages, _rows
from test_charter_v12_gaps import (ACT_FOR, ACT_TEAM, ENTRIES, PASSPHRASE, READ_ONLY, Cast, _answer, _marked, _person, _sign_in,
                                   _top)

STATUS = "experiments_status"
SETTING = K.LOOKUPS[STATUS][2]
SIGN = 40
CHANGE_A_LIST = ("PATCH", "/api/v2/teams/{}/{lookup}/{}")
ASK_SOMEONE = ("POST", "/api/v2/{kind}/{}/request_actions")


@pytest.fixture(scope="module")
def cast(client, cfg, pool, world):
    return Cast(client, cfg, pool, world)


@pytest.fixture(scope="module")
def signer(client, cfg, pool, cast):
    """A person with a signature key and a live session, in Team A."""
    person = _person(pool, cfg, "signer", (cast.a,))
    _sign_in(pool, cfg, person["id"], cast.a)
    r = client.post("/api/v2/users/me/sig_keys", json={"action": "create", "passphrase": PASSPHRASE}, headers=person["h"])
    assert r.status_code in (200, 201), r.text
    return person


def _status_url(team, lookup_id=None):
    return "/api/v2/teams/%s/%s%s" % (team, STATUS, "" if lookup_id is None else "/%d" % lookup_id)


def _status(client, h, team, title):
    return _id(client.post(_status_url(team), json={"name": title}, headers=h))


def _status_title(pool, lookup_id):
    table = K.LOOKUPS[STATUS][0]
    with pool.tx() as tx:
        return tx.val("SELECT title FROM oap.%s WHERE id = :i" % table, i=lookup_id)


def _members_may_write(pool, team, yes):
    with pool.tx() as tx:
        tx.run("UPDATE oap.teams SET %s = :v WHERE id = :t" % SETTING, v=yes, t=team)


def _team_admin(pool, uid, team, yes):
    with pool.tx() as tx:
        # An application's account sits in no team, so the row is made here: these tests seat it to prove a seat gives nothing.
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, :v) "
               "ON CONFLICT (user_id, team_id) DO UPDATE SET is_admin = EXCLUDED.is_admin", v=yes, u=uid, t=team)
        assert tx.val("SELECT is_admin FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=uid, t=team) is yes


def _account_of(pool, key):
    with pool.tx() as tx:
        return tx.val("SELECT user_id FROM oap.api_keys WHERE id = :k", k=key["id"])


def _read_only(pool, yes):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = :v WHERE name = 'read_only'", v="1" if yes else "0")


def _entry(client, h, title):
    return _id(client.post(ENTRIES, json={"title": title}, headers=h))


def _record_row(pool, eid):
    with pool.tx() as tx:
        return dict(tx.one("SELECT * FROM oap.records WHERE kind_id = 1 AND id = :i", i=eid))


def _signing_rows(pool):
    with pool.tx() as tx:
        return (tx.val("SELECT count(*) FROM oap.signatures"), tx.val("SELECT count(*) FROM oap.sig_keys"))


def _ask(client, h, eid, target, asking=SIGN, **more):
    return client.post("%s/%d/request_actions" % (ENTRIES, eid), json=dict({"target_userid": target, "target_action": asking}, **more), headers=h)


def _requests(pool, eid):
    with pool.tx() as tx:
        return tx.all("SELECT ra.* FROM oap.request_actions ra JOIN oap.records r ON r.rid = ra.rid "
                      "WHERE r.kind_id = 1 AND r.id = :i ORDER BY ra.id", i=eid)


# ------------------------------------------------------------------------------ the marks
def test_the_two_routes_are_open_and_their_neighbors_are_not():
    marked = _marked()
    assert {CHANGE_A_LIST, ASK_SOMEONE} <= marked
    assert not marked & {("GET", "/api/v2/{kind}/{}/request_actions"), ("PATCH", "/api/v2/{kind}/{}/request_actions/{}"),
                         ("DELETE", "/api/v2/{kind}/{}/request_actions/{}"), ("DELETE", "/api/v2/teams/{}/{lookup}/{}"),
                         ("GET", "/api/v2/teams/{}/{lookup}/{}")}
    # GET /api/v2/oap/request_actions left this list: open for the person's own requests
    # only, proved in test_request_actions_acting.py


def test_routes_beside_them_still_refuse_and_change_nothing(client, pool, world, cast):
    key = cast.key("site")
    h, sid = cast.acting(key, "admin"), _status(client, world.h("admin"), cast.a, "Stays")
    eid = _entry(client, world.h("alice"), "A request nobody may answer for")
    ra = _id(_ask(client, world.h("alice"), eid, world.users["bob"]))
    item = "%s/%d/request_actions/%d" % (ENTRIES, eid, ra)
    top = _top(pool)
    for method, url, body in (("DELETE", _status_url(cast.a, sid), None), ("GET", _status_url(cast.a, sid), None),
                              ("PUT", "/api/v2/oap/teams/%d/entries_status/order" % cast.a, {"ids": [sid]}),
                              ("GET", "%s/%d/request_actions" % (ENTRIES, eid), None), ("PATCH", item, {"action": "done"}), ("DELETE", item, None)):
        r = client.request(method, url, json=body, headers=h)
        assert r.status_code == 403, (method, url, r.text)
    assert _top(pool) == top
    assert _status_title(pool, sid) == "Stays"
    assert [r["state"] for r in _requests(pool, eid)] == [1]


# ------------------------------------------------------------------------------ changing a list, and adding to one
def test_a_list_change_a_change_reads_back_and_its_row_names_the_application_and_the_person(client, pool, world, cast):
    key = cast.key("site")
    sid = _status(client, world.h("admin"), cast.a, "Before")
    top = _top(pool)
    r = client.patch(_status_url(cast.a, sid), json={"title": "After", "color": "#112233"}, headers=cast.acting(key, "admin"))
    assert r.status_code == 200, r.text
    assert (r.json()["title"], r.json()["color"], r.json()["id"]) == ("After", "112233", sid)
    assert _status_title(pool, sid) == "After"
    rows = _rows(pool, "id > :t", t=top)
    assert {x["category"] for x in rows} == {"team.%s.update" % STATUS}
    assert len(rows) == 2
    assert {(x["actor_kind"], x["actor_user_id"], x["api_key_id"], x["application"], x["team_id"]) for x in rows} == {
        ("apikey", world.users["admin"], key["id"], key["app"], cast.a)}
    found = {e["id"]: e for e in _pages(client, world.h("sys"), api_key_id=key["id"])}
    assert {x["id"] for x in rows} <= set(found)
    assert {found[x["id"]]["fullname"] for x in rows} == {"Admin Test"}


@pytest.mark.parametrize("who, members_write, want", (("admin", False, 200), ("alice", False, 403), ("alice", True, 200), ("bea", True, 403), ("keeper", False, 403)),
                         ids=("team-admin", "member-setting-off", "member-setting-on", "another-team", "site-admin-not-team-admin"))
def test_a_change_gets_the_same_answer_as_the_persons_session(client, pool, world, cast, who, members_write, want):
    key, team = cast.key("site"), cast.b if who == "bea" else cast.a
    sid = _status(client, world.h("admin"), cast.a, "Same answer %s %s" % (who, members_write))
    _members_may_write(pool, cast.a, members_write)
    try:
        url = _status_url(cast.a, sid)
        for body, by in (({"title": "Acted %s" % who}, "acted"), ({"title": "Session %s" % who}, "session")):
            r = client.patch(url, json=body, headers=cast.acting(key, who, team)) if by == "acted" else cast.by_session(who, "PATCH", url, json=body)
            assert r.status_code == want, (by, r.text)
            if by == "acted":
                acted = r
        assert _answer(acted) == _answer(r)
    finally:
        _members_may_write(pool, cast.a, False)


@pytest.mark.parametrize("route", ("create", "change"))
def test_a_list_write_goes_by_the_persons_rights_not_the_keys(client, pool, world, cast, route):
    """The key's own account being a team admin buys the person nothing, on either list route."""
    key = cast.make("site", "admin-account-" + route)
    account = _account_of(pool, key)
    _team_admin(pool, account, cast.a, True)
    sid = _status(client, world.h("admin"), cast.a, "Not the key's to change " + route)
    try:
        top = _top(pool)
        h = cast.acting(key, "alice")
        r = client.post(_status_url(cast.a), json={"name": "Past the person"}, headers=h) if route == "create" else \
            client.patch(_status_url(cast.a, sid), json={"title": "Past the person"}, headers=h)
        assert r.status_code == 403, r.text
        assert _top(pool) == top
    finally:
        _team_admin(pool, account, cast.a, False)


@pytest.mark.parametrize("scope", ("team", "site"))
@pytest.mark.parametrize("route", ("create", "change"))
def test_a_list_write_stays_in_the_team_the_request_named(client, pool, cast, world, route, scope):
    """Dana is a team admin of Team B and acts in Team A. The URL says Team B: the row would name a team the request did
    not, and a team-scope key would reach past its team."""
    _team_admin(pool, cast.dana["id"], cast.b, True)
    try:
        sid = _status(client, cast.dana["h"], cast.b, "Team B's, %s %s" % (route, scope))
        h = cast.acting(cast.key(scope), "dana", cast.a)
        top = _top(pool)
        r = client.post(_status_url(cast.b), json={"name": "Into Team B"}, headers=h) if route == "create" else \
            client.patch(_status_url(cast.b, sid), json={"title": "Into Team B"}, headers=h)
        assert r.status_code == 403, r.text
        assert _top(pool) == top
        assert _status_title(pool, sid) == "Team B's, %s %s" % (route, scope)
    finally:
        _team_admin(pool, cast.dana["id"], cast.b, False)


def test_a_person_in_two_teams_writes_the_list_of_the_team_named(client, pool, cast):
    key = cast.key("site")
    _team_admin(pool, cast.dana["id"], cast.b, True)
    try:
        sid = _status(client, cast.dana["h"], cast.b, "Named B")
        top = _top(pool)
        r = client.patch(_status_url("current", sid), json={"title": "Named B, changed"}, headers=cast.acting(key, "dana", cast.b))
        assert r.status_code == 200, r.text
        assert {x["team_id"] for x in _rows(pool, "id > :t", t=top)} == {cast.b}
    finally:
        _team_admin(pool, cast.dana["id"], cast.b, False)


# ------------------------------------------------------------------------------ asking someone to act
def test_a_request_the_request_is_the_persons_and_its_row_names_the_application_and_the_person(client, pool, world, cast):
    key = cast.key("site")
    eid = _entry(client, world.h("alice"), "Please sign")
    bob = world.users["bob"]
    top = _top(pool)
    r = _ask(client, cast.acting(key, "alice"), eid, bob, requester_userid=world.users["admin"])
    assert r.status_code == 201, r.text
    [ra] = _requests(pool, eid)
    assert (ra["requester_id"], ra["target_user_id"], ra["action"], ra["state"]) == (world.users["alice"], bob, SIGN, 1)
    rows = _rows(pool, "id > :t", t=top)
    assert [(x["category"], x["actor_kind"], x["actor_user_id"], x["api_key_id"], x["application"], x["team_id"]) for x in rows] == [
        ("request.create", "apikey", world.users["alice"], key["id"], key["app"], cast.a)]
    with pool.tx() as tx:
        said = tx.val("SELECT body FROM oap.notifications WHERE user_id = :u ORDER BY id DESC LIMIT 1", u=bob)
    assert (said["requester_userid"], said["requester"]) == (world.users["alice"], "Alice Test")
    got = client.get("%s/%d/request_actions" % (ENTRIES, eid), headers=world.h("bob")).json()
    assert [x["requester_fullname"] for x in got] == ["Alice Test"]
    found = {e["id"]: e for e in _pages(client, world.h("alice"), actor=world.users["alice"])}
    assert found[rows[0]["id"]]["application"] == key["app"]


@pytest.mark.parametrize("action", (10, 20, 30, SIGN, 50))
def test_a_request_a_request_of_any_kind_changes_nothing_on_the_record(client, pool, world, cast, action):
    eid = _entry(client, world.h("alice"), "Untouched %d" % action)
    before, signing = _record_row(pool, eid), _signing_rows(pool)
    top = _top(pool)
    assert _ask(client, cast.acting(cast.key("site"), "alice"), eid, world.users["bob"], action).status_code == 201
    assert _record_row(pool, eid) == before
    assert _signing_rows(pool) == signing
    assert [x["category"] for x in _rows(pool, "id > :t", t=top)] == ["request.create"]


def test_a_request_opens_no_signing_power_for_the_person_asked_or_the_person_asking(client, pool, world, cast, signer):
    """A signature is the person's own act. A request to sign, however it is worded, and even with the
    signer's real passphrase beside it, leaves the key unable to sign for either of them; the signer then signs in person."""
    key = cast.key("site")
    eid = _entry(client, signer["h"], "Asked of the signer")
    url = "%s/%d" % (ENTRIES, eid)
    for who, asked in (("alice", signer["id"]), (signer["id"], world.users["bob"])):
        r = _ask(client, cast.acting(key, who), eid, asked, passphrase=PASSPHRASE, meaning=20, action="sign")
        assert r.status_code == 201, r.text
    signing, record = _signing_rows(pool), _record_row(pool, eid)
    assert record["signature_count"] == 0
    assert [(x["requester_id"], x["state"]) for x in _requests(pool, eid)] == [(world.users["alice"], 1), (signer["id"], 1)]
    h = cast.acting(key, signer["id"])
    top = _top(pool)
    r = client.patch(url, json={"action": "sign", "passphrase": PASSPHRASE, "meaning": 20}, headers=h)
    assert r.status_code == 403, r.text
    r = client.patch("%s/request_actions/%d" % (url, _requests(pool, eid)[0]["id"]), json={"action": "done"}, headers=h)
    assert r.status_code == 403, r.text                                                  # nor call it done
    assert _top(pool) == top and _signing_rows(pool) == signing and _record_row(pool, eid) == record
    assert [x["state"] for x in _requests(pool, eid)] == [1, 1]
    r = client.patch(url, json={"action": "sign", "passphrase": PASSPHRASE, "meaning": 20}, headers=signer["h"])
    assert r.status_code == 200, r.text                                                  # the person, in person
    assert _record_row(pool, eid)["signature_count"] == 1
    assert [x["state"] for x in _requests(pool, eid)] == [2, 1]                          # only their own request closes


def test_a_request_a_second_ask_is_refused_as_it_is_for_the_person(client, pool, world, cast):
    key = cast.key("site")
    eid = _entry(client, world.h("alice"), "Asked once")
    assert _ask(client, cast.acting(key, "alice"), eid, world.users["bob"]).status_code == 201
    acted = _ask(client, cast.acting(key, "alice"), eid, world.users["bob"])
    assert _answer(acted) == _answer(cast.by_session("alice", "POST", "%s/%d/request_actions" % (ENTRIES, eid),
                                                     json={"target_userid": world.users["bob"], "target_action": SIGN}))
    assert acted.status_code == 400


def test_a_request_goes_by_the_persons_right_to_read_not_the_keys(client, pool, world, cast):
    """A record only bob can read. The key's account being a team admin, who could read it, buys alice nothing."""
    key = cast.make("site", "reader-account")
    account = _account_of(pool, key)
    eid = _entry(client, world.h("bob"), "Bob's alone")
    assert client.patch("%s/%d" % (ENTRIES, eid), json={"canread": {"base": 10}}, headers=world.h("bob")).status_code == 200
    _team_admin(pool, account, cast.a, True)
    try:
        top = _top(pool)
        url = "%s/%d/request_actions" % (ENTRIES, eid)
        body = {"target_userid": world.users["admin"], "target_action": SIGN}
        acted = client.post(url, json=body, headers=cast.acting(key, "alice"))
        assert _answer(acted) == _answer(cast.by_session("alice", "POST", url, json=body))
        assert acted.status_code in (403, 404), acted.text
        assert _top(pool) == top and _requests(pool, eid) == []
    finally:
        _team_admin(pool, account, cast.a, False)


def test_a_request_a_target_who_cannot_read_the_record_cannot_be_asked(client, pool, world, cast):
    eid = _entry(client, world.h("alice"), "Team only")
    assert client.patch("%s/%d" % (ENTRIES, eid), json={"canread": {"base": 30}}, headers=world.h("alice")).status_code == 200
    top = _top(pool)
    url = "%s/%d/request_actions" % (ENTRIES, eid)
    body = {"target_userid": world.users["bea"], "target_action": SIGN}
    acted = client.post(url, json=body, headers=cast.acting(cast.key("site"), "alice"))
    assert acted.status_code == 400, acted.text
    assert _answer(acted) == _answer(cast.by_session("alice", "POST", url, json=body))
    assert _top(pool) == top


# ------------------------------------------------------------------------------ both routes, the rules of acting
def _both(client, world, cast, n):
    """Each route's write, as a callable taking headers."""
    sid = _status(client, world.h("admin"), cast.a, "Both %s" % n)
    eid = _entry(client, world.h("alice"), "Both %s" % n)
    return ((lambda h: client.patch(_status_url(cast.a, sid), json={"title": "Changed %s" % n}, headers=h), "admin"),
            (lambda h: _ask(client, h, eid, world.users["bob"]), "alice"))


def test_a_key_that_cannot_write_makes_neither_write(client, pool, world, cast):
    key = cast.make("site", "cannot-write")
    with pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET can_write = false WHERE id = :k", k=key["id"])
    for write, who in _both(client, world, cast, "read-only key"):
        top = _top(pool)
        r = write(cast.acting(key, who))
        assert r.status_code == 403, r.text
        assert _top(pool) == top


def test_read_only_answers_for_the_person_named_on_both(client, pool, world, cast):
    key = cast.key("site")
    writes = _both(client, world, cast, "read-only site")
    _read_only(pool, True)
    try:
        for write, who in writes:
            top = _top(pool)
            r = write(cast.acting(key, who))
            assert (r.status_code, r.json()["message"]) == (403, READ_ONLY)
            assert _top(pool) == top
    finally:
        _read_only(pool, False)


def test_a_person_who_is_not_signed_in_cannot_be_named_on_either(client, cfg, pool, world, cast):
    key = cast.key("site")
    absent = _person(pool, cfg, "absent", (cast.a,), admin=True)
    for write, _who in _both(client, world, cast, "no session"):
        top = _top(pool)
        refused = write(cast.acting(key, absent["id"]))
        nobody = write(dict(cast.acting(key, absent["id"]), **{ACT_FOR: "2147483647", ACT_TEAM: str(cast.a)}))
        assert refused.status_code == 403 and refused.content == nobody.content
        assert _top(pool) == top


def test_a_team_header_outside_a_team_keys_scope_is_refused_on_both(client, pool, world, cast):
    key = cast.key("team")
    for write, _who in _both(client, world, cast, "outside scope"):
        top = _top(pool)
        r = write(cast.acting(key, "dana", cast.b))
        assert r.status_code == 403, r.text
        assert _top(pool) == top
