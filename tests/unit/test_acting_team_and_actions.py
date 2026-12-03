# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""How far an application's key reaches when it acts for a person, and what a job may read with no person at all.

A team-scope key stays in the team the request names. Having a person's memberships was not enough to say so: owning a
record, a base of 40 or 50 and a name on a record's list ask nothing about a team, so every way a person reaches a
record is tried here, on every route open to acting, and each refusal must equal the answer for something that does not
exist. A site-scope key keeps the person's memberships.

Changing a record goes by an allow-list when a request is acted: title, date, body, category, status, rating and
metadata, and no action. Everything else gets one refusal, and still works for the person.

An acting key also needs the application's approved permission. The names for templates and lists are new here, and an
application with no package gets its permissions from the site administrator who makes the key.

What was assumed, because the specification leaves it to the build. Each is a line to change here, with the reason, if
the build decides otherwise:
  * THE ROUTE THAT MAKES A KEY TAKES permissions, a list. Absent means none, so a key made without it acts on nothing. They count only when a
    person is named.
  * THE WANTED ROUTE TAKES scope, beside package_id. Since then the scope is what the approved package asks for
    (key.act_for), and a scope the package did not ask for answers 409.
  * THE KEY'S OWN TEAM, for a team-scope key naming nobody, is the team it was made in, as elsewhere.

Written before the code. Scratch databases only: one for this file from conftest, dropped when it finishes."""
import pytest

from oap.records import service as S

from test_charter_v11_gaps import _application_key, _id, _rows
from test_charter_v12_gaps import ACT_FOR, ACT_TEAM, ENTRIES, MAKE_KEY, PASSPHRASE, Cast, _fingerprint, _person, _sign_in, _top
from test_packages_api import HOST_KEYS, WANTED, approve, ready, report, uploaded, wanted_row

ITEMS, TEMPLATES, ITEM_TYPES = "/api/v2/items", "/api/v2/experiments_templates", "/api/v2/items_types"
ALL_WRITES = ("api:entries.write", "api:items.write", "api:templates.write", "api:teams.write")
APPROVED_MESSAGE = "This application's approved permissions do not cover that."
NO_SUCH_ID = 2000000000
NO_SUCH_TEAM = 1999999999
STATUSES = "experiments_status"
A_FILE = {"file": ("note.txt", b"a small file", "text/plain")}
_serial = iter(range(1, 100000))


def _next(word):
    return "%s-%d" % (word, next(_serial))


def _status_url(team, lookup_id=None):
    return "/api/v2/teams/%s/%s%s" % (team, STATUSES, "" if lookup_id is None else "/%d" % lookup_id)


class Reach:
    """dana belongs to Teams A and B. dora belongs to A and is an admin of B. Each has a live session."""

    def __init__(self, client, cfg, pool, world):
        self.cast = Cast(client, cfg, pool, world)
        self.client, self.cfg, self.pool, self.world = client, cfg, pool, world
        cast = self.cast
        self.dora = _person(pool, cfg, "dora", (cast.a,))
        with pool.tx() as tx:
            tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, true)", u=self.dora["id"], t=cast.b)
        cast.cookies["dora"] = _sign_in(pool, cfg, self.dora["id"], cast.a)
        self.team_key = self.key("team")
        self.site_key = self.key("site")

    def key(self, scope, permissions=ALL_WRITES):
        r = self.client.post(MAKE_KEY, json={"app": _next("reach"), "scope": scope, "name": "a key", "permissions": list(permissions)},
                             headers=self.cast.keeper["h"])
        assert r.status_code == 201, r.text
        return {"id": r.json()["id"], "key": r.json()["key"], "h": {"Authorization": r.json()["key"]}}

    def uid(self, who):
        return self.dora["id"] if who == "dora" else self.cast.uid(who)

    def acting(self, key, who, team=None):
        return self.cast.acting(key, self.uid(who), team)

    def record(self, title, owner="bea", path=ENTRIES, read=30, write=30, listed=()):
        """A record of the owner's team, then its permissions set straight in this scratch database."""
        h = self.dora["h"] if owner == "dora" else self.world.h(owner)
        eid = _id(self.client.post(path, json={"title": title}, headers=h))
        return self.permit(path, eid, read, write, listed)

    def permit(self, path, eid, read, write, listed=(), owner=None):
        kind = {ENTRIES: 1, ITEMS: 2}.get(path)
        with self.pool.tx() as tx:
            where = "id = :i AND kind_id = %s" % (kind if kind else "(SELECT kind_id FROM oap.records WHERE id = :i ORDER BY rid DESC LIMIT 1)")
            rid = tx.val("UPDATE oap.records SET canread_base = :r, canwrite_base = :w, owner_id = coalesce(:o, owner_id) "
                         "WHERE %s RETURNING rid" % where, r=read, w=write, o=owner, i=eid)
            for right, principal, pid in listed:
                tx.run("INSERT INTO oap.record_access (rid, access_right, principal, principal_id) VALUES (:rid, :a, :k, :p)",
                       rid=rid, a=right, k=principal, p=pid)
        return eid

    def group(self, team, uid):
        with self.pool.tx() as tx:
            gid = tx.val("INSERT INTO oap.team_groups (team_id, name) VALUES (:t, :n) RETURNING id", t=team, n=_next("group"))
            tx.run("INSERT INTO oap.team_group_members (group_id, user_id) VALUES (:g, :u)", g=gid, u=uid)
        return gid


@pytest.fixture(scope="module")
def reach(client, cfg, pool, world):
    return Reach(client, cfg, pool, world)


def _record_state(pool, kind_id, eid):
    """All a refused request might have touched."""
    with pool.tx() as tx:
        row = dict(tx.one("SELECT * FROM oap.records WHERE kind_id = :k AND id = :i", k=kind_id, i=eid))
        rid = row["rid"]
        return (row, tx.all("SELECT * FROM oap.resource_booking WHERE rid = :r", r=rid), tx.all("SELECT * FROM oap.pins WHERE rid = :r", r=rid),
                tx.all("SELECT * FROM oap.record_access WHERE rid = :r ORDER BY access_right, principal, principal_id", r=rid),
                tx.val("SELECT count(*) FROM oap.comments WHERE rid = :r", r=rid), tx.val("SELECT count(*) FROM oap.uploads WHERE rid = :r", r=rid),
                tx.val("SELECT count(*) FROM oap.record_links WHERE from_rid = :r", r=rid),
                tx.val("SELECT count(*) FROM oap.request_actions WHERE rid = :r", r=rid))


# ------------------------------------------------------------------------------ a team-scope key stays in its team
# Each way dana or dora reaches a Team B record: (name, who, base to read, base to write, how the list names them)
WAYS_IN = (("owner", "dana", 10, 10, None), ("member", "dana", 30, 30, None), ("team-admin", "dora", 20, 20, None),
           ("every-connected-user", "dana", 40, 40, None), ("anyone-with-the-link", "dana", 50, 50, None),
           ("person-listed", "dana", 10, 10, "u"), ("team-listed", "dana", 10, 10, "t"), ("group-listed", "dana", 10, 10, "g"))
WAY_IDS = tuple(w[0] for w in WAYS_IN)


def _in_team_b(reach, way, path=ENTRIES):
    name, who, read, write, listed = way
    eid = reach.record(_next("Team B's"), "bea", path, 10, 10)
    uid = reach.uid(who)
    pid = {"u": uid, "t": reach.cast.b, "g": reach.group(reach.cast.b, uid) if listed == "g" else None}.get(listed)
    reach.permit(path, eid, read, write, [(r, listed, pid) for r in ("r", "w")] if listed else (), owner=uid if name == "owner" else None)
    return who, eid


def _rec04(client, h, eid, item):
    return client.patch("%s/%d" % (ENTRIES, eid), json={"rating": 3}, headers=h)


def _cmt02(client, h, eid, item):
    return client.post("%s/%d/comments" % (ENTRIES, eid), json={"comment": "From the wrong team"}, headers=h)


def _upl02(client, h, eid, item):
    return client.post("%s/%d/uploads" % (ENTRIES, eid), files=A_FILE, headers=h)


def _lnk05(client, h, eid, item):
    return client.post("%s/%d/items_links/%d" % (ENTRIES, eid, item), headers=h)


def _rqa02(client, h, eid, item):
    return client.post("%s/%d/request_actions" % (ENTRIES, eid), json={"target_userid": item, "target_action": 40}, headers=h)


RECORD_ROUTES = (("change", _rec04), ("comment", _cmt02), ("upload", _upl02), ("link", _lnk05))


@pytest.mark.parametrize("name, send", RECORD_ROUTES, ids=[r[0] for r in RECORD_ROUTES])
@pytest.mark.parametrize("way", WAYS_IN, ids=WAY_IDS)
def test_a_team_scope_key_cannot_touch_another_teams_record(client, pool, reach, way, name, send):
    who, eid = _in_team_b(reach, way)
    item = _id(client.post(ITEMS, json={"title": "In Team A"}, headers=reach.world.h("alice")))
    reach.permit(ITEMS, item, 40, 40)
    url = "%s/%d" % (ENTRIES, eid)
    assert reach.cast.by_session(who, "GET", url).status_code == 200        # the person does reach it: the way in is real
    h = reach.acting(reach.team_key, who)
    before, top = _record_state(pool, 1, eid), _top(pool)
    r = send(client, h, eid, item)
    assert _fingerprint(r) == _fingerprint(send(client, h, NO_SUCH_ID, item)), r.text
    assert r.status_code == 404, r.text
    assert _top(pool) == top
    assert _record_state(pool, 1, eid) == before


@pytest.mark.parametrize("way", WAYS_IN, ids=WAY_IDS)
def test_a_team_scope_key_cannot_ask_for_an_action_on_another_teams_record(client, pool, world, reach, way):
    who, eid = _in_team_b(reach, way)
    h = reach.acting(reach.team_key, who)
    before, top = _record_state(pool, 1, eid), _top(pool)
    r = _rqa02(client, h, eid, world.users["bea"])
    assert _fingerprint(r) == _fingerprint(_rqa02(client, h, NO_SUCH_ID, world.users["bea"])), r.text
    assert r.status_code == 404, r.text
    assert _top(pool) == top
    assert _record_state(pool, 1, eid) == before


@pytest.mark.parametrize("way", WAYS_IN, ids=WAY_IDS)
def test_a_new_record_cannot_be_made_from_another_teams_template(client, pool, world, reach, way):
    """A template's body is copied into what is made, so this is a read as well as a write."""
    who, read = way[1], way[2]
    tid = reach.record(_next("Team B's template"), "bea", TEMPLATES)
    uid = reach.uid(who)
    pid = {"u": uid, "t": reach.cast.b, "g": reach.group(reach.cast.b, uid) if way[4] == "g" else None}.get(way[4])
    reach.permit(TEMPLATES, tid, read, way[3], [("r", way[4], pid)] if way[4] else (), owner=uid if way[0] == "owner" else None)
    h = reach.acting(reach.team_key, who)
    top = _top(pool)
    r = client.post(ENTRIES, json={"title": "Copied", "template": tid}, headers=h)
    assert _fingerprint(r) == _fingerprint(client.post(ENTRIES, json={"title": "Copied", "template": NO_SUCH_ID}, headers=h)), r.text
    assert r.status_code == 400, r.text
    assert _top(pool) == top


@pytest.mark.parametrize("way", WAYS_IN, ids=WAY_IDS)
def test_a_link_cannot_point_at_another_teams_record(client, pool, world, reach, way):
    who, target = _in_team_b(reach, way, ITEMS)
    h = reach.acting(reach.team_key, who)
    eid = reach.record(_next("In Team A"), "alice", ENTRIES, 40, 40)
    before, top = _record_state(pool, 1, eid), _top(pool)
    r = _lnk05(client, h, eid, target)
    assert _fingerprint(r) == _fingerprint(_lnk05(client, h, eid, NO_SUCH_ID)), r.text
    assert r.status_code == 404, r.text
    assert _top(pool) == top
    assert _record_state(pool, 1, eid) == before


def test_a_body_cannot_move_a_new_record_to_another_team(client, pool, reach):
    h = reach.acting(reach.team_key, "dora")
    top = _top(pool)
    r = client.post(ENTRIES, json={"title": "Into B", "team": reach.cast.b}, headers=h)
    assert _fingerprint(r) == _fingerprint(client.post(ENTRIES, json={"title": "Into B", "team": NO_SUCH_TEAM}, headers=h)), r.text
    assert r.status_code == 403, r.text
    assert _top(pool) == top


@pytest.mark.parametrize("route", ("create", "change"))
def test_a_list_of_another_team_answers_as_a_team_that_does_not_exist(client, pool, reach, route):
    sid = _id(client.post(_status_url(reach.cast.b), json={"name": _next("B's status")}, headers=reach.dora["h"]))
    h = reach.acting(reach.team_key, "dora")

    def send(team):
        if route == "create":
            return client.post(_status_url(team), json={"name": "Wrong team"}, headers=h)
        return client.patch(_status_url(team, sid), json={"title": "Wrong team"}, headers=h)
    top = _top(pool)
    r = send(reach.cast.b)
    assert _fingerprint(r) == _fingerprint(send(NO_SUCH_TEAM)), r.text
    assert r.status_code == 403, r.text
    assert _top(pool) == top


@pytest.mark.parametrize("listed", ("t", "g"))
def test_a_named_teams_record_reached_only_through_another_team_is_refused(client, pool, world, reach, listed):
    """dana reaches this Team A record only because Team B, or a group of Team B, is on its list."""
    pid = reach.cast.b if listed == "t" else reach.group(reach.cast.b, reach.uid("dana"))
    eid = reach.record(_next("A's, listed for B"), "bob", ENTRIES, 10, 10, [("r", listed, pid), ("w", listed, pid)])
    url = "%s/%d" % (ENTRIES, eid)
    assert reach.cast.by_session("dana", "GET", url).status_code == 200
    before, top = _record_state(pool, 1, eid), _top(pool)
    r = client.patch(url, json={"rating": 2}, headers=reach.acting(reach.team_key, "dana"))
    assert r.status_code == 403, r.text
    assert _top(pool) == top
    assert _record_state(pool, 1, eid) == before


def test_a_team_admin_elsewhere_is_no_team_admin_here(client, pool, reach):
    """dora is an admin of Team B. Acting in Team A she holds no admin rights there, so a base of 20 in B stays shut."""
    who, eid = _in_team_b(reach, ("team-admin", "dora", 20, 20, None))
    r = client.patch("%s/%d" % (ENTRIES, eid), json={"rating": 4}, headers=reach.acting(reach.team_key, who))
    assert r.status_code == 404, r.text


READS = ("{e}", "{e}/comments", "{e}/uploads", "{e}/request_actions", "{e}/items_links", "{e}/revisions", "{e}/tags", "{e}/steps")


@pytest.mark.parametrize("path", READS)
@pytest.mark.parametrize("scope", ("team", "site"))
def test_acting_opens_no_read_of_a_record_on_any_key(client, reach, scope, path):
    who, eid = _in_team_b(reach, WAYS_IN[1])
    key = reach.team_key if scope == "team" else reach.site_key
    h = reach.acting(key, who)
    r = client.get(path.format(e="%s/%d" % (ENTRIES, eid)), headers=h)
    assert r.status_code == 403, r.text
    assert _fingerprint(r) == _fingerprint(client.get(path.format(e="%s/%d" % (ENTRIES, NO_SUCH_ID)), headers=h))


def test_every_route_under_a_team_scope_key_writes_rows_naming_the_team_requested(client, pool, world, reach):
    """dana belongs to two teams. Every route, used in the team named, leaves rows naming that team and no other."""
    h = reach.acting(reach.team_key, "dana")
    eid = reach.record(_next("Dana's in A"), "alice", ENTRIES, 40, 40)
    item = reach.record(_next("Dana's item in A"), "alice", ITEMS, 40, 40)
    sid = _id(client.post(_status_url(reach.cast.a), json={"name": _next("Status")}, headers=world.h("admin")))
    with pool.tx() as tx:
        tx.run("UPDATE oap.teams SET users_canwrite_experiments_status = true WHERE id = :t", t=reach.cast.a)
    top = _top(pool)
    answers = (client.post(ENTRIES, json={"title": "Made"}, headers=h), _rec04(client, h, eid, item), _cmt02(client, h, eid, item),
               _upl02(client, h, eid, item), _lnk05(client, h, eid, item), _rqa02(client, h, eid, world.users["alice"]),
               client.post(_status_url(reach.cast.a), json={"name": _next("Made")}, headers=h),
               client.patch(_status_url(reach.cast.a, sid), json={"title": _next("Changed")}, headers=h))
    assert [r.status_code for r in answers] == [201, 200, 201, 201, 201, 201, 201, 200], [r.text for r in answers]
    rows = _rows(pool, "id > :t", t=top)
    assert rows and {x["team_id"] for x in rows} == {reach.cast.a}


def test_a_site_scope_key_keeps_the_persons_memberships_and_the_row_keeps_the_records_team(client, pool, reach):
    """A module's write can belong to another of the person's teams, so a site-scope key answers as the session."""
    who, eid = _in_team_b(reach, WAYS_IN[1])
    url = "%s/%d" % (ENTRIES, eid)
    top = _top(pool)
    r = client.patch(url, json={"rating": 1}, headers=reach.acting(reach.site_key, who))
    assert r.status_code == 200, r.text
    assert {x["team_id"] for x in _rows(pool, "id > :t", t=top)} == {reach.cast.b}
    assert reach.cast.by_session(who, "PATCH", url, json={"rating": 2}).status_code == 200


def test_a_site_scope_key_may_make_a_record_in_a_team_the_person_administers(client, pool, reach):
    r = client.post(ENTRIES, json={"title": _next("Into B"), "team": reach.cast.b}, headers=reach.acting(reach.site_key, "dora"))
    assert r.status_code == 201, r.text
    with pool.tx() as tx:
        assert tx.val("SELECT team_id FROM oap.records WHERE kind_id = 1 AND id = :i", i=_id(r)) == reach.cast.b


def test_a_site_scope_key_still_stays_in_the_named_team_for_a_list(client, pool, reach):
    top = _top(pool)
    r = client.post(_status_url(reach.cast.b), json={"name": "Into B"}, headers=reach.acting(reach.site_key, "dora"))
    assert r.status_code == 403, r.text
    assert _top(pool) == top


# ------------------------------------------------------------------------------ what a change of a record takes
def _given(reach, who, path, state=None):
    """A record the person owns, in the state the action needs."""
    eid = reach.record(_next("Theirs"), who, path, 30, 30)
    url = "%s/%d" % (path, eid)
    h = reach.dora["h"] if who == "dora" else reach.world.h(who)
    if state == "archived":
        assert reach.client.patch(url, json={"action": "archive"}, headers=h).status_code == 200
    elif state == "deleted":
        assert reach.client.delete(url, headers=h).status_code == 204
    elif state == "locked":
        assert reach.client.patch(url, json={"action": "lock"}, headers=h).status_code == 200
    elif state == "categorized":
        cid = _id(reach.client.post("/api/v2/teams/current/experiments_categories", json={"name": _next("Category")}, headers=h))
        assert reach.client.patch(url, json={"category": cid}, headers=h).status_code == 200
    return eid, url


def _owner(reach):
    return {"action": "updateowner", "userid": reach.world.users["bob"]}


def _team_move(reach):
    return {"action": "updateowner", "userid": reach.dora["id"], "team": reach.cast.b}


# (name, who, path, kind id, state, body or a function of reach for it)
REFUSED = (("lock", "admin", ENTRIES, 1, None, {"action": "lock"}), ("pin", "admin", ENTRIES, 1, None, {"action": "pin"}),
           ("updatemetadatafield", "admin", ENTRIES, 1, None, {"action": "updatemetadatafield", "Mass": "5 g"}),
           ("archive", "admin", ENTRIES, 1, None, {"action": "archive"}), ("unarchive", "admin", ENTRIES, 1, "archived", {"action": "unarchive"}),
           ("destroy", "admin", ENTRIES, 1, None, {"action": "destroy"}), ("restore", "admin", ENTRIES, 1, "deleted", {"action": "restore"}),
           ("updateowner", "admin", ENTRIES, 1, None, _owner), ("updateowner-to-another-team", "dora", ENTRIES, 1, None, _team_move),
           ("forcelock", "admin", ENTRIES, 1, None, {"action": "forcelock"}), ("forceunlock", "admin", ENTRIES, 1, "locked", {"action": "forceunlock"}),
           ("setnextcustomid", "admin", ENTRIES, 1, "categorized", {"action": "setnextcustomid"}),
           ("content_type", "admin", ENTRIES, 1, None, {"content_type": 2}), ("custom_id", "admin", ENTRIES, 1, None, {"custom_id": 7}),
           ("canread-link", "admin", ENTRIES, 1, None, {"canread": {"base": 50}}), ("canread-narrower", "admin", ENTRIES, 1, None, {"canread": {"base": 10}}),
           ("canread-list", "admin", ENTRIES, 1, None, {"canread": {"base": 30, "users": [1]}}), ("canwrite", "admin", ENTRIES, 1, None, {"canwrite": {"base": 40}}),
           ("canbook", "admin", ITEMS, 2, None, {"canbook": {"base": 40}}), ("hide_main_text", "admin", ENTRIES, 1, None, {"hide_main_text": True}),
           ("available", "admin", ITEMS, 2, None, {"available": False}), ("color", "admin", ITEM_TYPES, 4, None, {"color": "#112233"}),
           ("ordering", "admin", TEMPLATES, 3, None, {"ordering": 3}),
           ("canread_target", "admin", TEMPLATES, 3, None, {"canread_target": {"base": 40}}),
           ("canwrite_target", "admin", TEMPLATES, 3, None, {"canwrite_target": {"base": 40}})) + tuple(
    (name, "admin", ITEMS, 2, None, {name: value}) for name, value in (
        ("is_bookable", True), ("book_max_minutes", 5), ("book_max_slots", 2), ("book_can_overlap", False), ("book_users_can_in_past", True),
        ("book_is_cancellable", False), ("book_cancel_minutes", 5), ("booking_window_days", 3), ("is_procurable", True), ("proc_pack_qty", 2),
        ("proc_price_notax", 1.5), ("proc_price_tax", 1.5), ("proc_currency", 1)))
ACTS_OF_THEIR_OWN = (("sign", {"action": "sign", "passphrase": PASSPHRASE, "meaning": 20}), ("timestamp", {"action": "timestamp"}))
ODD = (("capitals", {"action": "Destroy"}), ("a-list", {"action": ["destroy"]}), ("a-number", {"action": 1}), ("unheard-of", {"action": "nonsense"}),
       ("an-unknown-field", {"nonsense": 1}), ("a-column", {"owner_id": 1}), ("the-raw-base", {"canread_base": 50}),
       ("allowed-beside-refused", {"title": "Changed", "canread": {"base": 50}}), ("allowed-beside-an-action", {"title": "Changed", "action": "destroy"}),
       ("action-empty-beside-refused", {"action": None, "canread": {"base": 50}}))


def _body(reach, body):
    return body(reach) if callable(body) else body


@pytest.mark.parametrize("name, who, path, kind_id, state, body", REFUSED, ids=[r[0] for r in REFUSED])
def test_what_an_acting_request_may_not_do_is_refused_and_still_works_for_the_person(client, pool, world, reach, name, who, path, kind_id, state, body):
    eid, url = _given(reach, who, path, state)
    body = _body(reach, body)
    before, top = _record_state(pool, kind_id, eid), _top(pool)
    for key in (reach.team_key, reach.site_key):
        r = client.patch(url, json=body, headers=reach.acting(key, who))
        assert r.status_code == 403, r.text
        assert _top(pool) == top
        assert _record_state(pool, kind_id, eid) == before
    r = reach.cast.by_session(who, "PATCH", url, json=body)
    assert r.status_code == 200, r.text
    assert _record_state(pool, kind_id, eid) != before


def _refused_and_nothing_changed(client, pool, reach, body):
    eid, url = _given(reach, "admin", ENTRIES)
    before, top = _record_state(pool, 1, eid), _top(pool)
    r = client.patch(url, json=body, headers=reach.acting(reach.site_key, "admin"))
    assert r.status_code == 403, r.text
    assert _top(pool) == top
    assert _record_state(pool, 1, eid) == before


@pytest.mark.parametrize("name, body", ACTS_OF_THEIR_OWN, ids=[r[0] for r in ACTS_OF_THEIR_OWN])
def test_a_signature_and_a_timestamp_stay_refused(client, pool, reach, name, body):
    """Each has its own tests for the person."""
    _refused_and_nothing_changed(client, pool, reach, body)


@pytest.mark.parametrize("name, body", ODD, ids=[r[0] for r in ODD])
def test_nothing_else_gets_through_either(client, pool, reach, name, body):
    """Shapes a list of names might miss, each of which reached the record's code."""
    _refused_and_nothing_changed(client, pool, reach, body)


def test_every_refusal_is_one_identical_answer_whether_or_not_the_record_exists(client, reach):
    eid, url = _given(reach, "admin", ENTRIES)
    h = reach.acting(reach.site_key, "admin")
    bodies = [_body(reach, r[5]) for r in REFUSED] + [b for _, b in ACTS_OF_THEIR_OWN + ODD]
    answers = {_fingerprint(client.patch(u, json=b, headers=h)) for b in bodies for u in (url, "%s/%d" % (ENTRIES, NO_SUCH_ID))}
    assert len(answers) == 1, sorted(a[1] for a in answers)
    assert next(iter(answers))[0] == 403


def test_pin_reads_nothing_for_a_reader(client, pool, reach):
    """A reader who could not write once got the whole record, while every read route stayed closed, and left no trace."""
    eid = reach.record(_next("Secret"), "alice", ENTRIES, 30, 10)
    client.post("%s/%d/comments" % (ENTRIES, eid), json={"comment": "Not for applications"}, headers=reach.world.h("alice"))
    r = client.patch("%s/%d" % (ENTRIES, eid), json={"action": "pin"}, headers=reach.acting(reach.site_key, "bob"))
    assert r.status_code == 403, r.text
    assert "Secret" not in r.text and "Not for applications" not in r.text
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.pins WHERE user_id = :u", u=reach.uid("bob")) == 0


@pytest.mark.parametrize("field", ("title", "date", "body", "category", "status", "rating", "metadata"))
@pytest.mark.parametrize("path, lookups", ((ENTRIES, ("experiments_categories", "experiments_status")), (ITEMS, ("resources_categories", "items_status"))),
                         ids=("entry", "item"))
def test_what_an_acting_request_may_do_works(client, world, reach, path, lookups, field):
    eid = reach.record(_next("Plain"), "alice", path, 30, 30)
    url = "%s/%d" % (path, eid)
    value = {"title": "Named", "date": "2026-03-04", "body": "<p>Words</p>", "rating": 4, "metadata": {"extra_fields": {"Mass": {"type": "text", "value": "5"}}}}.get(field)
    if field in ("category", "status"):
        table = lookups[0 if field == "category" else 1]
        value = _id(client.post("/api/v2/teams/%d/%s" % (reach.cast.a, table), json={"name": _next("Allowed")}, headers=world.h("admin")))
    r = client.patch(url, json={field: value}, headers=reach.acting(reach.site_key, "alice"))
    assert r.status_code == 200, r.text
    back = client.get(url, headers=world.h("alice")).json()
    assert back["lastchangeby"] == world.users["alice"]
    if field == "metadata":
        assert "Mass" in str(back["metadata"])
    elif field != "date":
        assert str(back[field]) == str(value)
    else:
        assert str(back[field]).startswith("2026-03-04") or str(back[field]) == "20260304"


def test_the_allowed_fields_go_together(client, world, reach):
    eid = reach.record(_next("Together"), "alice", ENTRIES, 30, 30)
    r = client.patch("%s/%d" % (ENTRIES, eid), json={"title": "All at once", "body": "<p>x</p>", "metadata": "{}", "rating": 1},
                     headers=reach.acting(reach.team_key, "alice"))
    assert r.status_code == 200, r.text


def test_an_action_added_later_is_closed_to_acting_until_someone_opens_it(client, pool, reach, monkeypatch):
    real, called = S._action, []

    def added(tx, p, actor, kind, rec_id, action, body, base_url):
        if action == "added-later":
            called.append(p.acting)
            return {"done": True}
        return real(tx, p, actor, kind, rec_id, action, body, base_url)
    monkeypatch.setattr(S, "_action", added)
    eid, url = _given(reach, "admin", ENTRIES)
    r = client.patch(url, json={"action": "added-later"}, headers=reach.acting(reach.site_key, "admin"))
    assert r.status_code == 403, r.text
    assert called == []
    assert reach.cast.by_session("admin", "PATCH", url, json={"action": "added-later"}).status_code == 200
    assert called == [False]


def test_a_field_added_later_is_closed_to_acting_until_someone_opens_it(client, pool, reach, monkeypatch):
    real, called = S.validate_fields, []

    def added(tx, p, kind, row, body):
        if "added_later" in body:
            called.append(p.acting)
            return []
        return real(tx, p, kind, row, body)
    monkeypatch.setattr(S, "validate_fields", added)
    eid, url = _given(reach, "admin", ENTRIES)
    r = client.patch(url, json={"added_later": 1}, headers=reach.acting(reach.site_key, "admin"))
    assert r.status_code == 403, r.text
    assert called == []
    assert reach.cast.by_session("admin", "PATCH", url, json={"added_later": 1}).status_code == 200
    assert called == [False]


# ------------------------------------------------------------------------------ the application's approved permission
def _scoped(pool, key, scope="site"):
    with pool.tx() as tx:
        tx.run("UPDATE oap.key_limits SET act_for_scope = :s WHERE api_key_id = :k", s=scope, k=key["id"])
    return key


def test_an_application_approved_to_read_items_cannot_make_entries_for_a_person(client, cfg, pool, reach):
    key = reach.key("site", ("api:items.read",))
    top = _top(pool)
    r = client.post(ENTRIES, json={"title": "Past its approval"}, headers=reach.acting(key, "alice"))
    assert r.status_code == 403, r.text
    assert r.json()["message"] == APPROVED_MESSAGE
    assert _top(pool) == top


def test_an_application_approved_to_write_entries_can(client, cfg, pool, reach):
    key = reach.key("site", ("api:entries.write",))
    assert client.post(ENTRIES, json={"title": "Within it"}, headers=reach.acting(key, "alice")).status_code == 201


def test_the_refusal_is_the_same_whoever_is_named(client, cfg, pool, world, reach):
    key = reach.key("site", ("api:items.write",))
    answers = {_fingerprint(client.post(ENTRIES, json={"title": "No"}, headers=dict(key["h"], **{ACT_FOR: str(uid), ACT_TEAM: str(reach.cast.a)})))
               for uid in (world.users["alice"], NO_SUCH_ID)}
    assert len(answers) == 1
    assert next(iter(answers))[0] == 403 and APPROVED_MESSAGE.encode() in next(iter(answers))[1]


def test_a_key_made_with_no_permissions_acts_on_nothing(client, pool, reach):
    r = client.post(MAKE_KEY, json={"app": _next("empty"), "scope": "site", "name": "none"}, headers=reach.cast.keeper["h"])
    assert r.status_code == 201, r.text
    key = {"h": {"Authorization": r.json()["key"]}}
    top = _top(pool)
    assert client.post(ENTRIES, json={"title": "No"}, headers=reach.acting(key, "alice")).status_code == 403
    assert _top(pool) == top


def test_making_the_key_approves_what_an_application_with_no_package_may_do(client, pool, reach):
    top = _top(pool)
    key = reach.key("site", ("api:items.write",))
    rows = [x for x in _rows(pool, "id > :t", t=top) if x["category"] == "apikey.create"]
    assert len(rows) == 1 and rows[0]["detail"]["permissions"] == ["api:items.write"]
    h = reach.acting(key, "alice")
    assert client.post(ITEMS, json={"title": "Allowed"}, headers=h).status_code == 201
    assert client.post(ENTRIES, json={"title": "Refused"}, headers=h).status_code == 403


def test_what_making_the_key_approves_counts_only_when_a_person_is_named(client, pool, reach):
    """A scope gives a key nothing when it names nobody, and neither does what was approved with it."""
    key = reach.key("site", ("api:entries.write", "api:entries.read"))
    top = _top(pool)
    assert client.post(ENTRIES, json={"title": "As nobody"}, headers=key["h"]).status_code == 403
    assert client.get(ENTRIES, headers=key["h"]).status_code == 403
    assert _top(pool) == top


@pytest.mark.parametrize("permissions", (["nonsense"], "api:entries.write", [1], ["API:entries.write"]))
def test_making_the_key_refuses_a_permission_that_is_not_one(client, pool, reach, permissions):
    top = _top(pool)
    r = client.post(MAKE_KEY, json={"app": _next("bad"), "scope": "site", "name": "bad", "permissions": permissions}, headers=reach.cast.keeper["h"])
    assert r.status_code == 400, r.text
    assert _top(pool) == top


def test_making_the_key_refuses_permissions_for_an_application_on_the_record(client, cfg, pool, reach):
    """Its package and its approval say what it holds. The key must not be a second way to say so."""
    app = _next("packaged")
    key = _application_key(pool, cfg, reach.cast.a, app, ("api:entries.read",))
    with pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE id = :k", k=key["id"])
    r = client.post(MAKE_KEY, json={"app": app, "scope": "site", "name": "wider", "permissions": ["api:entries.write"]}, headers=reach.cast.keeper["h"])
    assert r.status_code == 400, r.text


def _lookup(client, world, team):
    return _id(client.post(_status_url(team), json={"name": _next("Lookup")}, headers=world.h("admin")))


# Each route the application key writes through, on each path it is used at, with the one permission it needs.
ROUTES_OF_THE_KEY = (
    ("create-entry", "api:entries.write", lambda c, w, r, h, e: c.post(ENTRIES, json={"title": "x"}, headers=h)),
    ("create-item", "api:items.write", lambda c, w, r, h, e: c.post(ITEMS, json={"title": "x"}, headers=h)),
    ("create-template", "api:templates.write", lambda c, w, r, h, e: c.post(TEMPLATES, json={"title": "x"}, headers=h)),
    ("create-item-type", "api:templates.write", lambda c, w, r, h, e: c.post(ITEM_TYPES, json={"title": "x"}, headers=h)),
    ("change-entry", "api:entries.write", lambda c, w, r, h, e: c.patch("%s/%d" % (ENTRIES, e), json={"rating": 1}, headers=h)),
    ("change-item", "api:items.write", lambda c, w, r, h, e: c.patch("%s/%d" % (ITEMS, r.record(_next("I"), "admin", ITEMS)), json={"rating": 1}, headers=h)),
    ("change-template", "api:templates.write", lambda c, w, r, h, e: c.patch("%s/%d" % (TEMPLATES, r.record(_next("T"), "admin", TEMPLATES)), json={"title": "y"}, headers=h)),
    ("comment", "api:entries.write", lambda c, w, r, h, e: _cmt02(c, h, e, None)),
    ("upload", "api:entries.write", lambda c, w, r, h, e: _upl02(c, h, e, None)),
    ("link", "api:entries.write", lambda c, w, r, h, e: _lnk05(c, h, e, r.record(_next("L"), "admin", ITEMS))),
    ("request", "api:entries.write", lambda c, w, r, h, e: _rqa02(c, h, e, w.users["alice"])),
    ("create-list-entry", "api:teams.write", lambda c, w, r, h, e: c.post(_status_url(r.cast.a), json={"name": _next("New")}, headers=h)),
    ("change-list-entry", "api:teams.write", lambda c, w, r, h, e: c.patch(_status_url(r.cast.a, _lookup(c, w, r.cast.a)), json={"title": _next("Now")}, headers=h)),
)


@pytest.mark.parametrize("name, needed, send", ROUTES_OF_THE_KEY, ids=[r[0] for r in ROUTES_OF_THE_KEY])
def test_each_route_the_key_writes_through_needs_its_permission_and_no_other(client, pool, world, reach, name, needed, send):
    eid = reach.record(_next("Admin's"), "admin", ENTRIES, 30, 30)
    with_it = send(client, world, reach, reach.acting(reach.key("site", (needed,)), "admin"), eid)
    assert 200 <= with_it.status_code < 300, with_it.text
    others = tuple(p for p in ALL_WRITES if p != needed) + ("api:entries.read", "api:items.read")
    fresh = reach.record(_next("Admin's"), "admin", ENTRIES, 30, 30)
    without = send(client, world, reach, reach.acting(reach.key("site", others), "admin"), fresh)
    assert without.status_code == 403, without.text
    assert without.json()["message"] == APPROVED_MESSAGE


# ------------------------------------------------------------------------------ what a job reads, with no person
def _reads(cast):
    b = cast.b
    return ("/api/v2/teams", "/api/v2/teams/%d" % b, "/api/v2/teams/%d/experiments_status" % b, "/api/v2/teams/%d/items_status" % b,
            "/api/v2/teams/%d/experiments_categories" % b, "/api/v2/teams/%d/resources_categories" % b, "/api/v2/teams/%d/teamgroups" % b)


def test_a_job_reads_the_team_lists_of_a_team_its_account_is_not_in(client, cfg, pool, reach):
    key = _application_key(pool, cfg, reach.cast.a, _next("job"), ("api:teams.read",))
    for url in _reads(reach.cast):
        r = client.get(url, headers=key["h"])
        assert r.status_code == 200, (url, r.text)
    sid = _id(client.post(_status_url(reach.cast.b), json={"name": _next("B's")}, headers=reach.dora["h"]))
    assert client.get(_status_url(reach.cast.b, sid), headers=key["h"]).status_code == 200


def test_without_the_permission_each_read_is_refused(client, cfg, pool, reach):
    key = _application_key(pool, cfg, reach.cast.a, _next("no-job"), ("api:entries.read",))
    for url in _reads(reach.cast):
        r = client.get(url, headers=key["h"])
        assert r.status_code == 403, (url, r.text)


def test_a_team_scope_key_reads_only_its_own_team(client, cfg, pool, reach):
    key = _scoped(pool, _application_key(pool, cfg, reach.cast.a, _next("team-job"), ("api:teams.read",)), "team")
    assert client.get("/api/v2/teams/%d" % reach.cast.a, headers=key["h"]).status_code == 200
    assert client.get("/api/v2/teams/%d/experiments_status" % reach.cast.a, headers=key["h"]).status_code == 200
    for url in _reads(reach.cast)[1:]:
        r = client.get(url, headers=key["h"])
        assert r.status_code == 403, (url, r.text)


@pytest.mark.parametrize("method, url", (("GET", "/api/v2/teams/{a}/tags"), ("GET", "/api/v2/users"), ("POST", "/api/v2/teams/{a}/experiments_status"),
                                         ("POST", "/api/v2/teams"), ("DELETE", "/api/v2/teams/{a}/teamgroups/1")))
def test_the_permission_opens_only_those_reads(client, cfg, pool, reach, method, url):
    key = _application_key(pool, cfg, reach.cast.a, _next("narrow"), ("api:teams.read",))
    top = _top(pool)
    r = client.request(method, url.format(a=reach.cast.a), json={"name": "x"} if method == "POST" else None, headers=key["h"])
    assert r.status_code == 403, r.text
    assert _top(pool) == top


def test_naming_a_person_on_a_team_read_is_refused(client, reach):
    key = reach.key("site", ("api:teams.read",))
    for url in _reads(reach.cast):
        r = client.get(url, headers=reach.acting(key, "dana"))
        assert r.status_code == 403, (url, r.text)


# ------------------------------------------------------------------------------ a key on a sealed install
def _key_row(pool, app):
    with pool.tx() as tx:
        return tx.one("SELECT l.api_key_id, l.act_for_scope FROM oap.key_limits l JOIN oap.api_keys k ON k.id = l.api_key_id "
                      "WHERE l.app = :a AND k.revoked_at IS NULL", a=app)


def _want(client, world, app, pkg, **more):
    return client.put("%s/%s" % (WANTED, app), json=dict({"package_id": pkg["id"]}, **more), headers=world.h("sys"))


@pytest.mark.parametrize("scope", ("team", "site"))
def test_a_wanted_request_makes_the_key_with_the_scope_it_names(client, pool, world, scope):
    app = _next("scoped")
    pkg = uploaded(client, world, app, extra={"key": {"act_for": scope}})
    assert approve(client, world, pkg).status_code == 200
    top = _top(pool)
    r = _want(client, world, app, pkg, scope=scope)
    assert r.status_code == 200, r.text
    assert _key_row(pool, app)["act_for_scope"] == scope
    made = [x for x in _rows(pool, "id > :t", t=top) if x["category"] == "apikey.create"]
    assert len(made) == 1 and made[0]["detail"]["act_for_scope"] == scope


def test_a_wanted_request_with_no_scope_makes_a_key_with_none(client, pool, world):
    app = _next("unscoped")
    pkg = uploaded(client, world, app)
    assert approve(client, world, pkg).status_code == 200
    assert _want(client, world, app, pkg).status_code == 200
    assert _key_row(pool, app)["act_for_scope"] is None


def test_a_wanted_request_refuses_a_scope_it_cannot_have(client, pool, world):
    app = _next("badscope")
    pkg = uploaded(client, world, app)
    assert approve(client, world, pkg).status_code == 200
    assert _want(client, world, app, pkg, scope="everyone").status_code == 400
    assert _key_row(pool, app) is None


def test_a_remade_key_reaches_the_host_once(client, pool, world, reach):
    app = _next("remade")
    pkg = ready(client, world, app)
    host = client.post(HOST_KEYS, json={"name": "this file's Host"}, headers=world.h("sys")).json()["key"]
    ref = wanted_row(client, {"Authorization": host}, app)["app_key_ref"]
    assert report(client, host, app, pkg, app_key_ref=ref).status_code == 201
    assert "app_key" not in wanted_row(client, {"Authorization": host}, app)         # the first key has been delivered
    first = _key_row(pool, app)["api_key_id"]
    _revoke(pool, first)
    r = client.post(MAKE_KEY, json={"app": app, "scope": "site", "name": "remade"}, headers=reach.cast.keeper["h"])
    assert r.status_code == 201, r.text
    row = wanted_row(client, {"Authorization": host}, app)
    assert row.get("app_key") == r.json()["key"]
    assert report(client, host, app, pkg, action="update", app_key_ref=row["app_key_ref"]).status_code == 201
    assert "app_key" not in wanted_row(client, {"Authorization": host}, app)


def _revoke(pool, key_id):
    with pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE id = :k", k=key_id)
