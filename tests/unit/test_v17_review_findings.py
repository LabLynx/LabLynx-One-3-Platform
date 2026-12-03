# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""What an independent review of application sessions found, written before the code. Whoever builds these builds what is
marked, or changes this file and says why. A test with no mark passes today and guards something no other test was seen
to guard: taking the guarded line out makes it fail.

A key alone. A key that names nobody opens the ticket route, the team reads and a job's routes, and nothing else, so a stolen
key reads, changes and removes no record. An application's account sits in no team.

The audit chain. A site changes its timestamp authority in the ordinary course of things. A token that verifies under a
certificate the site once held stays on the record and is reported apart from the comparison, and the chain goes on being
compared with the newest checkpoint whose token verifies under the current certificate. A token that nobody the site ever
trusted signed is still a fault, as test_review_mediums.py shows, and so is a token that is not over its own hash.

What was assumed, because the rule leaves it to the build. Each is a line to change here, with the reason:
  * A SITE CHANGES ITS AUTHORITY THROUGH THE SETTINGS ROUTE, PATCH /api/v2/config. That is what tells a retired certificate
    from one a forger chose: the two look alike in the checkpoint, and test_a_token_from_another_authority_is_found stands.
  * THE ANSWER LISTS WHAT IT DID NOT COMPARE IN retired_upto_ids, the id each such checkpoint reaches, beside anchored_upto_id.
  * THE ANSWER'S RECORD COUNT COMES FROM THE ROUTE, IN request.state.read_count, on every read with no one record, so the
    body is never parsed to count it. audited reads' _how_many stands in here for what the count must equal.
  * LAST USE MOVES WHEN IT IS A MINUTE OLD OR MORE, as a platform session's last_seen_at does.
  * A KEY IS COUNTED BY THE KEY apikeys.from_header READS, whichever way the header spells it.
  * AN APPLICATION'S KEY NAMING NOBODY IS REFUSED WITH THE 403 ITS PERMISSIONS GET TODAY.

Scratch databases only: one for this file from conftest, dropped when it finishes, and one for each chain test."""
import os
import re

import pytest
from fastapi.testclient import TestClient

from oap import errors, ratelimit
from oap.audit import reads as audited_reads
from oap.auth import apikeys
from oap.main import create_app
from oap.packages import limits
from oap.query import structured

from test_acting_reads import ENTRIES, ITEMS, QUERY, SESSION, WHOLE_DAY, _next, _read_only, _rows_since, _top, sealed  # noqa: F401
from test_audit_chain import _tamper
from test_charter_v12_gaps import _fingerprint
from conftest import open_write_lock
from test_review_mediums import _FOUND, _NOTHING_FOUND, chain  # noqa: F401

NOT_BUILT = pytest.mark.xfail(strict=True, reason="not built yet")
ENTRIES_ONLY = ("api:identity.read", "api:entries.read")
JOB = ("api:jobs.write", "api:entries.read", "api:entries.write", "api:teams.write")
# What a key naming nobody still reaches. Each is a route's method and path as the published list spells it.
STILL_OPEN = frozenset((("POST", "/api/v2/oap/application-tickets/redeem"), ("GET", "/api/v2/teams"), ("GET", "/api/v2/teams/{team}"),
                        ("GET", "/api/v2/teams/{team}/{lookup}"), ("GET", "/api/v2/teams/{team}/{lookup}/{lookup_id}"),
                        ("GET", "/api/v2/teams/{team}/teamgroups"), ("GET", "/api/v2/oap/site/assets/{name}"),
                        # an application asks for its own units with its own key; these reach no record
                        ("GET", "/api/v2/oap/units"), ("PUT", "/api/v2/oap/units/{unit_kind}/{name}"), ("DELETE", "/api/v2/oap/units/{unit_kind}/{name}")))


def _account(pool, key):
    with pool.tx() as tx:
        return tx.val("SELECT user_id FROM oap.api_keys WHERE id = :k", k=key["id"])


def _open_record(sealed):
    """A record every signed-in person may read and change, with a comment and a file on it."""
    h = sealed.world.h("alice")
    eid = sealed.reach.record(_next("Open to everyone"), "alice", ENTRIES, 40, 40)
    url = "%s/%d" % (ENTRIES, eid)
    assert sealed.client.patch(url, json={"body": "<p>The body</p>"}, headers=h).status_code == 200
    assert sealed.client.post(url + "/comments", json={"comment": "A comment"}, headers=h).status_code < 300
    upload = sealed.client.post(url + "/uploads", files={"file": ("n.txt", b"the bytes", "text/plain")}, headers=h)
    return eid, url, upload.headers["location"].rsplit("/", 1)[1]


# ------------------------------------------------------------------------------ a key alone
ACTS = (("list", "GET", lambda url, up: ENTRIES, None), ("record", "GET", lambda url, up: url, None), ("comments", "GET", lambda url, up: url + "/comments", None),
        ("attachments", "GET", lambda url, up: url + "/uploads", None), ("file bytes", "GET", lambda url, up: "%s/uploads/%s?format=binary" % (url, up), None),
        ("record export", "GET", lambda url, up: url + "?format=json", None), ("list export", "GET", lambda url, up: ENTRIES + "?format=csv", None),
        ("change", "PATCH", lambda url, up: url, {"title": "Changed by a key alone"}), ("comment", "POST", lambda url, up: url + "/comments", {"comment": "A key alone"}),
        ("remove", "DELETE", lambda url, up: url, None))


@pytest.mark.parametrize("name, method, where, body", ACTS, ids=[a[0] for a in ACTS])
def test_a_key_alone_gets_no_record(sealed, name, method, where, body):
    _eid, url, up = _open_record(sealed)
    r = sealed.client.request(method, where(url, up), json=body, headers=sealed.site["h"])
    assert r.status_code == 403, r.text
    assert r.json()["message"] == limits.NOT_APPROVED


def _route_values(sealed, eid, up):
    return {"kind": "entries", "rec_id": str(eid), "team": str(sealed.a), "user": "me", "upload_id": up, "lookup": "entries_status", "links": "items_links"}


def test_a_key_alone_reaches_nothing_but_the_ticket_route_the_team_reads_and_a_jobs_routes(sealed):
    eid, _url, up = _open_record(sealed)
    values = _route_values(sealed, eid, up)
    opened = {}
    for path, operations in sealed.client.app.openapi()["paths"].items():
        if not path.startswith("/api/v2/"):
            continue
        for method in operations:
            if (method.upper(), path) in STILL_OPEN:
                continue
            own_route = path.startswith("/api/v2/oap/")
            given = dict(values, kind="experiments", lookup="experiments_status") if not own_route else values
            url = re.sub(r"\{(\w+)\}", lambda m: given.get(m.group(1), "1"), path)
            r = sealed.client.request(method.upper(), url, params={"app": "any", "state": "any"} if path.endswith("/start") else None, headers=sealed.site["h"],
                                      follow_redirects=False, json=None if method == "get" else {})
            if r.status_code != 403:
                opened["%s %s" % (method.upper(), path)] = r.status_code
    assert opened == {}


def test_a_key_alone_keeps_the_team_reads_and_the_ticket_route(sealed):
    key = sealed.site
    assert sealed.client.get("/api/v2/teams", headers=key["h"]).status_code == 200
    assert sealed.client.get("/api/v2/teams/%d/teamgroups" % sealed.a, headers=key["h"]).status_code == 200
    assert sealed.redeem(key, sealed.ticket(key, sealed.sign_in("alice"))).status_code == 200


def test_a_key_alone_keeps_a_jobs_routes(sealed):
    key = sealed.install("site", JOB)
    eid = sealed.reach.record(_next("For a job"), "alice", ENTRIES, 30, 30)
    assert sealed.client.post("%s/%d/comments" % (ENTRIES, eid), json={"comment": "From a job"}, headers=key["h"]).status_code == 201
    r = sealed.client.post(QUERY, json={"from": "entries", "select": ["id", "title"]}, headers=key["h"])
    assert r.status_code == 200 and eid in [row[0] for row in r.json()["rows"]]


# ------------------------------------------------------------------------------ an application's account
def test_an_applications_account_made_by_a_wanted_request_sits_in_no_team(sealed, pool):
    key = sealed.install("site", ENTRIES_ONLY)
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.memberships WHERE user_id = :u", u=_account(pool, key)) == 0
    assert sealed.redeem(key, sealed.ticket(key, sealed.sign_in("alice"))).status_code == 200


def test_an_applications_account_made_on_the_key_route_sits_in_no_team(sealed, pool):
    key = sealed.reach.key("site")
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.memberships WHERE user_id = :u", u=_account(pool, key)) == 0


# ------------------------------------------------------------------------------ links a read permission does not cover
@pytest.fixture(scope="module")
def linked(sealed):
    h = sealed.world.h("alice")
    item = sealed.reach.record(_next("An item's title"), "alice", ITEMS, 30, 30)
    entry = sealed.reach.record(_next("A linked entry"), "alice", ENTRIES, 30, 30)
    assert sealed.client.post("%s/%d/items_links/%d" % (ENTRIES, entry, item), headers=h).status_code < 300
    with sealed.pool.tx() as tx:
        title = tx.val("SELECT title FROM oap.records WHERE kind_id = 2 AND id = :i", i=item)
    return entry, item, title, sealed.opened(sealed.install("site", ENTRIES_ONLY), "alice")


READS_OF_THE_ENTRY = (("record", "GET", "%s/%d", None), ("export", "GET", "%s/%d?format=json", None),
                      ("batch read", "POST", "/api/v2/oap/entries/batch-read", True))


@pytest.mark.parametrize("name, method, url, batch", READS_OF_THE_ENTRY, ids=[r[0] for r in READS_OF_THE_ENTRY])
def test_a_link_the_read_permission_does_not_cover_is_left_out(sealed, linked, name, method, url, batch):
    entry, _item, title, opened = linked
    r = sealed.client.request(method, url if batch else url % (ENTRIES, entry), json={"ids": [entry]} if batch else None, headers=opened.h)
    assert r.status_code == 200, r.text
    assert title.encode() not in r.content


def test_a_link_the_read_permission_covers_stays(sealed, linked):
    entry, item, _title, _opened = linked
    got = sealed.client.get("%s/%d" % (ENTRIES, entry), headers=sealed.opened(sealed.site, "alice").h).json()
    assert [link["entityid"] for link in got["items_links"]] == [item]


# ------------------------------------------------------------------------------ what an audited read costs
COUNTED_BY_THE_ROUTE = ("query", "batch read", "bookings", "statuses", "tags", "groups", "team", "me", "info", "extra fields")


@pytest.mark.parametrize("route", COUNTED_BY_THE_ROUTE)
def test_the_rows_count_comes_from_the_route_and_not_from_parsing_the_answer(sealed, pool, monkeypatch, route):
    count_of = audited_reads._how_many

    def must_not_run(body):
        raise AssertionError("the answer was parsed to count it")

    opened, top = sealed.opened(sealed.site, "alice"), _top(pool)
    monkeypatch.setattr(audited_reads, "_how_many", must_not_run)
    r = sealed.read(opened.h, route)
    monkeypatch.setattr(audited_reads, "_how_many", count_of)
    assert r.status_code == 200, r.text
    assert _rows_since(pool, top, "read.act_for")[0]["detail"]["count"] == count_of(r.content)


def test_last_use_moves_at_most_once_a_minute(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    sealed.age(opened, last_used_at="30 seconds")
    was = opened.row(pool)["last_used_at"]
    assert sealed.read(opened.h, "record").status_code == 200
    assert opened.row(pool)["last_used_at"] == was


def test_last_use_moves_again_after_a_minute(sealed, pool):
    opened = sealed.opened(sealed.site, "alice")
    sealed.age(opened, last_used_at="61 seconds")
    was = opened.row(pool)["last_used_at"]
    assert sealed.read(opened.h, "record").status_code == 200
    assert opened.row(pool)["last_used_at"] > was


# ------------------------------------------------------------------------------ the rate limit and the query's sources
@pytest.mark.parametrize("spelled", ("Bearer %s", "bearer %s", "BEARER   %s"), ids=("Bearer", "lower case", "more spaces"))
def test_one_key_has_one_allowance_however_the_header_spells_it(client, world, spelled):
    key, kept = world.keys["alice"], client.app.state.limiter
    client.app.state.limiter = ratelimit.Limiter(burst=2, sustained=0.01)
    try:
        for _n in range(2):
            assert client.get("/api/v2/info", headers={"Authorization": key}).status_code == 200
        assert client.get("/api/v2/info", headers={"Authorization": spelled % key}).status_code == 429
    finally:
        client.app.state.limiter = kept


def test_a_source_added_to_the_query_stays_closed_to_a_request_for_a_person(sealed, monkeypatch):
    opened = sealed.opened(sealed.site, "alice")
    closed = _fingerprint(sealed.client.post(QUERY, json={"from": "memberships"}, headers=opened.h))
    monkeypatch.setitem(structured.SOURCE_FIELDS, "added later", {"id": ("1", "n")})
    monkeypatch.setitem(structured.SOURCE_SELECT, "added later", ["id"])
    assert _fingerprint(sealed.client.post(QUERY, json={"from": "added later"}, headers=opened.h)) == closed


# ------------------------------------------------------------------------------ the chain, when the authority changes
def _change_authority(chain):
    """As a site administrator does it, on the settings route, to the authority nobody has used here yet."""
    with chain.pool.tx() as tx:
        uid = tx.val("SELECT id FROM oap.users WHERE is_sysadmin ORDER BY id LIMIT 1")
        team = tx.val("SELECT team_id FROM oap.memberships WHERE user_id = :u", u=uid)
        _kid, key = apikeys.create(tx, apikeys.read_pepper(chain.cfg.api_key_pepper_file), uid, team, "the settings", can_write=True)
    if not chain.cfg.write_lock_record_file.startswith(os.path.dirname(chain.cfg.files_root)):   # #103 R115: open it
        chain.cfg.write_lock_record_file = os.path.join(os.path.dirname(chain.cfg.files_root), "write-lock-record.json")
        open_write_lock(chain.cfg)
    with TestClient(create_app(chain.cfg)) as client:
        r = client.patch("/api/v2/config", json={"ts_url": chain.stranger.url, "ts_cert": chain.stranger.ca_pem}, headers={"Authorization": key})
    assert r.status_code < 300, r.text


def test_a_changed_authority_finds_nothing_wrong_with_a_chain_nobody_touched(chain):
    cp = chain.stamped()
    _change_authority(chain)
    assert chain.answers() == _NOTHING_FOUND
    res = chain.verifier()
    assert res["anchored_upto_id"] is None and res["retired_upto_ids"] == [cp["upto_id"]]


def test_the_next_night_after_a_changed_authority_anchors_the_chain_again(chain):
    old = chain.stamped()
    _change_authority(chain)
    new = chain.stamped()
    assert chain.answers() == _NOTHING_FOUND
    res = chain.verifier()
    assert res["anchored_upto_id"] == new["upto_id"] and res["retired_upto_ids"] == [old["upto_id"]]


def test_a_cut_past_the_new_authoritys_checkpoint_is_still_found(chain):
    chain.stamped()
    _change_authority(chain)
    new = chain.stamped()
    chain.cut_from(new["upto_id"])
    assert chain.answers() == _FOUND


def test_a_rewrite_past_the_new_authoritys_checkpoint_is_still_found(chain):
    chain.stamped()
    _change_authority(chain)
    new = chain.stamped()
    chain.rewrite_from(new["upto_id"])
    assert chain.answers() == _FOUND


def test_a_row_cut_under_a_retired_token_is_still_found(chain):
    """A retired token proves less, and its row and hash are still compared."""
    old = chain.stamped()
    _change_authority(chain)
    assert chain.verifier()["ok"]
    chain.cut_from(old["upto_id"])
    assert chain.answers() == _FOUND


def test_a_failed_run_is_not_compared_once_the_chain_is_whole_again(chain):
    """A failed run's row carries a token. Had it been picked, a chain put right would still fail."""
    cp = chain.stamped()
    victim = chain.ids()[2]
    was = chain.tx.val("SELECT new_value FROM oap.audit_events WHERE id = :i", i=victim)
    _tamper(chain.con, "UPDATE oap.audit_events SET new_value = 'changed' WHERE id = :i", i=victim)
    done = chain.night()
    assert done["ok"] is False and done["timestamped"]
    _tamper(chain.con, "UPDATE oap.audit_events SET new_value = :v WHERE id = :i", v=was, i=victim)
    assert chain.answers() == _NOTHING_FOUND
    assert chain.verifier()["anchored_upto_id"] == cp["upto_id"]


# ------------------------------------------------------------------------------ what the rules hold when one line goes
def test_another_teams_shared_status_is_not_in_a_team_scope_keys_list(sealed):
    name = _next("Shared by Team B")
    r = sealed.client.post("/api/v2/teams/%d/experiments_status" % sealed.b, json={"name": name, "is_private": 0},
                           headers=sealed.reach.dora["h"])
    assert r.status_code == 201, r.text
    url = "/api/v2/teams/%d/experiments_status" % sealed.a
    wide = sealed.client.get(url, headers=sealed.opened(sealed.site, "dana").h)
    assert name in [s["title"] for s in wide.json()]                    # the entry is shared: the rule is what keeps it out
    narrow = sealed.client.get(url, headers=sealed.opened(sealed.team, "dana").h)
    assert narrow.status_code == 200 and name not in [s["title"] for s in narrow.json()]


def test_a_booking_held_by_another_team_is_not_in_a_team_scope_keys_list(sealed, pool, world):
    """A booking carried from another system can belong to the booker's team while the item is this team's."""
    item = sealed.reach.record(_next("A shared bookable"), "alice", ITEMS, 40, 40)
    assert sealed.client.patch("%s/%d" % (ITEMS, item), json={"is_bookable": 1}, headers=world.h("alice")).status_code == 200
    ev = int(sealed.client.post("/api/v2/events/%d" % item, json={"start": "2031-01-01T10:00:00", "end": "2031-01-01T11:00:00", "title": "Held"},
                                headers=world.h("alice")).headers["location"].rsplit("/", 1)[1])
    with pool.tx() as tx:
        tx.run("UPDATE oap.events SET team_id = :t WHERE id = :i", t=sealed.b, i=ev)
    # A read for a person answers the current team's bookings, as 2.x does, so only a site-scope
    # key itself still lists a booking another team holds; the team-scope key's rule is still what keeps it out below
    wide = sealed.client.get("/api/v2/events", params=WHOLE_DAY, headers=world.h("sys_site"))
    assert ev in [e["id"] for e in wide.json()]
    acting = sealed.client.get("/api/v2/events", params=WHOLE_DAY, headers=sealed.opened(sealed.site, "dana").h)
    assert acting.status_code == 200 and ev not in [e["id"] for e in acting.json()]
    narrow = sealed.client.get("/api/v2/events", params=WHOLE_DAY, headers=sealed.opened(sealed.team, "dana").h)
    assert narrow.status_code == 200 and ev not in [e["id"] for e in narrow.json()]


@pytest.mark.parametrize("column", ("api_key_id", "app"))
def test_a_session_of_one_key_or_application_opens_nothing_for_another(sealed, pool, column):
    """Each column stands alone: the same token, with only that one no longer this key's or this application's."""
    opened = sealed.opened(sealed.site, "alice")
    assert sealed.read(opened.h, "record").status_code == 200
    with pool.tx() as tx:
        if column == "app":
            tx.run("UPDATE oap.application_sessions SET app = :a WHERE id = :i", a=sealed.team["app"], i=opened.row(pool)["id"])
        else:
            tx.run("UPDATE oap.application_sessions SET api_key_id = :k WHERE id = :i", k=sealed.team["id"], i=opened.row(pool)["id"])
    assert SESSION in opened.h
    assert _fingerprint(sealed.read(opened.h, "record")) == sealed.closed(opened.h)


# ------------------------------------------------------------------------------ a ticket in read-only mode
def _counts(pool):
    """How many rows each of the platform's tables holds."""
    with pool.tx() as tx:
        names = [r["t"] for r in tx.all("SELECT tablename AS t FROM pg_tables WHERE schemaname = 'oap' ORDER BY 1")]
        return {n: tx.val('SELECT count(*) FROM oap."%s"' % n) for n in names}


def test_a_ticket_is_redeemed_in_read_only_mode_and_opens_a_session(sealed, pool):
    key = sealed.install("site", ENTRIES_ONLY)
    cookie = sealed.sign_in("alice")
    with _read_only(pool):
        r = sealed.redeem(key, sealed.ticket(key, cookie))
    assert r.status_code == 200, r.text
    assert r.json().get("app_session")


def test_redeeming_in_read_only_mode_writes_only_the_spending_the_session_and_its_audit_row(sealed, pool):
    key = sealed.install("site", ENTRIES_ONLY)
    ticket = sealed.ticket(key, sealed.sign_in("alice"))
    top = _top(pool)
    with _read_only(pool):
        before = _counts(pool)
        assert sealed.redeem(key, ticket).status_code == 200
        after = _counts(pool)
    grew = {n: after[n] - before[n] for n in after if after[n] != before[n]}
    assert grew == {"saml_replay": 1, "application_sessions": 1, "audit_events": 1}, grew
    with pool.tx() as tx:
        assert tx.val("SELECT category FROM oap.audit_events WHERE id > :t", t=top) == "application.identity"


def test_read_only_mode_still_refuses_the_same_keys_other_writes(sealed, pool):
    key = sealed.install("site", JOB)
    eid = sealed.reach.record(_next("Closed in read-only mode"), "alice", ENTRIES, 30, 30)
    with _read_only(pool):
        r = sealed.client.post("%s/%d/comments" % (ENTRIES, eid), json={"comment": "From a job"}, headers=key["h"])
    assert r.status_code == 403 and r.json()["message"] == errors.READ_ONLY_MESSAGE


def test_a_spent_ticket_is_still_spent_in_read_only_mode(sealed, pool):
    key = sealed.install("site", ENTRIES_ONLY)
    ticket = sealed.ticket(key, sealed.sign_in("alice"))
    with _read_only(pool):
        assert sealed.redeem(key, ticket).status_code == 200
        assert sealed.redeem(key, ticket).status_code == 403


# ------------------------------------------------------------------------------ a team-scope key, as the Host installs it
def test_a_team_scope_key_with_no_seat_reads_its_own_team(sealed):
    """Its account sits in no team, so its team reads come from the key's team and not from a membership."""
    key = sealed.install("team", ("api:identity.read", "api:teams.read"))
    for url in ("/api/v2/teams/current", "/api/v2/teams/%d" % sealed.a, "/api/v2/teams/%d/teamgroups" % sealed.a,
                "/api/v2/teams/%d/experiments_status" % sealed.a):
        r = sealed.client.get(url, headers=key["h"])
        assert r.status_code == 200, (url, r.text)


def test_a_team_scope_key_with_no_seat_reads_no_other_team(sealed):
    key = sealed.install("team", ("api:identity.read", "api:teams.read"))
    other = sealed.world.teams["B"]
    assert sealed.client.get("/api/v2/teams/%d/teamgroups" % other, headers=key["h"]).status_code == 403
