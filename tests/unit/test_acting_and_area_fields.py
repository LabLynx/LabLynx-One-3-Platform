# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""What the build of acting for a person and of an area's extra fields added beyond the acceptance tests: the mark in the code agrees with the catalog, a
number in a header buys no allowance, a timestamp stays the person's own, and a kept answer is never out of date.
Scratch databases only."""
import json

import pytest
from fastapi.testclient import TestClient

from oap import db, settings as settings_mod
from oap.main import create_app
from oap.records import extra_fields

from test_charter_v11_gaps import _id
from test_charter_v12_gaps import ACT_FOR, ACT_TEAM, ENTRIES, FIELDS, Cast, _marked, _norm, _top


@pytest.fixture(scope="module")
def cast(client, cfg, pool, world):
    return Cast(client, cfg, pool, world)


def _marked_in_code(routes):
    marked = set()
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:
            marked |= _marked_in_code(inner.routes)
        elif getattr(getattr(r, "endpoint", None), "oap_acts_for", False):
            marked |= {(m, _norm(r.path)) for m in r.methods - {"HEAD", "OPTIONS"}}
    return marked


def test_the_mark_in_the_code_is_the_mark_in_the_catalog(client):
    assert _marked() and _marked_in_code(client.app.routes) == _marked()


def test_a_header_with_nothing_in_it_is_never_ignored(client, world, pool, cast):
    key = cast.key("site")
    top = _top(pool)
    assert client.post(ENTRIES, json={"title": "Empty"}, headers=dict(world.h("alice"), **{ACT_FOR: ""})).status_code == 403
    r = client.post(ENTRIES, json={"title": "Empty"}, headers=dict(key["h"], **{ACT_FOR: "", ACT_TEAM: str(cast.a)}))
    assert r.status_code == 400
    assert _top(pool) == top


def test_a_header_sent_twice_answers_400(client, pool, cast):
    key = cast.key("site")
    h = list(cast.acting(key, "alice").items()) + [(ACT_FOR, str(cast.uid("bob")))]
    top = _top(pool)
    assert client.post(ENTRIES, json={"title": "Twice"}, headers=h).status_code == 400
    assert _top(pool) == top


@pytest.mark.parametrize("value", ("2147483648", "99999999999999999999", "9" * 5000))
def test_a_number_too_long_for_an_id_is_nobody(client, pool, cast, value):
    key = cast.key("site")
    plain = client.post(ENTRIES, json={"title": "No one"}, headers=dict(cast.acting(key, "alice"), **{ACT_FOR: "0"}))
    r = client.post(ENTRIES, json={"title": "No one"}, headers=dict(cast.acting(key, "alice"), **{ACT_FOR: value}))
    assert (r.status_code, r.json()["message"]) == (403, plain.json()["message"])


def test_a_closed_route_says_nothing_about_who_was_named(client, cast):
    key = cast.key("site")
    real = client.get(ENTRIES, headers=cast.acting(key, "alice"))
    none = client.get(ENTRIES, headers=dict(cast.acting(key, "alice"), **{ACT_FOR: "2147483647"}))
    assert real.status_code == 403 and real.content == none.content


def test_a_timestamp_stays_the_persons_own_act(client, pool, cast):
    h = cast.acting(cast.key("site"), "alice")
    eid = _id(client.post(ENTRIES, json={"title": "To be stamped"}, headers=h))
    top = _top(pool)
    r = client.patch("%s/%d" % (ENTRIES, eid), json={"action": "timestamp"}, headers=h)
    assert r.status_code == 403, r.text
    assert _top(pool) == top


def test_a_new_number_each_time_buys_no_allowance(cfg, world, pool, cast):
    """The header is the caller's to choose: what it names only counts once every check has passed."""
    limited = settings_mod.Settings(**{**cfg.__dict__, "rate_burst": 60, "rate_sustained": 20})
    for credential in (world.h("alice"), cast.key("site")["h"], {"Authorization": "oap_1_" + "x" * 43}):
        with TestClient(create_app(limited)) as client:
            limiter = client.app.state.limiter
            stopped = limiter.clock()
            limiter.clock = lambda: stopped
            codes = [client.get(ENTRIES, headers=dict(credential, **{ACT_FOR: str(2000000 + n), ACT_TEAM: str(cast.a)})).status_code
                     for n in range(61)]
            assert 429 not in codes[:60] and codes[60] == 429, codes


# ------------------------------------------------------------------------------ a kept answer
def _read(client, h, team=None):
    r = client.get(FIELDS % "entries", params={"team": team} if team else None, headers=h)
    assert r.status_code == 200, r.text
    return {e["name"]: e for e in r.json()["fields"]}


def _meta(pool, eid, doc):
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb) WHERE kind_id = 1 AND id = :i", m=db.jsonb(doc), i=eid)


def _field(value):
    return {"extra_fields": {"Kept": {"type": "text", "value": value}}}


def _values(answer, name="Kept"):
    return sorted(v["value"] for t in answer[name]["teams"] for v in t["values"])


def test_every_change_shows_at_the_next_read(client, world, pool):
    site, alice, bob = world.h("sys_site"), world.h("alice"), world.h("bob")
    eid = _id(client.post(ENTRIES, json={"title": "Kept answer"}, headers=alice))
    url = "%s/%d" % (ENTRIES, eid)
    _meta(pool, eid, _field("first"))
    assert _values(_read(client, site)) == ["first"]
    _meta(pool, eid, _field("second"))
    assert _values(_read(client, site)) == ["second"]
    # a change made through the API, with no column of the record's but the permission
    assert client.patch(url, json={"canread": {"base": 10}}, headers=alice).status_code == 200
    assert "Kept" in _read(client, alice) and "Kept" not in _read(client, bob)
    assert client.patch(url, json={"canread": {"base": 10, "users": [world.users["bob"]]}}, headers=alice).status_code == 200
    assert _values(_read(client, bob)) == ["second"]          # only the named-permission table changed for this one
    assert client.patch(url, json={"canread": {"base": 10}}, headers=alice).status_code == 200
    assert "Kept" not in _read(client, bob)
    assert client.patch(url, json={"canread": {"base": 30}}, headers=alice).status_code == 200
    with pool.tx() as tx:
        tx.run("UPDATE oap.teams SET name = 'Team A, renamed' WHERE id = :t", t=world.teams["A"])
    try:
        assert {t["name"] for t in _read(client, site)["Kept"]["teams"]} == {"Team A, renamed"}
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.teams SET name = 'Team A' WHERE id = :t", t=world.teams["A"])
    assert client.delete(url, headers=alice).status_code == 204
    assert "Kept" not in _read(client, site)


def test_two_changes_in_one_transaction_still_show(client, world, pool):
    """Two rows of one earlier transaction changing together in one later one: a plain exclusive-or would cancel out."""
    site, alice = world.h("sys_site"), world.h("alice")
    ids = [_id(client.post(ENTRIES, json={"title": "Pair %d" % n}, headers=alice)) for n in range(2)]
    with pool.tx() as tx:
        for eid in ids:
            tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb) WHERE kind_id = 1 AND id = :i", m=db.jsonb(_field("pair one")), i=eid)
    assert _values(_read(client, site)).count("pair one") == 1
    with pool.tx() as tx:
        for eid in ids:
            tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb) WHERE kind_id = 1 AND id = :i", m=db.jsonb(_field("pair two")), i=eid)
    assert "pair two" in _values(_read(client, site)) and "pair one" not in _values(_read(client, site))


def test_two_callers_never_share_an_answer_their_reach_differs_on(client, world, pool):
    site, alice, bea = world.h("sys_site"), world.h("alice"), world.h("bea")
    eid = _id(client.post(ENTRIES, json={"title": "Private to bea"}, headers=bea))
    _meta(pool, eid, {"extra_fields": {"Beas": {"type": "text", "value": "bea's value"}}})
    assert client.patch("%s/%d" % (ENTRIES, eid), json={"canread": {"base": 10}}, headers=bea).status_code == 200
    assert "Beas" in _read(client, bea) and "Beas" in _read(client, site)
    assert "Beas" not in _read(client, alice)


def test_a_change_never_costs_more_than_one_statement_and_the_read_stays_one(client, world, pool, monkeypatch):
    from test_charter_v12_gaps import REQUESTS, _beyond, _Statements
    h = world.h("sys_site")
    counted = _Statements(monkeypatch)
    baseline = counted.of(lambda: client.get(REQUESTS, params={"state": "not-a-number"}, headers=h))
    _read(client, h)
    assert len(_beyond(counted.of(lambda: _read(client, h)), baseline)) == 1


@pytest.mark.parametrize("doc", (
    {"extra_fields": {"Odd": {"type": "text", "value": "v", "group_id": "not a number", "position": "nor this"}}},
    {"extra_fields": {"Odd": {"value": "v", "group_id": 1e300, "position": -1e300}}},
    {"extra_fields": {"Odd": {"value": "v", "options": "not a list"}}},
    {"extra_fields": {"Odd": "not an object"}},
    {"extra_fields": ["not", "an", "object"]},
    {"lablynx": {"extra_fields_groups": [{"name": "no id"}, "not an object"]}, "extra_fields": {"Odd": {"value": "v", "group_id": 1}}},
    {"lablynx": "not an object", "extra_fields": {"Odd": {"value": True}}},
), ids=("words-for-numbers", "huge-numbers", "options-text", "field-text", "fields-list", "groups-odd", "metadata-key-text"))
def test_a_record_with_odd_metadata_does_not_stop_the_read(client, world, pool, doc):
    """Metadata is whatever a client wrote, so one odd record must not take the whole area's answer down."""
    eid = _id(client.post(ENTRIES, json={"title": "Odd metadata"}, headers=world.h("alice")))
    _meta(pool, eid, doc)
    try:
        assert client.get(FIELDS % "entries", headers=world.h("sys_site")).status_code == 200
    finally:
        _meta(pool, eid, None)


def test_a_value_that_is_not_text_reads_as_it_would_one_record_at_a_time(client, world, pool):
    from area_fields_worked_out import worked_out
    site = world.h("sys_site")
    eid = _id(client.post(ENTRIES, json={"title": "Not text"}, headers=world.h("alice")))
    doc = {"extra_fields": {"N1": {"value": 7}, "N2": {"value": 1.50}, "N3": {"value": True}, "N4": {"value": ["a", "it's"]}, "N5": {"value": 0},
                            "N6": {"value": []}, "N7": {"value": {"k": 1}}, "N8": {"value": None}, "N9": {"value": ""}}}
    _meta(pool, eid, doc)
    try:
        team = world.teams["A"]
        want = {e["name"]: e for e in worked_out([{"team": team, "metadata": json.dumps(doc)}], {team: "Team A"})}
        got = _read(client, site)
        for name, e in want.items():
            assert got[name]["filled"] == e["filled"] and _values(got, name) == _values({name: e}, name), name
    finally:
        _meta(pool, eid, None)


def _as_stored(value):
    """(jsonb_typeof, ->>) for a value, as the database hands a field to _text."""
    if value is None:
        return "null", None
    if isinstance(value, str):
        return "string", value
    kind = {bool: "boolean", int: "number", float: "number", list: "array", dict: "object"}[type(value)]
    return kind, json.dumps(value)


@pytest.mark.parametrize("value, want", (
    ("&lt;1.0", "<1.0"), ("pH &gt; 12 &amp; rising", "pH > 12 & rising"), ("&#60;2", "<2"), ("<1.0", "<1.0"),
    ("&amp;lt;1.0", "&lt;1.0"),                                 # once, never twice
    ("savannah ", "savannah"), ("  a\tb\n", "a\tb"), ("&nbsp;x&#32;", "x"), ("\u00a0x\u2003", "x"),
    (["Glucose"], "Glucose"), (["PWTA", "None"], "PWTA, None"), (["a,b", "c"], "a,b, c"), ([" a ", "", None, "&lt;b"], "a, <b"),
    ([1, 2.5, True, None], "1, 2.5, True"), ([["x"], {"k": 1}], "['x'], {'k': 1}"),
    (7, "7"), (1.50, "1.5"), (0, "0"), (True, "True"), (False, "False"), ({"k": "&lt;"}, "{'k': '<'}"),
), ids=str)
def test_a_value_reads_as_it_does_on_2x(value, want):
    assert extra_fields._text(*_as_stored(value)) == want


@pytest.mark.parametrize("value, shows, filled", (
    (None, None, False), ("", None, False), ([], None, False),
    ("   ", None, True), ("&nbsp;", None, True), ("&#32;", None, True), ([""], None, True), ([None], None, True), ([" ", "&nbsp;"], None, True),
    ("x", "x", True), (0, "0", True), (False, "False", True), ({}, "{}", True),
), ids=str)
def test_filled_is_a_separate_question_from_what_shows(value, shows, filled):
    stored = _as_stored(value)
    assert extra_fields._text(*stored) == shows and extra_fields._holds(*stored) is filled


def test_a_field_with_no_value_key_holds_nothing():
    assert extra_fields._text(None, None) is None and extra_fields._holds(None, None) is False


def test_values_that_read_the_same_are_one_value_in_the_answer(client, world, pool):
    """Through the route: the merged value carries every record's count, and a blank one counts as filled and lists nothing."""
    alice, site = world.h("alice"), world.h("sys_site")
    held = ("&lt;1.0", "<1.0", "<1.0 ", ["<1.0"], ["&lt;1.0", ""], "   ")
    ids = [_id(client.post(ENTRIES, json={"title": "Reads the same"}, headers=alice)) for _ in held]
    for eid, value in zip(ids, held):
        _meta(pool, eid, {"extra_fields": {"Reads the same": {"type": "text", "value": value}}})
    try:
        got = _read(client, site)["Reads the same"]
        team = next(t for t in got["teams"] if t["id"] == world.teams["A"])
        assert team["values"] == [{"value": "<1.0", "records": 5}]
        assert (team["records"], team["filled"]) == (6, 6)
    finally:
        for eid in ids:
            _meta(pool, eid, None)


def test_an_answer_built_at_start_is_checked_like_any_other(client, world, pool):
    site = world.h("sys_site")
    eid = _id(client.post(ENTRIES, json={"title": "Before the start"}, headers=world.h("alice")))
    _meta(pool, eid, _field("at the start"))
    client.app.state.extra_fields.warm(pool)
    assert "at the start" in _values(_read(client, site))
    _meta(pool, eid, _field("after the start"))
    got = _values(_read(client, site))
    assert "after the start" in got and "at the start" not in got
    _meta(pool, eid, None)
