# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""Search answers exactly the records it should, judged on seeded records alone (#103 R48, replacing "search behaves like
the earlier product"; John Jones, Home task 1222, question 573).

Records are made here with words nobody else uses, so each search has one expected list of ids, written from what each
record holds. Nothing is read from, or compared with, any other product.

Proved: q is a case-insensitive substring of title, body, extra-field values, tags, custom id, the elabid (whole or its
start) and the date as text, and it matches exactly what a bare extended token matches; extended reads the grammar (field
filters, ranges, AND, OR, NOT, parentheses), and a bare token is a substring that reaches the same places, so extended=1
means 'contains 1'; a search that can't be read answers 400; results are filtered by the permission engine before limit
and offset, so a page is never short because of a record the person can't read."""
import json

import pytest

URL = "/api/v2/experiments"


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _ids(client, h, **params):
    params.setdefault("limit", 500)
    r = client.get(URL, params=params, headers=h)
    assert r.status_code == 200, r.text
    return [x["id"] for x in r.json()]


@pytest.fixture(scope="module")
def seeded(client, world):
    h = world.h("alice")
    s = {}

    def make(name, **body):
        s[name] = _id(client.post(URL, json={"title": name, "body": "n", **{k: v for k, v in body.items() if k == "body"}},
                                  headers=h))
        patch = {k: v for k, v in body.items() if k not in ("body", "tags", "lock")}
        if patch:
            assert client.patch("%s/%d" % (URL, s[name]), json=patch, headers=h).status_code == 200
        for t in body.get("tags", ()):
            assert client.post("%s/%d/tags" % (URL, s[name]), json={"tag": t}, headers=h).status_code == 201
        if body.get("lock"):
            assert client.patch("%s/%d" % (URL, s[name]), json={"action": "lock"}, headers=h).status_code == 200
    make("MixedCaseTitleZQ")
    make("plain1", body="<p>bodyneedleZQ here</p>")
    make("plain2", custom_id=90909090)
    make("plain3", date="2018-04-02", rating=5, tags=["tagneedlezq"], lock=True)
    make("plain4", rating=2, date="2018-09-30",
         metadata=json.dumps({"extra_fields": {"Batch": {"type": "text", "value": "ExtraNeedleZQ"}}}))
    s["elabid"] = client.get("%s/%d" % (URL, s["plain1"]), headers=h).json()["elabid"]
    return s


def test_q_is_a_case_insensitive_substring_of_title_body_custom_id_elabid_and_date(client, world, seeded):
    h = world.h("alice")
    assert _ids(client, h, q="mixedcasetitlezq") == [seeded["MixedCaseTitleZQ"]]
    assert _ids(client, h, q="MIXEDCASETITLEZQ") == [seeded["MixedCaseTitleZQ"]]
    assert _ids(client, h, q="CASETITLE") == [seeded["MixedCaseTitleZQ"]]
    assert _ids(client, h, q="BODYNEEDLE") == [seeded["plain1"]]
    assert _ids(client, h, q="9090909") == [seeded["plain2"]]
    assert seeded["plain1"] in _ids(client, h, q=seeded["elabid"]) and seeded["plain1"] in _ids(client, h, q=seeded["elabid"][:12])
    assert _ids(client, h, q="2018-04") == [seeded["plain3"]]
    assert _ids(client, h, q="nothing-holds-this-zq") == []


def test_q_reaches_tags_and_extra_field_values_case_insensitively(client, world, seeded):
    h = world.h("alice")
    assert _ids(client, h, q="tagneedlezq") == [seeded["plain3"]]
    assert _ids(client, h, q="TAGNEEDLE") == [seeded["plain3"]]
    assert _ids(client, h, q="extraneedlezq") == [seeded["plain4"]]
    assert _ids(client, h, q="eXtRaNeEdLe") == [seeded["plain4"]]


def test_a_bare_extended_token_is_a_substring_that_reaches_tags_and_extra_fields(client, world, seeded):
    h = world.h("alice")
    assert _ids(client, h, extended="TAGNEEDLE") == [seeded["plain3"]]
    assert _ids(client, h, extended="extraneedle") == [seeded["plain4"]]
    assert _ids(client, h, extended="mixedcase") == [seeded["MixedCaseTitleZQ"]]


@pytest.mark.parametrize("word", ["tagneedlezq", "EXTRANEEDLE", "bodyneedlezq", "CaseTitle", "9090909", "nothing-holds-zq"])
def test_q_and_a_bare_extended_token_answer_the_same_records(client, world, seeded, word):
    h = world.h("alice")
    assert sorted(_ids(client, h, q=word)) == sorted(_ids(client, h, extended=word))


def test_extended_one_means_contains_one_not_the_number_one(client, world, seeded):
    h = world.h("alice")
    got = set(_ids(client, h, extended="1"))
    assert seeded["plain1"] in got            # its title holds a 1 and its elabid holds one
    for rid in got & {v for v in seeded.values() if isinstance(v, int)}:
        assert "1" in json.dumps(client.get("%s/%d" % (URL, rid), headers=h).json()).lower()   # every answer holds a 1
    assert _ids(client, h, extended="id:%d" % seeded["plain1"]) == [seeded["plain1"]]


GRAMMAR = (
    ("rating exact", "rating:5 plain", {"plain3"}),
    ("rating range", "rating:2..5 plain", {"plain3", "plain4"}),
    ("rating at least", "rating:>=3 plain", {"plain3"}),
    ("date range", "date:2018-01-01..2018-06-30 plain", {"plain3"}),
    ("date after", "date:>2018-04-02 plain", {"plain1", "plain2", "plain4"}),
    ("date before or on", "date:<=2018-04-02 plain", {"plain3"}),
    ("tag", "tag:tagneedlezq", {"plain3"}),
    ("locked", "locked:yes plain", {"plain3"}),
    ("not locked", "locked:no plain", {"plain1", "plain2", "plain4"}),
    ("custom id", "custom_id:90909090", {"plain2"}),
    ("author", "author:alice plain4", {"plain4"}),
    ("timestamped", "timestamped:yes plain", set()),
    ("AND", "plain rating:5 AND locked:yes", {"plain3"}),
    ("OR", "plain3 OR plain4", {"plain3", "plain4"}),
    ("NOT", "plain NOT locked:yes", {"plain1", "plain2", "plain4"}),
    ("parentheses", "(plain3 OR plain4) AND rating:>=3", {"plain3"}),
    ("AND binds tighter than OR", "plain1 OR plain3 AND locked:no", {"plain1"}),
)


@pytest.mark.parametrize("what,text,want", GRAMMAR, ids=[g[0] for g in GRAMMAR])
def test_a_grammar_form_answers_exactly_the_records_that_hold_it(client, world, seeded, what, text, want):
    got = [i for i in _ids(client, world.h("alice"), extended=text)]
    assert sorted(got) == sorted(seeded[n] for n in want), what


@pytest.mark.parametrize("text", ["(plain", "plain)", "locked:perhaps", "rating:many", "date:not-a-date"])
def test_a_search_that_cannot_be_read_answers_400(client, world, seeded, text):
    assert client.get(URL, params={"extended": text}, headers=world.h("alice")).status_code == 400


def test_results_are_filtered_by_the_permission_engine_before_limit_and_offset(client, world):
    mine, theirs = [], []
    for i in range(6):
        who = "alice" if i % 2 == 0 else "bea"
        rid = _id(client.post(URL, json={"title": "pagezq %d" % i}, headers=world.h(who)))
        (mine if who == "alice" else theirs).append(rid)
    h = world.h("alice")
    for how in ("q", "extended"):
        everything = _ids(client, h, **{how: "pagezq"})
        assert sorted(everything) == sorted(mine) and not set(theirs) & set(everything)
        pages, off = [], 0
        while True:
            page = _ids(client, h, limit=2, offset=off, **{how: "pagezq"})
            if not page:
                break
            pages.append(page)
            off += 2
        assert [len(p) for p in pages] == [2, 1]               # no page is short for a record the person can't read
        assert sorted(sum(pages, [])) == sorted(mine)
    assert sorted(_ids(client, world.h("bea"), q="pagezq")) == sorted(theirs)
