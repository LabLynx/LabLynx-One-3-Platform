# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server (no network, no other product)
# oap-vocabulary: compatibility-api - drives the record list through the Compatibility API's own search parameters
"""A42 for 3 alone (#103 R111, R48): the search probes answer the records they should.

Records are seeded here, each differing in every field a search reads, and the expected id list of each probe (q, tags,
status, category, owner, date range, extended=1) is worked out from what was seeded, never read from another system.
Every probe is asked three ways it can go wrong as well: a record outside the answer must be absent, the answer must
hold every record that matches, and a search nobody may read answers nothing. The extended grammar's own forms are in
test_search_grammar.py.
"""
import pytest


def _id(r):
    return int(r.headers["location"].rsplit("/", 1)[-1])


@pytest.fixture(scope="module")
def seeded(client, world, pool):
    admin, bob = world.h("admin"), world.h("bob")
    mk = lambda who, title, body: _id(client.post("/api/v2/experiments", json={"title": title, "body": body}, headers=who))
    ids = {"a": mk(admin, "Photon yield", "<p>sample ZEBRA-9 prepared</p>"),
           "b": mk(admin, "Kinetics run", "<p>nothing special</p>"),
           "c": mk(bob, "photon scatter", "<p>bobs entry</p>")}
    st = _id(client.post("/api/v2/teams/current/experiments_status", json={"name": "Probe status", "color": "29AEB9"}, headers=admin))
    ct = _id(client.post("/api/v2/teams/current/experiments_categories", json={"name": "Probe category", "color": "4A90D9"}, headers=admin))
    one = lambda k: "/api/v2/experiments/%d" % ids[k]
    assert client.patch(one("a"), json={"status": st, "category": ct, "date": "2026-02-10", "custom_id": 4242}, headers=admin).status_code == 200
    assert client.patch(one("b"), json={"date": "2026-05-20"}, headers=admin).status_code == 200
    assert client.patch(one("c"), json={"date": "2026-08-01", "status": st}, headers=bob).status_code == 200
    assert client.post(one("a") + "/tags", json={"tag": "probe-tag"}, headers=admin).status_code == 201
    assert client.post(one("c") + "/tags", json={"tag": "probe-tag"}, headers=bob).status_code == 201
    with pool.tx() as tx:
        ids["elabid_b"] = tx.val("SELECT elabid FROM oap.records WHERE id = :i", i=ids["b"])
    ids.update(status=st, category=ct)
    return ids


def _ask(client, world, who="admin", **params):
    r = client.get("/api/v2/experiments", params=dict(params, limit=100), headers=world.h(who))
    assert r.status_code == 200, r.text
    return {x["id"] for x in r.json()}


def _mine(seeded, *names):
    return {seeded[n] for n in names}


def _only(got, seeded):
    return got & {seeded["a"], seeded["b"], seeded["c"]}


CASES = (
    ("q: a title substring, any case", {"q": "PHOTON"}, "a c"),
    ("q: a body substring", {"q": "zebra-9"}, "a"),
    ("q: the custom id", {"q": "4242"}, "a"),
    ("q: the date", {"q": "2026-05-20"}, "b"),
    ("q: a word nobody holds", {"q": "no-such-word-anywhere"}, ""),
    ("tags: one tag", {"tags[]": "probe-tag"}, "a c"),
    ("tags: a tag nobody has", {"tags[]": "other-tag"}, ""),
    ("status", {"status": "{status}"}, "a c"),
    ("category", {"cat": "{category}"}, "a"),
    ("owner", {"owner": "{bob}"}, "c"),
    ("date range", {"extended": "date:2026-01-01..2026-06-30"}, "a b"),
    ("date after", {"extended": "date:>2026-05-20"}, "c"),
    ("extended=1 is the search for 1", {"extended": "1"}, "a b c"),
    ("two probes at once", {"q": "photon", "owner": "{bob}"}, "c"),
)


@pytest.mark.parametrize("what,params,want", CASES, ids=[c[0] for c in CASES])
def test_each_search_probe_answers_exactly_the_seeded_records_it_should(client, world, seeded, what, params, want):
    sub = {"status": seeded["status"], "category": seeded["category"], "bob": world.users["bob"]}
    ask = {k: (v.format(**sub) if isinstance(v, str) else v) for k, v in params.items()}
    got = _only(_ask(client, world, **ask), seeded)
    assert got == _mine(seeded, *want.split()), what


def test_a_record_the_reader_may_not_read_is_never_found(client, world, seeded):
    """The answer is filtered by the permission engine before limit and offset: a person in another team finds none."""
    for params in ({"q": "photon"}, {"tags[]": "probe-tag"}, {"extended": "title:photon"}):
        assert not _only(_ask(client, world, who="bea", **params), seeded), params


def test_the_answer_is_cut_by_limit_after_the_filter(client, world, seeded):
    r = client.get("/api/v2/experiments", params={"q": "photon", "limit": 1}, headers=world.h("admin"))
    assert r.status_code == 200 and len(r.json()) == 1 and r.json()[0]["id"] in _mine(seeded, "a", "c")


# ---------------------------------------------------------------------------------------- planted faults
def test_planted_a_probe_whose_expected_list_is_wrong_fails(client, world, seeded):
    got = _only(_ask(client, world, q="photon"), seeded)
    assert got != _mine(seeded, "a")                 # an expected list that misses "c" is refused by the probe above
    assert got != _mine(seeded, "a", "b", "c")       # and so is one that holds a record the search should not find
