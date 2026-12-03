# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
# TARGETS: any (the Platform's own unit test, on its test database; touches no application)
"""Where one word is found (LabLynx.One's Search): a word in each of the
twelve places finds the record and says where; the permission rule is in the statement, so a record the caller may not
read is never named; archived records and deleted notes are not searched; an attached file's name is searched and its
contents never are; a % typed is a character; the route answers while the site is read-only; and nothing typed is
written to the audit log."""
import json

import pytest

W = "/api/v2/oap/entries/where-found"
E = "/api/v2/experiments"


def _new(client, world, who="alice", **body):
    r = client.post(E, json=body, headers=world.h(who))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


@pytest.fixture(scope="module")
def planted(client, world):
    h = world.h("alice")
    meta = json.dumps({"extra_fields": {"Lot": {"type": "text", "value": "zqfieldword"}}})
    eid = _new(client, world, title="Found zqtitleword", body="<p>zqbodyword</p>", metadata=meta)
    url = "%s/%d" % (E, eid)
    assert client.post(url + "/comments", json={"comment": "a zqnoteword note"}, headers=h).status_code == 201
    assert client.post(url + "/steps", json={"body": "a zqstepword step"}, headers=h).status_code == 201
    assert client.post(url + "/tags", json={"tag": "zqtagword"}, headers=h).status_code in (200, 201)
    up = client.post(url + "/uploads", files={"file": ("zqfileword.txt", b"zqinsideword is only inside", "text/plain")},
                     headers=h)
    assert up.status_code == 201, up.text
    other = _new(client, world, title="Another zqtitleword 50% done")
    hidden = _new(client, world, who="bea", title="Hidden zqtitleword")          # team B
    gone = _new(client, world, title="Archived zqtitleword")
    assert client.patch("%s/%d" % (E, gone), json={"action": "archive"}, headers=h).status_code == 200
    return {"eid": eid, "other": other, "hidden": hidden, "gone": gone}


def _found(client, world, word, who="alice", teams=None, **more):
    teams = teams if teams is not None else [world.teams["A"], world.teams["B"]]
    r = client.post(W, json=dict({"word": word, "teams": teams}, **more), headers=world.h(who))
    assert r.status_code == 200, r.text
    return {int(k): v for k, v in r.json()["found"].items()}


def test_every_place_finds_the_record_and_says_where(client, world, planted):
    eid = planted["eid"]
    for word, where in (("zqtitleword", "the title"), ("zqbodyword", "the write-up"), ("zqfieldword", "a field"),
                        ("zqnoteword", "a note"), ("zqstepword", "a step"), ("zqtagword", "a tag"),
                        ("zqfileword", "an attached file"), ("Alice Test", "the owner")):
        got = _found(client, world, word)
        assert eid in got and where in got[eid], (word, got.get(eid))


def test_a_file_is_found_by_its_name_never_by_what_it_holds(client, world, planted):
    assert _found(client, world, "zqinsideword") == {}


def test_case_is_ignored_and_a_word_is_found_inside_another(client, world, planted):
    assert planted["eid"] in _found(client, world, "ZQTITLE")


def test_a_percent_sign_is_a_character_not_a_wildcard(client, world, planted):
    got = _found(client, world, "50%")
    assert planted["other"] in got and planted["eid"] not in got


def test_what_the_caller_may_not_read_is_never_named(client, world, planted):
    as_alice = _found(client, world, "zqtitleword")
    assert planted["hidden"] not in as_alice
    assert planted["hidden"] in _found(client, world, "zqtitleword", who="bea")
    assert planted["eid"] not in _found(client, world, "zqtitleword", who="bea")


def test_archived_records_are_not_searched(client, world, planted):
    assert planted["gone"] not in _found(client, world, "zqtitleword")


def test_only_narrows_and_teams_narrow(client, world, planted):
    got = _found(client, world, "zqtitleword", only=[planted["other"]])
    assert list(got) == [planted["other"]]
    assert _found(client, world, "zqtitleword", only=[]) == {}
    assert _found(client, world, "zqtitleword", teams=[world.teams["B"]]) == {}


def test_bad_bodies_are_refused(client, world):
    for body in ({}, {"word": "", "teams": [1]}, {"word": "x"}, {"word": "x", "teams": []},
                 {"word": "x", "teams": ["a"]}, {"word": "x", "teams": [1], "limit": 0}, {"word": "x" * 501, "teams": [1]}):
        assert client.post(W, json=body, headers=world.h("alice")).status_code == 400, body
    assert client.post("/api/v2/oap/nothing/where-found", json={"word": "x", "teams": [1]},
                       headers=world.h("alice")).status_code in (400, 404)


def test_nothing_typed_is_written_down(client, world, pool, planted):
    _found(client, world, "zqsecretlookup")
    with pool.tx(readonly=True) as tx:
        hits = tx.val("SELECT count(*) FROM oap.audit_events WHERE CAST(detail AS text) LIKE '%zqsecretlookup%'")
    assert hits == 0
