# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""A batch read that names its fields reads only those (LabLynx.One's dashboards read many records this way).

A module that reads many records for a few of their fields (a dashboard tile reads every record of a team for its
extra fields) asks the batch read for those fields. Each record's parts that cost reads of their own (history,
comments, steps, uploads, links) are read only when one of them is asked for, so the answer for a team of a
thousand records does not read a thousand records' comments and links nobody asked for. What is asked for is answered
exactly as the whole record answers it."""
import pytest

from oap.records import subs


def _new(client, world, who, body):
    r = client.post("/api/v2/experiments", json=body, headers=world.h(who))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


@pytest.fixture(scope="module")
def recs(client, world):
    h = world.h("alice")
    a = _new(client, world, "alice", {"title": "BRF one", "metadata": '{"extra_fields": {"N": {"type": "number", "value": "7"}}}'})
    b = _new(client, world, "alice", {"title": "BRF two"})
    r = client.post("/api/v2/experiments/%d/comments" % a, json={"comment": "a note"}, headers=h)
    assert r.status_code == 201, r.text
    r = client.post("/api/v2/experiments/%d/experiments_links/%d" % (a, b), json={}, headers=h)
    assert r.status_code == 201, r.text
    return [a, b]


def _batch(client, world, ids, fields=None):
    body = {"ids": ids} if fields is None else {"ids": ids, "fields": fields}
    r = client.post("/api/v2/oap/entries/batch-read", json=body, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    return {x["id"]: x for x in r.json()["records"]}


@pytest.mark.parametrize("fields", (["id", "metadata"], ["id", "title", "comments"], ["id", "experiments_links"],
                                    ["id", "related_experiments_links", "steps", "uploads"]))
def test_each_field_asked_for_is_answered_as_the_whole_record_answers_it(client, world, recs, fields):
    whole = _batch(client, world, recs)
    some = _batch(client, world, recs, fields)
    assert sorted(some) == sorted(recs)
    for rid in recs:
        assert some[rid] == {f: whole[rid].get(f) for f in fields}, (rid, fields)
    if "comments" in fields:
        assert [c["comment"] for c in some[recs[0]]["comments"]] == ["a note"]
    if "experiments_links" in fields:
        assert [x["entityid"] for x in some[recs[0]]["experiments_links"]] == [recs[1]]


def test_a_part_nobody_asked_for_is_not_read(client, world, recs, monkeypatch):
    calls = []
    # A part asked for is read once for all the records (comments_many and the rest), not once a record
    for name in ("list_comments", "list_steps", "list_uploads", "list_links",
                 "comments_many", "steps_many", "uploads_many", "links_many"):
        real = getattr(subs, name)
        monkeypatch.setattr(subs, name, lambda *a, _n=name, _r=real, **k: calls.append(_n) or _r(*a, **k))
    _batch(client, world, recs, ["id", "title", "metadata"])
    assert calls == []
    _batch(client, world, recs, ["id", "comments"])
    assert calls == ["comments_many"]
    calls.clear()
    _batch(client, world, recs)                     # no fields: the whole record, every part read
    assert sorted(set(calls)) == ["comments_many", "links_many", "steps_many", "uploads_many"]
    assert calls.count("links_many") == 4           # one statement for each of the four kinds of link


def test_many_records_are_read_in_one_statement_and_answered_in_the_order_asked(client, world, recs, monkeypatch):
    from oap.records import service
    calls = []
    real = service.fetch_many
    monkeypatch.setattr(service, "fetch_many", lambda *a, **k: calls.append(1) or real(*a, **k))
    gone = 10 ** 9
    r = client.post("/api/v2/oap/entries/batch-read", json={"ids": [recs[1], gone, recs[0]], "fields": ["id", "title"]},
                    headers=world.h("alice"))
    assert r.status_code == 200, r.text
    d = r.json()
    assert [x["id"] for x in d["records"]] == [recs[1], recs[0]] and d["missing"] == [gone]
    assert calls == [1]
    for rid in recs:                                 # each answer is the record GET gives
        one = client.get("/api/v2/experiments/%d" % rid, headers=world.h("alice")).json()
        assert next(x for x in d["records"] if x["id"] == rid)["title"] == one["title"]
