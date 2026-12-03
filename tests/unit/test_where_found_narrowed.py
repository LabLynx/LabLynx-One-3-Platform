# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives records and their parts through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names
# TARGETS: any (the Platform's own unit test, on its test database; touches no application)
"""Where-found first gathers the records that can hold the word from indexes.

* For words in every one of the twelve places, and for words that only the stored text holds (HTML markup in the main
  text, an extra field's name or type, its other options), the narrowed statement answers EXACTLY what testing every
  record answers: the same records, each with the same places.
* The record's own columns are found through the trigram index of migration 0022 (records_find_trgm_ix), not by reading
  every record of the team; on the old code there is no such index and the plan cannot name it."""
import json
import types

import pytest

from oap.search import found as F
from oap.search.grammar import like_escape

E = "/api/v2/experiments"
SITE = types.SimpleNamespace(site_scope=True, only_team=None)


def _new(client, world, who="alice", **body):
    r = client.post(E, json=body, headers=world.h(who))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


@pytest.fixture(scope="module")
def planted(client, world):
    h = world.h("alice")
    meta = json.dumps({"extra_fields": {"Lotnamezq": {"type": "select", "value": "pickzqone",
                                                      "options": ["pickzqone", "pickzqtwo"]}}})
    a = _new(client, world, title="Narrow zqtitle", body="<p><strong>zqbody</strong> text</p>", metadata=meta)
    b = _new(client, world, title="Plain one")
    for path, body in (("/comments", {"comment": "a zqnote"}), ("/steps", {"body": "a zqstep"}), ("/tags", {"tag": "zqtag"})):
        assert client.post("%s/%d%s" % (E, b, path), json=body, headers=h).status_code in (200, 201)
    up = client.post("%s/%d/uploads" % (E, b), files={"file": ("zqfile.txt", b"inside", "text/plain")}, headers=h)
    assert up.status_code == 201, up.text
    for i in range(30):
        _new(client, world, title="filler %d" % i, body="<p>nothing here %d</p>" % i)
    return {"a": a, "b": b}


def _answer(tx, word, teams, candidates):
    sql, params = F.statement(SITE, False, candidates=candidates)
    rows = tx.all(sql, **dict(params, k=1, teams=teams, cap=F.MOST, w="%" + like_escape(word) + "%",
                              r117_any=[]))                    # no value hidden from this caller (#103 R117)
    return {r["id"]: [F.LABELS[i] for i in range(12) if r["f%d" % i]] for r in rows}


WORDS = ("zqtitle", "zqbody", "strong", "Lotnamezq", "select", "pickzqtwo", "pickzqone", "zqnote", "zqstep", "zqtag",
         "zqfile", "Alice", "Test", "filler", "nothing", "plain", "20", "-", "a", "%", "_", "nowhere at all")


def test_the_narrowed_statement_answers_exactly_what_testing_every_record_answers(pool, world, planted):
    teams = sorted(world.teams.values())
    with pool.tx(readonly=True) as tx:
        for word in WORDS:
            narrowed, every = _answer(tx, word, teams, True), _answer(tx, word, teams, False)
            assert narrowed == every, word
        assert _answer(tx, "zqbody", teams, True)[planted["a"]] == ["the write-up"]
        assert "a field" in _answer(tx, "pickzqtwo", teams, True)[planted["a"]]
        assert planted["b"] in _answer(tx, "zqnote", teams, True)


ARM = "oap.record_find_text(q.title, q.body, q.metadata, q.custom_id, q.elabid) ILIKE :w"


def test_the_record_columns_are_found_through_the_trigram_index(pool, world, planted):
    """The statement's own arm for the record's columns, planned with every way in but an index condition switched off,
    can be served by the trigram index alone (on the old code there is no such index or function). Which plan the
    database picks for the whole statement depends on the data's statistics; a load run measures that."""
    assert ARM in F.CANDIDATES
    with pool.tx(readonly=True) as tx:
        for off in ("enable_seqscan", "enable_indexscan", "enable_indexonlyscan"):
            tx.run("SET LOCAL %s = off" % off)
        plan = "\n".join(r[0] for r in tx.rows("EXPLAIN SELECT q.rid FROM oap.records q WHERE " + ARM, w="%zqtitle%"))
        got = {r[0] for r in tx.rows("SELECT q.id FROM oap.records q WHERE q.kind_id = 1 AND " + ARM, w="%zqtitle%")}
    assert "records_find_trgm_ix" in plan, plan
    assert planted["a"] in got
