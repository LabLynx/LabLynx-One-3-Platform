# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives record searches through the Compatibility API (Charter Article 8), whose paths and parameters keep the earlier product's
"""A search holding a word nearly every record holds asks the text index for its rarest word only, and still answers
exactly the records holding the whole search: the same rows, in the same order, as asking the index for all of it."""
import pytest

from oap.records import service


def _id(r):
    return int(r.headers["Location"].rstrip("/").rsplit("/", 1)[1])


@pytest.fixture(scope="module")
def made(client, world, pool):
    """Team A's records, every one holding the word 'commonplace'; a few hold 'raremark', some beside it, some apart.
    The statistics are gathered, as the database does on its own once a table has grown."""
    titles = ["commonplace raremark %d" % n if n % 50 == 0 else                  # 4 records in 100 hold 'raremark'
              "raremark apart commonplace %d" % n if n % 50 == 1 else
              "commonplace 50%% done_%d" % n if n % 10 == 2 else
              "commonplace filler %d" % n for n in range(100)]
    ids = []
    for n, title in enumerate(titles):
        who = "bob" if n % 3 else "alice"
        ids.append(_id(client.post("/api/v2/experiments", json={"title": title}, headers=world.h(who))))
    with pool.tx() as tx:
        tx.run("ANALYZE oap.records")
    return ids


def _rows(client, world, who, params):
    r = client.get("/api/v2/experiments", params=params, headers=world.h(who))
    assert r.status_code == 200, r.text
    return [e["id"] for e in r.json()]


def test_the_rarest_word_is_asked_with_the_spaces_around_it(pool, made):
    with pool.tx(readonly=True) as tx:
        assert service._index_piece(tx, "commonplace raremark 1") == " raremark "
        assert service._index_piece(tx, "Commonplace  RAREMARK") == " RAREMARK"      # the words as typed; any case
        assert service._index_piece(tx, "raremark apart") is None                  # no common word: the whole search
        assert service._index_piece(tx, "commonplace") is None                     # one word: the whole search
        assert service._index_piece(tx, "commonplace 5") is None                   # one letter is no help to the index


def test_without_statistics_the_whole_search_is_asked(pool, made, monkeypatch):
    with pool.tx(readonly=True) as tx:
        monkeypatch.setattr(service, "_COMMON_WORD", 2.0)                          # no word reaches it, as with none gathered
        assert service._index_piece(tx, "commonplace raremark 1") is None


SEARCHES = ["commonplace raremark", "commonplace raremark 1", "raremark apart commonplace", "commonplace 50% done_",
            "commonplace 50", "e raremark", "commonplace filler 4", "commonplace nothing", "COMMONPLACE RAREMARK"]


@pytest.mark.parametrize("who", ["alice", "bea", "sys_site"])
def test_the_rows_are_those_of_the_whole_search(client, world, made, monkeypatch, who):
    cases = [dict(q=q, limit=lim, scope=3, order=o) for q in SEARCHES for lim in (5, 100) for o in ("lastchange", "date", "title")]
    with monkeypatch.context() as whole:
        whole.setattr(service, "_index_piece", lambda tx, text: None)
        want = [_rows(client, world, who, dict(c)) for c in cases]
    asked = []
    real = service._index_piece

    def spy(tx, text):
        asked.append(real(tx, text))
        return asked[-1]
    monkeypatch.setattr(service, "_index_piece", spy)
    for case, rows in zip(cases, want):
        assert _rows(client, world, who, dict(case)) == rows, case
    assert " raremark" in asked and " raremark " in asked                         # the rare piece was asked for


def test_the_piece_is_part_of_the_search(pool, made):
    with pool.tx(readonly=True) as tx:
        for q in SEARCHES:
            piece = service._index_piece(tx, q)
            assert piece is None or piece in q, q
