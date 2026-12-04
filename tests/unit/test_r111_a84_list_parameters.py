# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: a scratch Platform on a private PostgreSQL server (no network, no other product)
# oap-vocabulary: compatibility-api - drives the record list through the Compatibility API's own paths and parameters
"""A84 for 3 alone (#103 R111, R41, D31): the platform's own answers to a mistyped list.

On the platform, a list read with order=nonsense, sort=nonsense, limit=abc, limit=-2 or limit=10001 answers 400 and
changes nothing; limit=-1 on a team holding more than 15 records answers more than 15 and never more than 10,000. The
divergence record lists D31, and what it says the platform does is exactly what the platform does. Only the platform's
answers are asserted: nothing here is read from, or compared with, any other system.
"""
import json
import os

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PATH = "/api/v2/experiments"
REFUSED = ({"order": "nonsense"}, {"sort": "nonsense"}, {"limit": "abc"}, {"limit": "-2"}, {"limit": "10001"})
MOST = 10000


def _d31():
    with open(os.path.join(REPO, "docs", "design", "divergences.json"), encoding="utf-8") as fh:
        return next(r for r in json.load(fh)["divergences"] if r[0] == "D31")


def _changes(pool):
    with pool.tx(readonly=True) as tx:
        return tx.one("SELECT (SELECT count(*) FROM oap.records) AS records, "
                      "(SELECT count(*) FROM oap.audit_events WHERE category NOT LIKE 'read.%') AS events, "
                      "(SELECT max(modified_at) FROM oap.records) AS changed")


@pytest.fixture(scope="module")
def sixteen(client, world):
    for n in range(16):
        r = client.post(PATH, json={"title": "list parameter %d" % n}, headers=world.h("alice"))
        assert r.status_code == 201, r.text
    return 16


def _rows(r):
    assert r.status_code == 200, r.text
    return r.json()


def test_the_divergence_record_lists_d31_with_the_platforms_own_answers():
    row = _d31()
    mine = row[3]
    for word in ("400", "changes nothing", "10000", "-1", "order", "sort"):
        assert word in mine, word
    assert "15" not in mine                        # the record's answer column says only what the platform does


@pytest.mark.parametrize("params", REFUSED, ids=lambda p: "%s=%s" % next(iter(p.items())))
def test_a_mistyped_list_answers_400_and_changes_nothing(client, world, pool, sixteen, params):
    before = _changes(pool)
    r = client.get(PATH, params=params, headers=world.h("alice"))
    assert r.status_code == 400, r.text
    assert set(r.json()) >= {"code", "message", "description"}
    assert _changes(pool) == before


def test_limit_minus_one_answers_every_record_up_to_the_most_a_list_holds(client, world, pool, sixteen):
    h = world.h("alice")
    before = _changes(pool)
    rows = _rows(client.get(PATH, params={"limit": "-1"}, headers=h))
    assert 15 < len(rows) <= MOST
    assert rows == _rows(client.get(PATH, params={"limit": str(MOST)}, headers=h))
    assert len(rows) == len(_rows(client.get(PATH, params={"limit": "100"}, headers=h)))      # all of them: fewer than 100
    assert _changes(pool) == before


def test_the_edges_of_the_range_are_not_refused(client, world, sixteen):
    h = world.h("alice")
    for limit in ("0", "1", str(MOST)):
        assert client.get(PATH, params={"limit": limit}, headers=h).status_code == 200


# ---------------------------------------------------------------------------------------- planted faults
def test_planted_a_list_that_quietly_falls_back_is_found(client, world, pool, sixteen, monkeypatch):
    """The check fails when the platform stops refusing: with the limit rule made lax, the 400 expectation is not met."""
    from oap.records import service as records
    monkeypatch.setattr(records, "MOST_ROWS", 10 ** 9)
    r = client.get(PATH, params={"limit": "10001"}, headers=world.h("alice"))
    assert r.status_code != 400                    # the refusal above is what tells this fault from the real behavior


def test_planted_a_limit_minus_one_that_reads_the_default_is_found(client, world, sixteen, monkeypatch):
    from oap.records import service as records
    monkeypatch.setattr(records, "MOST_ROWS", 15)
    rows = _rows(client.get(PATH, params={"limit": "-1"}, headers=world.h("alice")))
    assert not 15 < len(rows)                      # a list cut at the default answers 15, which the real test refuses
