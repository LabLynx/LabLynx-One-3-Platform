# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (pure checks of a package manifest; no database, no server)
"""Shared app storage (3.0.3, D.5805, R3): a package declares its collections in its manifest and asks for
storage:<collection>:read and :write. The Platform and the Host read the declaration the same way, word for word.

Before 11.2c both refused it: the manifest key storage was not allowed, and the Host refused a storage permission, so no
packaged app could use the store. Proved here: a good declaration passes both; each kind of bad one is refused by both
with the same words; a storage permission passes both permission checks."""
import copy

import pytest


from oap.packages import manifest as P
from oap_host import package as H

GOOD = {"permissions": ["storage:samples:read", "storage:samples:write", "storage:notes:read"],
        "storage": {"collections": {"samples": {"scope": "team", "searchable": ["status", "lot"], "reason": True,
                                                "write": "admin"},
                                    "notes": {}}}}


def test_a_good_declaration_passes_both():
    assert P.storage_problems(GOOD) == [] and H.storage_problems(GOOD) == []
    assert "storage" in P.OPTIONAL_KEYS and P.OPTIONAL_KEYS == H.OPTIONAL_KEYS
    for perm in ("storage:samples:read", "storage:a_b9:write", "api:entries.read"):
        assert P.PERMISSION.match(perm) and H.PERMISSION.match(perm), perm
    for perm in ("storage:Samples:read", "storage:samples:delete", "storage::read", "storage:samples"):
        assert not P.PERMISSION.match(perm) and not H.PERMISSION.match(perm), perm


def _bad(change):
    m = copy.deepcopy(GOOD)
    change(m)
    return m


BAD = {
    "not an object": lambda m: m.update(storage=["samples"]),
    "another key": lambda m: m["storage"].update(tables={}),
    "no collections": lambda m: m["storage"].update(collections={}),
    "a bad name": lambda m: m["storage"]["collections"].update({"Bad-Name": {}}),
    "a bad scope": lambda m: m["storage"]["collections"]["samples"].update(scope="site"),
    "a bad write": lambda m: m["storage"]["collections"]["samples"].update(write="anyone"),
    "a bad field": lambda m: m["storage"]["collections"]["samples"].update(searchable=["a b"]),
    "reason not true or false": lambda m: m["storage"]["collections"]["samples"].update(reason="yes"),
    "an entry key not known": lambda m: m["storage"]["collections"]["samples"].update(sql="SELECT 1"),
    "a collection not asked for": lambda m: m["storage"]["collections"].update(other={}),
}


@pytest.mark.parametrize("name", sorted(BAD))
def test_each_bad_declaration_is_refused_by_both_in_the_same_words(name):
    m = _bad(BAD[name])
    assert P.storage_problems(m) and P.storage_problems(m) == H.storage_problems(m), name
