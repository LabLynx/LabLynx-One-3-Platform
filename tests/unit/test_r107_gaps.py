# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The recording gaps of #103 R107 that step 5.10 left open, each closed so that R107 (2) holds: every record an answer shows
is named in an entry saved before anything is sent, and if it can't be recorded nothing is sent.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import json

import pytest

from oap.audit import access

from test_acting_reads import ENTRIES, Sealed, sealed  # noqa: F401  (sealed is a fixture)
from test_access_recording import _fail, _kind, _named, _since
from test_charter_v11_gaps import _top


# ------------------------------------------------------------------------------------ (5) an export download asks again
def test_an_export_download_asks_again_whether_the_person_may_read_each_record(sealed, pool, world, cfg):
    from oap.worker import runner
    eid = sealed.reach.record("Shared for now", "alice", ENTRIES, 30, 30)
    r = sealed.client.post("/api/v2/exports", json={"format": "csv", "experiments": [eid]}, headers=world.h("bob"))
    assert r.status_code == 201, r.text
    runner.run(cfg, once=True)
    url = r.headers["location"].split("testserver", 1)[-1]
    top = _top(pool)
    assert sealed.client.get(url, params={"format": "binary"}, headers=world.h("bob")).status_code == 200
    assert len(_since(pool, top)) == 1
    sealed.reach.permit(ENTRIES, eid, 10, 10)            # the record is closed to everyone but its owner
    top = _top(pool)
    got = sealed.client.get(url, params={"format": "binary"}, headers=world.h("bob"))
    assert got.status_code in (403, 404) and b"Shared for now" not in got.content
    assert _since(pool, top) == []                      # a refused download is no access to a record
