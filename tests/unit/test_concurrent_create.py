# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""Records made at the same moment each get their own id (found 2026-11-12, when two creates at once collided).

Eight people's worth of creates at once answered 500 on about one in sixteen: a record's id is the kind's
sequence, moved past the highest id held, and two transactions doing that together could set the sequence
back under an id the other had just taken. Scratch databases only: one for this file from conftest."""
import concurrent.futures as cf


def test_creates_at_the_same_moment_all_succeed_with_distinct_ids(client, world):
    def one(_i):
        r = client.post("/api/v2/experiments", json={}, headers=world.h("alice"))
        return r.status_code, r.headers.get("location", "")
    with cf.ThreadPoolExecutor(8) as ex:
        got = list(ex.map(one, range(80)))
    codes = [c for c, _l in got]
    assert codes.count(201) == 80, sorted(set(codes))
    ids = [int(loc.rsplit("/", 1)[-1]) for _c, loc in got]
    assert len(set(ids)) == 80
