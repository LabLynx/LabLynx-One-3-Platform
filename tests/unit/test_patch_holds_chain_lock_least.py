# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""A change answers the record with its history read last.

A PATCH answers the whole record, history included, inside the change's transaction. Reading the history reads
oap.audit_events, so it first appends the transaction's queued audit rows and takes the audit chain's site-wide lock
until COMMIT. The history is therefore read after every other part of the answer (comments, steps, files,
links), so the lock is held for the history and the commit only. The answer is unchanged, the history in its place."""
from oap import db


def test_after_the_chain_lock_only_the_history_is_read(client, world, monkeypatch):
    h = world.h("alice")
    r = client.post("/api/v2/experiments", json={"title": "lock order"}, headers=h)
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    seen = []
    real = db.Tx._exec

    def spy(self, sql, **params):
        seen.append(sql)
        return real(self, sql, **params)
    monkeypatch.setattr(db.Tx, "_exec", spy)
    r = client.patch("/api/v2/experiments/%d" % eid, json={"title": "lock order, changed"}, headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["title"] == "lock order, changed" and any("title" in str(c) for c in body["changelog"]), body["changelog"]
    first = next(i for i, s in enumerate(seen) if "audit_append" in s or "audit_events" in s)
    after = [s for s in seen[first:] if "audit_append" not in s and "audit_events" not in s]
    parts = [s for s in after if any(t in s for t in ("oap.comments", "oap.steps", "oap.uploads", "resource_booking",
                                                       "oap.links", "record_links"))]
    assert parts == [], "parts of the answer read while the chain's lock is held: %s" % [p[:80] for p in parts]
