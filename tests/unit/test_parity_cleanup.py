# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: elab-facing - the parity suite's own cleanup, in the words of the system it probes (Charter 7.5, Article 8)
"""A parity run leaves no tag of its own behind. The run of 2026-10-31 left zz-103-reproduced on 2.x: the end
of a run deleted only the tag named for that run, and the ledger never heard of the other one. These tests
drive the real run() and recover() against a stand-in server, so nothing reaches a live system."""
import importlib
import os
import sys

import httpx
import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PARITY = os.path.join(os.path.dirname(os.path.dirname(HERE)), "migration-2x", "parity")     # the 2.x side of the workspace

if not os.path.exists(os.path.join(PARITY, "parity.py")):
    pytest.skip("a published copy: the parity suite is not part of it", allow_module_level=True)


@pytest.fixture
def suite(tmp_path, monkeypatch):
    monkeypatch.setenv("OAP_PARITY_STATE", str(tmp_path))
    monkeypatch.syspath_prepend(PARITY)
    for name in ("ledger", "parity", "probes_reproduced"):
        sys.modules.pop(name, None)
    parity = importlib.import_module("parity")
    yield parity, importlib.import_module("ledger")
    for name in ("ledger", "parity", "probes_reproduced"):
        sys.modules.pop(name, None)


def target(parity, tags):
    """A stand-in server holding one team's tags; it answers the tag routes a run uses."""
    deleted = []

    def answer(request):
        path = request.url.path
        if path.endswith("/teams/current/tags") and request.method == "GET":
            return httpx.Response(200, json=[{"id": i, "tag": n} for i, n in tags.items()])
        if "/teams/current/tags/" in path and request.method == "DELETE":
            i = int(path.rsplit("/", 1)[1])
            deleted.append(i)
            return httpx.Response(204 if tags.pop(i, None) else 404)
        return httpx.Response(404)

    t = parity.Target("2x", "https://example.invalid/api/v2", "key")
    t.c = httpx.Client(base_url="https://example.invalid/api/v2", transport=httpx.MockTransport(answer))
    return t, deleted


def test_a_tag_the_run_tracks_is_in_the_ledger_then_gone_at_the_end(suite, monkeypatch):
    parity, ledger = suite
    t, deleted = target(parity, {7: parity.REPRODUCED_TAG, 8: "a laboratory's own tag"})
    seen = []

    def area(tt):
        parity.track_tag(tt, parity.REPRODUCED_TAG)
        seen.extend(e["path"] for e in ledger.pending())

    monkeypatch.setattr(parity, "_areas", lambda: [area])
    parity.run(t)
    assert seen == ["/teams/current/tags/7"]
    assert deleted == [7] and not ledger.pending()


def test_the_end_of_a_run_deletes_the_tag_by_name_even_when_nothing_tracked_it(suite, monkeypatch):
    parity, _ledger = suite
    t, deleted = target(parity, {7: parity.REPRODUCED_TAG, 8: "a laboratory's own tag"})
    monkeypatch.setattr(parity, "_areas", lambda: [])
    parity.run(t)
    assert deleted == [7]


def test_a_killed_run_leaves_the_next_run_what_it_needs_to_delete_the_tag(suite, monkeypatch):
    parity, ledger = suite
    t, _deleted = target(parity, {7: parity.REPRODUCED_TAG})
    parity.track_tag(t, parity.REPRODUCED_TAG)
    monkeypatch.setattr(ledger, "_alive", lambda pid: False)
    calls = []
    ledger.recover(str(t.c.base_url), lambda m, path, body: calls.append((m, path)) or t.call(m, path, body))
    assert calls == [("DELETE", "/teams/current/tags/7")] and not ledger.pending()


def test_d26_counts_only_when_the_read_back_shows_nothing_changed(suite):
    parity, _ledger = suite

    def verdict(status, ok):
        two = [type("Run", (), {"results": {"team.batch.locked": {"status": s, "ok": k}}}) for s, k in ((201, True), (status, ok))]
        return parity.compare(*two)["team.batch.locked"]["verdict"]

    assert verdict(423, True) == "divergence"
    assert verdict(423, False) == "disagree"     # refused, and the read-back shows a change
    assert verdict(201, True) == "disagree"      # not the refusal the divergence states


def test_the_probe_that_makes_the_tag_tracks_it_before_the_record_is_copied():
    with open(os.path.join(PARITY, "probes_reproduced.py"), encoding="utf-8") as fh:
        text = fh.read()
    assert '"zz-103-reproduced"' not in text
    made = text.index('{"tag": REPRODUCED_TAG}')
    assert made < text.index("track_tag(t, REPRODUCED_TAG)") < text.index('{"action": "duplicate"}')
