# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""SE9 (security findings 8 and 9, N-4): a JSON body past one stated size is refused with 413 before it is parsed, on
every route that takes JSON, and a PDF export holds a stated amount of memory or is refused with a clear error."""
import json
import tracemalloc
import types

import pytest

from oap import bodycap, errors
from oap.exports import render


def _mini():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    got = {"parsed": 0}
    mini = FastAPI()

    @mini.post("/a")
    async def a(body: dict):
        got["parsed"] += 1
        return {"ok": True}

    @mini.put("/b")
    async def b(body: dict):
        got["parsed"] += 1
        return {"ok": True}

    @mini.patch("/c")
    async def c(body: dict):
        got["parsed"] += 1
        return {"ok": True}

    @mini.delete("/d")
    async def d(request):
        return {"ok": True}
    mini.add_middleware(bodycap.BodyCap, limit=lambda: 1000)
    return TestClient(mini), got


def test_the_json_limit_is_one_stated_number():
    assert bodycap.JSON_MAX_BYTES == 8 * 1024 * 1024


@pytest.mark.parametrize("method,path", [("post", "/a"), ("put", "/b"), ("patch", "/c")])
def test_a_json_body_past_the_limit_is_refused_with_413_before_it_is_parsed(method, path):
    c, got = _mini()
    big = json.dumps({"x": "y" * (bodycap.JSON_MAX_BYTES + 10)}).encode()
    r = getattr(c, method)(path, content=big, headers={"content-type": "application/json"})
    assert r.status_code == 413, r.status_code
    assert got["parsed"] == 0
    ok = getattr(c, method)(path, json={"x": "small"})
    assert ok.status_code == 200 and got["parsed"] == 1


def test_a_json_body_with_no_declared_length_is_stopped_as_the_bytes_arrive():
    c, got = _mini()

    def chunks():
        yield b'{"x": "'
        for _ in range(9):
            yield b"y" * (1024 * 1024)
        yield b'"}'
    r = c.post("/a", content=chunks(), headers={"content-type": "application/json"})
    assert r.status_code == 413 and got["parsed"] == 0


def test_a_body_with_no_content_type_is_capped_too():
    c, got = _mini()
    r = c.post("/a", content=b"y" * (bodycap.JSON_MAX_BYTES + 10))
    assert r.status_code == 413 and got["parsed"] == 0


def test_the_real_application_refuses_a_large_json_body_on_every_json_route(client, world):
    big = b'{"title": "' + b"y" * (bodycap.JSON_MAX_BYTES + 10) + b'"}'
    h = dict(world.h("alice"), **{"content-type": "application/json"})
    for path in ("/api/v2/experiments", "/api/v2/items"):
        assert client.post(path, content=big, headers=h).status_code == 413, path


def _rec(i, words=60):
    return {"_rid": i, "title": "Rec %d" % i, "body": "<p>" + "lorem ipsum dolor " * words + "</p>",
            "type": "experiments", "steps": [], "uploads": [], "comments": []}


def _text(recs):
    return sum(len(json.dumps(r)) for r in recs)


def test_a_pdf_of_too_many_records_is_refused_with_a_clear_413(monkeypatch):
    monkeypatch.setattr(render, "PDF_MAX_TEXT_BYTES", 100_000)
    recs = [_rec(i) for i in range(200)]
    assert _text(recs) > 100_000
    with pytest.raises(errors.OAPError) as e:
        render.render(None, types.SimpleNamespace(), None, "experiments", [], "pdf", "http://x", recs=recs)
    assert e.value.status == 413 and "fewer records" in e.value.description.lower()


def test_a_pdf_at_the_limit_stays_under_the_stated_memory_bound(monkeypatch):
    limit = 400_000
    monkeypatch.setattr(render, "PDF_MAX_TEXT_BYTES", limit)
    recs = [_rec(i) for i in range(330)]
    assert limit * 0.7 < _text(recs) <= limit
    tracemalloc.start()
    data = render.to_pdf(recs, "x")
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert data.startswith(b"%PDF")
    assert peak <= limit * render.PDF_MEMORY_FACTOR, (peak, limit * render.PDF_MEMORY_FACTOR)


def test_the_attached_pdf_limit_is_never_above_its_own_ceiling_and_never_off():
    cfg = lambda mb: types.SimpleNamespace(export_max_mb=mb)    # noqa: E731
    assert render.pdf_attached_mb(cfg(1024)) == render.PDF_ATTACHED_MAX_MB
    assert render.pdf_attached_mb(cfg(0)) == render.PDF_ATTACHED_MAX_MB
    assert render.pdf_attached_mb(cfg(10)) == 10
