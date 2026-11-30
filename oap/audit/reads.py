# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The row an audited read leaves.

A session's read and a person's own key's read leave no row. A read an application makes for a person does, and so does a
job's, because nobody has to be at the keyboard. api/deps.py says a request is such a read, where acting is decided, so a
route opened later cannot miss this. One read that answers writes one row, before the answer goes out. If the row cannot
be written the read is refused: the error goes up to the middleware and the answer never leaves. A refused read writes none.

The row names the route by its method and path, and holds the record for a read of one record or the number of records
answered for anything else, with the format when the read is an export. Read-only mode does not stop it, because it changes no data.
"""
import json
import re

from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from ..records import kinds as K
from . import writer as audit

_COUNTED = ("records", "rows", "fields", "entries")
_CONVERTOR = re.compile(r":\w+}")


def _kind(route, name):
    return K.own(name) if "ownkind" in route.path else K.get(name)


def _how_many(body):
    """How many records an answer holds, by its shape."""
    answer = json.loads(body)
    if isinstance(answer, dict):
        answer = next((answer[k] for k in _COUNTED if k in answer), [answer])
    return len(answer)


def _leave(pool, request, category, principal, rec_id, count):
    route = request.scope["route"]
    detail, row = {"route": "%s %s" % (request.method, _CONVERTOR.sub("}", route.path))}, {}
    if count is not None:
        detail["count"] = count
    team = getattr(request.state, "read_team", None)
    if team is not None:
        detail["team"] = team                # a read of one team's people names that team
    shown = request.query_params.get("format")
    if shown and shown != "binary":
        detail["format"] = shown
    with pool.tx() as tx:
        if rec_id is not None:
            kind = _kind(route, request.path_params["kind"])
            found = tx.one("SELECT rid, team_id FROM oap.records WHERE kind_id = :k AND id = :i", k=kind.id, i=rec_id)
            row = dict(kind_id=kind.id, record_id=rec_id, rid=found["rid"], team_id=found["team_id"])
        audit.write(tx, audit.actor_for(principal, request.state.request_id), category, target="read", detail=detail, **row)


async def recorded(request, response):
    """The answer, with its row written. A route says how many records it answered (Ctx.counted). Only a read that says
    nothing is parsed, off the event loop."""
    category, principal = request.state.read_row
    rec_id = request.path_params.get("rec_id")
    count = getattr(request.state, "read_count", None)
    if rec_id is None and count is None:
        body = b"".join([chunk async for chunk in response.body_iterator])
        count = await run_in_threadpool(_how_many, body)
        kept = Response(body, status_code=response.status_code)
        kept.raw_headers = response.raw_headers
        response = kept
    await run_in_threadpool(_leave, request.app.state.pool, request, category, principal, rec_id, count)
    return response
