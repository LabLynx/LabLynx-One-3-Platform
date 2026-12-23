# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The entry a read leaves (#103 R107, R66).

Every successful read of records leaves its entry, whichever credential made it: a session, a person's own key, a site-scope
key, a key made under an access grant, an application's key and a job (audit/access.py says what an entry holds). A read
an application makes for a person is in category read.act_for and a job's in read.job, as R66 has them, and every read of
theirs leaves one, even of a route that returns no record (with no record named); any other read is read.access, and only
a route that returns records leaves one. api/deps.py says which, where the credential is decided, so a route opened later
cannot miss it.

The entries are written after the route has made its answer and before the answer goes out: the middleware calls
recorded() with the response whose body has not been sent. If they cannot be written, the read is refused with one plain
answer (access.NotRecorded) and nothing of the answer leaves. A refused read writes none.

An entry names the route by its method and path, every record disclosed, how many, and the format when the read is an
export. Read-only mode does not stop it, because it changes no customer data.
"""
import json
import logging
import re

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse, Response

from . import access
from . import writer as audit

_COUNTED = ("records", "rows", "fields", "entries")
_CONVERTOR = re.compile(r":\w+}")
log = logging.getLogger("oap.access")


def _how_many(body):
    """How many records an answer holds, by its shape."""
    answer = json.loads(body)
    if isinstance(answer, dict):
        answer = next((answer[k] for k in _COUNTED if k in answer), [answer])
    return len(answer)


def _leave(pool, request, category, principal, kind_how, body, count):
    route = request.scope["route"]
    pairs = access.disclosed(request, kind_how, body) if kind_how[0] != access.NONE else []
    if pairs is None:
        if category == "read.access":
            return []                    # not an access to records; an application's or a job's read still leaves its row
        pairs = []
    detail = {}
    if count is not None:
        detail["count"] = count
    team = getattr(request.state, "read_team", None)
    shown = request.query_params.get("format")
    if shown and shown != "binary":
        detail["format"] = shown
    if principal.grant is not None:
        detail["grant"] = principal.grant["id"]      # every use under a grant is recorded as R107 says (R97 (3), R114 (4))
    kind = access.refine(request, kind_how[0])
    with pool.tx() as tx:
        ids = entry(tx, request, category, principal, kind, pairs, detail, team)
    return ids


def entry(tx, request, category, principal, kind, pairs, detail, team=None):
    """The entry (or entries) for one answer, in this transaction. Where the answer shows values copied from linked records
    the reader can open (R117), those records are named too."""
    route = request.scope["route"]
    if pairs and (kind in access.WITH_LINKED or getattr(request.state, "shows_linked", False)):
        # #103 R117: values copied from linked records the reader can open are disclosed with the record, in a view, an
        # export, a printable copy, and a list or search that shows each record's fields (full=1, a search), however long
        from ..records import private_links
        known = getattr(request.state, "shown_linked", None)      # the list worked them out from its own rows (D.5696)
        linked = [x for x in (known if known is not None else private_links.shown_links(tx, principal, pairs)) if x not in pairs]
        if linked:
            pairs = pairs + list(dict.fromkeys(linked))
            detail["linked"] = [list(x) for x in dict.fromkeys(linked)]
    return access.write(tx, audit.actor_for(principal, request.state.request_id), category, kind, pairs,
                        route="%s %s" % (request.method, _CONVERTOR.sub("}", route.path)), team_id=team, extra=detail)


def written_answer(c, tx, pairs, kind="view"):
    """A write whose answer carries the record (a change to a record, a step, a comment, an attachment's description, a
    booking, a restored revision, a signature) is a view of it as well (#103 R107 (1)). Its entry is saved in the write's own
    transaction, after the answer is made and before it is sent: if it can't be saved the whole write is undone, nothing
    is sent but the one plain refusal, and a retry changes nothing twice."""
    request, principal = c.request, c.principal
    category = "read.act_for" if principal.acting else "read.job" if principal.job else "read.access"
    detail = {"count": len(pairs)}
    if principal.grant is not None:
        detail["grant"] = principal.grant["id"]
    try:
        entry(tx, request, category, principal, kind, list(dict.fromkeys(pairs)), detail, getattr(request.state, "read_team", None))
    except Exception as ex:  # noqa: BLE001 - whatever stopped it, the access is not recorded, so nothing is sent
        log.error("access not recorded", exc_info=ex, extra={"oap": {"request_id": request.state.request_id,
                                                                      "event": "access not recorded"}})
        from .. import errors
        raise errors.OAPError(503, access.REFUSED_MESSAGE, access.REFUSED_WHY)


def refused(request):
    request.state.refusal_message = access.REFUSED_MESSAGE      # kept as a refused try (#103 R108)
    return JSONResponse({"code": 503, "message": access.REFUSED_MESSAGE, "description": access.REFUSED_WHY},
                        status_code=503)


async def recorded(request, response):
    """The answer, with its entries written; or the one refusal, with nothing of the answer, when they can't be. A route says
    how many records it answered (Ctx.counted) and which (Ctx.disclosed); a route whose records are read from its answer has
    its body read here, off the event loop, and sent on as it was."""
    category, principal, kind_how = request.state.read_row
    count = getattr(request.state, "read_count", None)
    body = None
    needs_body = kind_how[1] in access.PICKERS or (category in ("read.act_for", "read.job") and count is None
                                                   and request.path_params.get("rec_id") is None)
    if needs_body:
        body = b"".join([chunk async for chunk in response.body_iterator])
        kept = Response(body, status_code=response.status_code)
        kept.raw_headers = response.raw_headers
        response = kept
        if count is None and category in ("read.act_for", "read.job") and request.path_params.get("rec_id") is None:
            count = await run_in_threadpool(_how_many, body)
    try:
        await run_in_threadpool(_leave, request.app.state.pool, request, category, principal, kind_how, body, count)
    except Exception as ex:  # noqa: BLE001 - whatever stopped it, the access is not recorded, so nothing is sent
        log.error("access not recorded", exc_info=ex, extra={"oap": {"request_id": request.state.request_id,
                                                                      "event": "access not recorded"}})
        return refused(request)
    return response
