# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""GET and PUT /api/v2/oap/installation-write-lock (#103 R115 (4)): Core's write-lock credential, and no other, reads and
sets the time writes are allowed until. Every other credential, a site administrator, LabLynx OAP Admin and an exempt
account included, gets 403, and the refusal is recorded as a refused try. These routes don't use an API key or a
session, so nothing in the ordinary request context applies to them; the credential is checked here against the
database and the protected credential record (oap/writelock.py)."""
from typing import Any

from fastapi import APIRouter, Body, Request
from fastapi.responses import JSONResponse

from ... import errors, logs, writelock
from ...audit import writer as audit

router = APIRouter(prefix="/api/v2/oap", tags=["write_lock"])
PATH = "/installation-write-lock"
ONLY_CORE = "Only LabLynx Core's write-lock credential can read or set the installation write lock."


def _core(request):
    """The credential's number, or a 403 recorded as a refused try."""
    pool, cfg = request.app.state.pool, request.app.state.settings
    parsed = writelock.credential_of(request)
    num = None
    with pool.tx(readonly=True) as tx:
        num = writelock.check_credential(tx, cfg, parsed)
    if num is None:
        logs.security_event(request, "write_lock.refused", "not Core's current write-lock credential")
        with pool.tx() as tx:
            audit.write(tx, audit.Actor(kind="system", request_id=getattr(request.state, "request_id", None)),
                        "write_lock.set_refused", target="write_lock",
                        detail={"why": "not Core's current write-lock credential", "method": request.method})
        raise errors.forbidden(ONLY_CORE)
    return num


@router.get(PATH, summary="The installation write lock's time and a one-use number (Core's write-lock credential only)")
def read(request: Request):
    num = _core(request)
    return JSONResponse(writelock.read_for_core(request.app.state.pool, request.app.state.settings, num),
                        headers={"Cache-Control": "no-store"})


@router.put(PATH, summary="Set the time writes are allowed until (Core's write-lock credential only)")
def put(request: Request, body: Any = Body(None)):
    num = _core(request)
    return JSONResponse(writelock.set_by_core(request.app.state.pool, request.app.state.settings, num, body),
                        headers={"Cache-Control": "no-store"})


put.oap_lock = "open"           # R115 (3): recovering the license; Core's credential is the only way in
