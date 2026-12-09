# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Picking a version from LabLynx's private package store, under /api/v2/oap/store.

A site administrator asks; LabLynx OAP Host reads what is waiting and answers. No route here reaches the store or the Host:
the Host opens every connection, with its own key, as it does for the record. A version the Host fetched and checked is
handed in as an ordinary package, kept as data, with only its manifest read, and is then approved and installed on the
package routes like an uploaded one.

A version LabLynx sent to this installation (#111 R74) arrives the same way: the Host records its own daily read and its fetch
of the sent version (host-requests) and answers them on the same routes. A site administrator then approves it in one step,
Approve and install (or Approve and update), or declines it. No route accepts the mark itself: it is kept only from the
Host's listing.
"""
import hashlib
import tempfile
from typing import Any

from fastapi import APIRouter, Body, Depends, Query, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from ... import errors
from ...files import store as store_mod
from ...packages import manifest as M
from ...packages import record as R
from ...packages import store_requests as S
from ...packages import store_sent as SS
from ..deps import PACKAGES_UNDER_LOCK, Ctx, ctx, lock_open_when
from .applications import CHUNK, MAX_PACKAGE, _administrator, _is_host, _reader

router = APIRouter(prefix="/api/v2/oap/store", tags=["applications"])


def _host(c: Ctx):
    if not _is_host(c.principal):
        raise errors.forbidden("Only LabLynx OAP Host answers a request to the package store.")


@router.get("", summary="What LabLynx's package store offers, as LabLynx OAP Host last read it, and the latest fetches (site administrator)")
def store_view(c: Ctx = Depends(ctx)):
    _administrator_read(c)
    with c.pool.tx(readonly=True) as tx:
        return S.view(tx)


def _administrator_read(c: Ctx):
    if not c.principal.is_sysadmin:
        raise errors.forbidden("Only a site administrator can read that.")


@router.post("/requests", status_code=201, summary="Ask LabLynx OAP Host to read the package store, or to fetch one version it listed (site administrator)")
def store_ask(c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        return JSONResponse(S.ask(tx, c.actor, c.principal, body), status_code=201)


@router.get("/requests", summary="The requests to the package store LabLynx OAP Host has not answered yet (site administrator or the Host's key)")
def store_waiting(c: Ctx = Depends(ctx)):
    _reader(c)
    with c.pool.tx(readonly=True) as tx:
        return JSONResponse(S.waiting(tx), headers={"Cache-Control": "no-store"})


@router.post("/requests/{request_id}/listing", summary="What the store offers, with each seal as the Host found it (the Host's key only)")
def store_listing(request_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _host(c)
    with c.pool.tx() as tx:
        return S.answer_listing(tx, c.actor, request_id, body, store_mod.for_settings(c.settings))


@router.post("/host-requests", status_code=201,
             summary="LabLynx OAP Host's own read of the package store, or its fetch of a version LabLynx sent (the Host's key only)")
def store_host_request(c: Ctx = Depends(ctx), body: Any = Body(None)):
    _host(c)
    with c.pool.tx() as tx:
        return JSONResponse(S.ask_by_host(tx, c.actor, body), status_code=201)


@router.post("/sent/{sent_id}/approve", summary="Approve and install, or Approve and update, a version LabLynx sent (site administrator)")
@lock_open_when(*PACKAGES_UNDER_LOCK)
def store_sent_approve(sent_id: int, request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    if not c.principal.is_sysadmin or not c.principal.can_write:
        raise errors.forbidden("Only a site administrator can do that.")
    with c.pool.tx() as tx:
        return SS.approve_and_want(tx, c.actor, c.principal, request.app.state.pepper(), sent_id, body,
                                   c.settings.units_memory_mb, c.settings.base_url)


@router.post("/sent/{sent_id}/decline", summary="Decline a version LabLynx sent; nothing that runs changes (site administrator)")
def store_sent_decline(sent_id: int, c: Ctx = Depends(ctx)):
    if not c.principal.is_sysadmin or not c.principal.can_write:
        raise errors.forbidden("Only a site administrator can do that.")
    with c.pool.tx() as tx:
        return SS.decline(tx, c.actor, c.principal, sent_id, store_mod.for_settings(c.settings))


@router.post("/requests/{request_id}/refusal", summary="Why a request to the package store could not be done (the Host's key only)")
def store_refusal(request_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _host(c)
    with c.pool.tx() as tx:
        return S.refused(tx, c.actor, request_id, body)


@router.post("/requests/{request_id}/package", status_code=201,
             summary="The version a fetch asked for, exactly as the Host checked it, kept as a package to approve (the Host's key only)")
@lock_open_when(*PACKAGES_UNDER_LOCK)
async def store_package(request_id: int, request: Request, c: Ctx = Depends(ctx), sha256: str = Query(..., min_length=64, max_length=64)):
    _host(c)
    with c.pool.tx(readonly=True) as tx:
        S.fetch_waiting(tx, request_id)          # nothing is kept for a request that is not waiting
    spool = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
    h, size = hashlib.sha256(), 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_PACKAGE:
            spool.close()
            raise M.refuse("This package is larger than LabLynx OAP keeps.")
        h.update(chunk)
        spool.write(chunk)

    def keep():
        """Nothing is kept unless the manifest reads, it names the version asked for and the bytes are the ones the Host
        checked. A refusal is the request's answer too, so the screen says why."""
        try:
            try:
                spool.seek(0)
                m = M.check(M.read(spool))
                with c.pool.tx() as tx:
                    r, why = S.handed_in(tx, c.actor, request_id, m, h.digest(), sha256.lower())
                if why:
                    raise M.refuse(why)
                spool.seek(0)
                store = store_mod.for_settings(c.settings)
                try:
                    sha, kept = store.put(iter(lambda: spool.read(CHUNK), b""), max_size=MAX_PACKAGE)
                except store_mod.TooLarge:
                    raise M.refuse("This package is larger than LabLynx OAP keeps.")
            finally:
                spool.close()
            with c.pool.tx() as tx:
                store_mod.register(tx, store, sha, kept)
                package = R.add(tx, c.actor, c.principal, m, sha, kept)
                return {"request": S.fetched(tx, c.actor, r, package), "package": package}
        except errors.OAPError as e:
            if e.status != 409 or "already been answered" not in e.message:
                _refuse(c, request_id, "hand-in", e)
            raise
    return JSONResponse(await run_in_threadpool(keep), status_code=201)


def _refuse(c, request_id, step, e):
    """The request answered refused, in a transaction of its own, so the reason stays when the hand-in's is rolled back."""
    with c.pool.tx() as tx:
        try:
            S.refused(tx, c.actor, request_id, {"step": step, "reason": getattr(e, "message", None) or str(e)})
        except errors.OAPError:
            pass
