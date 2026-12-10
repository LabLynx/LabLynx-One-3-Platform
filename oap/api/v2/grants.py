# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The access-grant routes (#103 R114 (8)): request, approve, end and read. The steps, who may take each and what
is recorded are in auth/grants.py. The server-side commands for a lockout are in cli.py."""
from typing import Any

from fastapi import APIRouter, Body, Depends, Request

from ... import errors
from ...auth import grants as G
from ...auth import sessions
from ...people import setup_record as SR
from ..deps import Ctx, ctx, lock_open

router = APIRouter(tags=["access_grants"])
BASE = "/api/v2/oap/access-grants"


def _email(tx, principal):
    return tx.val("SELECT email FROM oap.users WHERE id = :u", u=principal.user_id) or ""


def _signed_in(c: Ctx):
    p = c.principal
    if p.via != "session" or p.limit or p.acting or p.grant is not None:
        raise errors.forbidden("This is done by a named person in their own signed-in session (#103 R114 (8)).")


def _site_admin(c: Ctx):
    if not G.may_read(c.principal) or c.principal.limit:
        raise errors.forbidden("Only a site administrator can do this.")


@router.post(BASE, status_code=201, summary="Ask for an access grant")
@lock_open
def request_grant(request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _signed_in(c)
    if not isinstance(body, dict):
        raise errors.bad("The body is an object: reason, access, ends_at and, if later than now, starts_at")
    record = SR.load(c.settings)
    served = G.served_routes(request.app)
    with c.pool.tx() as tx:
        gid = G.request(tx, record, served, requester=_email(tx, c.principal), via="api", reason=body.get("reason"),
                        access=body.get("access"), ends_at=body.get("ends_at"), starts_at=body.get("starts_at"),
                        actor=c.actor)
        return G.read_one(tx, gid)


@router.post(BASE + "/{grant_id}/approval", summary="Approve an access grant")
@lock_open
def approve_grant(grant_id: int, c: Ctx = Depends(ctx)):
    _signed_in(c)
    record = SR.load(c.settings)
    with c.pool.tx() as tx:
        G.approve_signed_in(tx, record, grant_id, c.principal, _email(tx, c.principal), c.actor,
                            cookie_value=c.request.cookies.get(sessions.cookie_name(c.settings)))
        return G.read_one(tx, grant_id)


@router.post(BASE + "/{grant_id}/end", summary="End an access grant now")
@lock_open
def end_grant(grant_id: int, c: Ctx = Depends(ctx)):
    if not (G.may_read(c.principal) and not c.principal.limit):
        raise errors.forbidden("Only a site administrator can end an access grant.")
    with c.pool.tx() as tx:
        by = _email(tx, c.principal)
        G.end(tx, grant_id, by, c.actor)
        return G.read_one(tx, grant_id)


@router.get(BASE, summary="Every access grant")
def list_grants(request: Request, c: Ctx = Depends(ctx)):
    _site_admin(c)
    try:
        limit = min(max(int(request.query_params.get("limit", 200)), 1), 1000)
        offset = max(int(request.query_params.get("offset", 0)), 0)
    except ValueError:
        raise errors.bad("Incorrect value for limit or offset")
    with c.pool.tx(readonly=True) as tx:
        return c.counted(G.read_all(tx, limit, offset))


@router.get(BASE + "/{grant_id}", summary="One access grant, its uses and its end")
def read_grant(grant_id: int, c: Ctx = Depends(ctx)):
    _site_admin(c)
    with c.pool.tx(readonly=True) as tx:
        return G.read_one(tx, grant_id)
