# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Shared app storage (3.0.3, D.5805, specification R7): an app's own records, through the API only. Rules: appstore/store.py.

  GET    /api/v2/apps/{app}/collections/{collection}/records                 a page of the team's records (team=, lab=, field.<name>=, sort, limit, offset)
  POST   /api/v2/apps/{app}/collections/{collection}/records                 {"content", "key"?, "reason"?}: a new record
  GET    /api/v2/apps/{app}/collections/{collection}/records/{rec}           one record
  PATCH  /api/v2/apps/{app}/collections/{collection}/records/{rec}           {"content", "version", "reason"?}: change it (the version read)
  DELETE /api/v2/apps/{app}/collections/{collection}/records/{rec}           ?version= (and reason=): remove it (kept, marked removed)
  POST   /api/v2/apps/{app}/collections/{collection}/records/{rec}/restore   {"version", "reason"?}: restore it
  GET    /api/v2/apps/{app}/collections/{collection}/export                  every record of the collection in the team, as JSON

Every read names each record it disclosed in the access log (R5); every write leaves its audit row in the same transaction (R6).
"""
from typing import Any

from fastapi import APIRouter, Body, Depends, Request
from fastapi.responses import JSONResponse

from ...appstore import store as S
from ..deps import Ctx, acts_for, ctx, query_dict

router = APIRouter(prefix="/api/v2/apps", tags=["app storage"])
BASE = "/{app}/collections/{collection}"


@router.get(BASE + "/records", summary="A page of an app collection's records in a team")
@acts_for
def records_list(app: str, collection: str, request: Request, c: Ctx = Depends(ctx)):
    q = query_dict(request)
    with c.pool.tx(readonly=True) as tx:
        out = S.list_records(tx, S.place(tx, c.principal, app, collection, q, "read"), q)
    c.disclosed(S.pairs(out))
    return out


@router.post(BASE + "/records", status_code=201, summary="Add a record to an app collection")
@acts_for
def records_create(app: str, collection: str, request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    q = query_dict(request)
    with c.pool.tx() as tx:
        out = S.create(tx, c.principal, c.actor, S.place(tx, c.principal, app, collection, q, "write"), body)
    return JSONResponse(out, status_code=201)


@router.get(BASE + "/records/{rec}", summary="One record of an app collection")
@acts_for
def records_read(app: str, collection: str, rec: str, request: Request, c: Ctx = Depends(ctx)):
    q = query_dict(request)
    with c.pool.tx(readonly=True) as tx:
        out = S.read_record(tx, S.place(tx, c.principal, app, collection, q, "read"), rec)
    c.disclosed(S.pairs(out))
    return out


@router.patch(BASE + "/records/{rec}", summary="Change a record of an app collection")
@acts_for
def records_change(app: str, collection: str, rec: str, request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    q = query_dict(request)
    with c.pool.tx() as tx:
        return S.change(tx, c.principal, c.actor, S.place(tx, c.principal, app, collection, q, "write"), rec, body)


@router.delete(BASE + "/records/{rec}", summary="Remove a record of an app collection")
@acts_for
def records_remove(app: str, collection: str, rec: str, request: Request, c: Ctx = Depends(ctx)):
    q = query_dict(request)
    with c.pool.tx() as tx:
        return S.remove(tx, c.principal, c.actor, S.place(tx, c.principal, app, collection, q, "write"), rec, None, q)


@router.post(BASE + "/records/{rec}/restore", summary="Restore a removed record of an app collection")
@acts_for
def records_restore(app: str, collection: str, rec: str, request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    q = query_dict(request)
    with c.pool.tx() as tx:
        return S.restore(tx, c.principal, c.actor, S.place(tx, c.principal, app, collection, q, "write"), rec, body)


@router.get(BASE + "/export", summary="Export an app collection's records in a team")
@acts_for
def records_export(app: str, collection: str, request: Request, c: Ctx = Depends(ctx)):
    q = query_dict(request)
    with c.pool.tx(readonly=True) as tx:
        out = S.export_records(tx, S.place(tx, c.principal, app, collection, q, "read"), q)
    c.disclosed(S.pairs(out))
    return out
