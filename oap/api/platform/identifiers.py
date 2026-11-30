# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Record identifiers, sequences and a change with a reason, under /api/v2/oap/ (records/identifiers.py says what each
one does and who may). A record kind on these routes is the platform's own name (entries, items; Charter 7.1)."""
from typing import Any

from fastapi import APIRouter, Body, Depends, Request

from ...records import identifiers as I
from ...records import kinds as K
from ..deps import Ctx, ctx, reads_only

router = APIRouter(prefix="/api/v2/oap", tags=["identifiers"])


@router.get("/identifier-scope", summary="Whether identifiers are off, given per team or across the site")
def read_scope(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return I.read_scope(tx, c.principal)


@router.put("/identifier-scope", summary="Set the identifier scope: off, team or site (sysadmin, audited)")
def set_scope(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return I.set_scope(tx, c.principal, c.actor, body or {})


@router.get("/teams/{team}/identifier-rule", summary="A team's identifier rule (members of the team)")
def read_rule(team: str, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return I.read_rule(tx, c.principal, team)


@router.put("/teams/{team}/identifier-rule", summary="Store a team's identifier rule (team admin or sysadmin, audited)")
def write_rule(team: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return I.write_rule(tx, c.principal, c.actor, team, body)


@router.post("/teams/{team}/identifier-rule/preview", summary="The identifier the next record would get under a rule")
@reads_only
def preview(team: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx(readonly=True) as tx:
        return I.peek(tx, c.principal, team, body or {})


@router.post("/{kind:ownkind}/{rec_id}/identifier", summary="Change a record's identifier, with a reason (team admin or sysadmin)")
def change(kind: str, rec_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return I.change(tx, c.principal, c.actor, K.own(kind), rec_id, body)


@router.get("/identifiers", summary="Whether an identifier is free, held or retired")
def lookup(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return I.lookup(tx, c.principal, request.query_params.get("value"))


@router.get("/identifiers/history", summary="Identifiers given and changed, newest first (team admin of team, or sysadmin)")
def history(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return I.history(tx, c.principal, request.query_params.get("team"))


@router.post("/sequences/{name}/next", summary="Take the next value of a named sequence (sysadmin or an application)")
def sequence_next(name: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return I.take_next(tx, c.principal, c.actor, name)
