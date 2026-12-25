# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Labs (#157 R8): the account owner's way to group their teams, through the API. Rules and names: people/labs.py.

  GET    /api/v2/oap/labs                         the labs you own or administer (a site administrator: every lab)
  POST   /api/v2/oap/labs                         {"name", "web_name"?, "apps"?, "branding"?, "teams"?}: make a lab
  GET    /api/v2/oap/labs/{lab}                   one lab, with its teams, apps, branding, storage and administrators
  PATCH  /api/v2/oap/labs/{lab}                   {"name"?, "web_name"?, "apps"?, "branding"?}
  PUT    /api/v2/oap/labs/{lab}/teams/{team}      add a team (one the account owner owns)
  DELETE /api/v2/oap/labs/{lab}/teams/{team}      take a team out
  PUT    /api/v2/oap/labs/{lab}/administrators/{user}      name a lab administrator
  DELETE /api/v2/oap/labs/{lab}/administrators/{user}      remove one
  POST   /api/v2/oap/labs/carry-over              the Studio's labs, carried over unchanged (site administrator)
"""
from typing import Any

from fastapi import APIRouter, Body, Depends
from fastapi.responses import JSONResponse

from ...people import labs as L
from ..deps import Ctx, ctx

router = APIRouter(prefix="/api/v2/oap/labs", tags=["labs"])


@router.get("", summary="The labs you own or administer (#157 R8)")
def labs_list(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return L.list_labs(tx, c.principal)


@router.post("", status_code=201, summary="Make a lab: a group of the account owner's teams (#157 R8)")
def labs_create(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return JSONResponse(L.create(tx, c.principal, c.actor, body), status_code=201)


@router.post("/carry-over", summary="Carry the Studio's labs over unchanged (site administrator)")
def labs_carry_over(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return L.carry_over(tx, c.principal, c.actor, body)


@router.get("/{lab}", summary="One lab")
def labs_read(lab: str, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return L.read(tx, c.principal, lab)


@router.patch("/{lab}", summary="Rename a lab, change its web name, apps or branding")
def labs_update(lab: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return L.update(tx, c.principal, c.actor, lab, body)


@router.put("/{lab}/teams/{team}", summary="Add a team to a lab")
def labs_add_team(lab: str, team: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return L.add_team(tx, c.principal, c.actor, lab, team)


@router.delete("/{lab}/teams/{team}", summary="Take a team out of a lab")
def labs_remove_team(lab: str, team: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return L.remove_team(tx, c.principal, c.actor, lab, team)


@router.put("/{lab}/administrators/{user}", summary="Name a lab administrator")
def labs_admin_add(lab: str, user: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return L.set_admin(tx, c.principal, c.actor, lab, user, True)


@router.delete("/{lab}/administrators/{user}", summary="Remove a lab administrator")
def labs_admin_remove(lab: str, user: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return L.set_admin(tx, c.principal, c.actor, lab, user, False)
