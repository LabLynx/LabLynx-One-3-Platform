# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabPortal (#157 step 3): a lab's clients and staff, through the API. Rules and names: people/labportal.py.

  PUT    /api/v2/oap/labs/{lab}/labportal                         switch LabPortal on for a lab (sales or a site administrator)
  DELETE /api/v2/oap/labs/{lab}/labportal                         switch it off
  GET    /api/v2/oap/labs/{lab}/labportal/clients                 the lab's client teams, a page at a time (staff)
  POST   /api/v2/oap/labs/{lab}/labportal/clients                 {"name", "emails"?}: set up a client team, invite its people
  POST   /api/v2/oap/labs/{lab}/labportal/clients/{team}/invitations   {"emails"}: invite more people to a client team
  PUT    /api/v2/oap/labs/{lab}/labportal/staff/{user}            name a person staff; DELETE removes them
  GET    /api/v2/oap/labportal/requests                           the requests you may see (a client: your team's; staff: the lab's)
  POST   /api/v2/oap/labportal/requests                           a client places a request in their client team
  GET    /api/v2/oap/labportal/requests/{id}                      one request with its messages and released results
  PATCH  /api/v2/oap/labportal/requests/{id}                      staff: status, assignee, due date; a client: cancel
  POST   /api/v2/oap/labportal/requests/{id}/messages             a message on the request
  POST   /api/v2/oap/labportal/requests/{id}/release              staff release results to the client
"""
from typing import Any

from fastapi import APIRouter, Body, Depends, Request

from ...people import labportal as LP
from ..deps import Ctx, ctx, query_dict

router = APIRouter(prefix="/api/v2/oap", tags=["labportal"])


@router.put("/labs/{lab}/labportal", summary="Switch LabPortal on for a lab (#157 R16)")
def labportal_grant(lab: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return LP.grant(tx, c.principal, c.actor, lab, body)


@router.delete("/labs/{lab}/labportal", summary="Switch LabPortal off for a lab")
def labportal_lapse(lab: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return LP.lapse(tx, c.principal, c.actor, lab)


@router.get("/labs/{lab}/labportal/clients", summary="A lab's client teams")
def labportal_clients(lab: str, request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return LP.client_teams_of_lab(tx, c.principal, lab, query_dict(request))


@router.post("/labs/{lab}/labportal/clients", status_code=201, summary="Set up a client team and invite its people")
def labportal_client_create(lab: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    from fastapi.responses import JSONResponse
    with c.pool.tx() as tx:
        return JSONResponse(LP.create_client_team(tx, c.principal, c.actor, lab, body, c.settings), status_code=201)


@router.post("/labs/{lab}/labportal/clients/{team}/invitations", summary="Invite people to a client team")
def labportal_client_invite(lab: str, team: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return LP.invite_client(tx, c.principal, c.actor, lab, team, body, c.settings)


@router.put("/labs/{lab}/labportal/staff/{user}", summary="Name a person as the lab's LabPortal staff")
def labportal_staff_add(lab: str, user: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return LP.set_staff(tx, c.principal, c.actor, lab, user, True)


@router.delete("/labs/{lab}/labportal/staff/{user}", summary="Remove a person from the lab's LabPortal staff")
def labportal_staff_remove(lab: str, user: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return LP.set_staff(tx, c.principal, c.actor, lab, user, False)


@router.get("/labportal/requests", summary="The requests you may see")
def requests_list(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return LP.list_requests(tx, c.principal, query_dict(request))


@router.post("/labportal/requests", status_code=201, summary="Place a request in your client team")
def requests_create(c: Ctx = Depends(ctx), body: Any = Body(None)):
    from fastapi.responses import JSONResponse
    with c.pool.tx() as tx:
        return JSONResponse(LP.create_request(tx, c.principal, c.actor, body), status_code=201)


@router.get("/labportal/requests/{req}", summary="One request")
def requests_read(req: str, request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return LP.read_request(tx, c.principal, req, query_dict(request))


@router.patch("/labportal/requests/{req}", summary="Change a request's status, assignee or due date")
def requests_update(req: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return LP.update_request(tx, c.principal, c.actor, req, body)


@router.post("/labportal/requests/{req}/messages", summary="Add a message to a request")
def requests_message(req: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return LP.post_message(tx, c.principal, c.actor, req, body)


@router.post("/labportal/requests/{req}/release", summary="Release results to the client")
def requests_release(req: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return LP.release(tx, c.principal, c.actor, req, body)
