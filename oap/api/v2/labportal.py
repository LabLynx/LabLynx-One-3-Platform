# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabPortal (#157 step 3): a lab's clients and staff, through the API. Rules and names: people/labportal.py.

  PUT    /api/v2/oap/labs/{lab}/labportal                         switch LabPortal on for a lab (sales or a site administrator)
  DELETE /api/v2/oap/labs/{lab}/labportal                         switch it off
  GET    /api/v2/oap/labs/{lab}/labportal/clients                 the lab's client teams, a page at a time (staff)
  POST   /api/v2/oap/labs/{lab}/labportal/clients                 {"name", "emails"?}: set up a client team, invite its people
  POST   /api/v2/oap/labs/{lab}/labportal/clients/{team}/invitations   {"emails"}: invite more people to a client team
  PUT    /api/v2/oap/labs/{lab}/labportal/staff/{user}            name a person staff (an address with no account: pending until
                                                                  their first sign-in, #152 T36); DELETE removes them
  GET    /api/v2/oap/labportal/requests                           the requests you may see (a client: your team's; staff: the lab's)
  POST   /api/v2/oap/labportal/requests/search                    the same list as the GET, with the filters (and any typed words) in the body, never in an address (H-09)
  POST   /api/v2/oap/labportal/requests                           a client places a request in their client team
  GET    /api/v2/oap/labportal/requests/{id}                      one request with its messages and released results
  PATCH  /api/v2/oap/labportal/requests/{id}                      staff: status, assignee, due date; a client: cancel
  POST   /api/v2/oap/labportal/requests/{id}/messages             a message on the request
  POST   /api/v2/oap/labportal/requests/{id}/release              staff release results to the client
  POST   /api/v2/oap/labportal/requests/{id}/files                attach a file (multipart, field "file", optional "comment")
  GET    /api/v2/oap/labportal/requests/{id}/files/{file}         download a file of the request

Reading a request, the list of requests or a file names the request's record in the access log (#103 R107), for clients and staff alike.
"""
from typing import Any

from typing import Optional

from fastapi import APIRouter, Body, Depends, File, Form, Request, Response, UploadFile

from ...people import labportal as LP
from ..deps import Ctx, ctx, query_dict, reads_only
from .files import _kept_type, _stream, _stored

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
        return LP.set_staff(tx, c.principal, c.actor, lab, user, True, c.settings)


@router.delete("/labs/{lab}/labportal/staff/{user}", summary="Remove a person from the lab's LabPortal staff")
def labportal_staff_remove(lab: str, user: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return LP.set_staff(tx, c.principal, c.actor, lab, user, False)


@router.get("/labportal/requests", summary="The requests you may see")
def requests_list(request: Request, c: Ctx = Depends(ctx)):
    seen = []
    with c.pool.tx(readonly=True) as tx:
        out = LP.list_requests(tx, c.principal, query_dict(request), seen)
        c.disclosed(LP.record_pairs(tx, seen))
    return out


@router.post("/labportal/requests/search", summary="The requests you may see, filtered by a body")
@reads_only
def requests_search(c: Ctx = Depends(ctx), body: Any = Body(None)):
    """H-09: a web server logs every address it serves, so words a person typed into the search box travel in a body."""
    if body is None:
        body = {}
    if not isinstance(body, dict):
        from ... import errors
        raise errors.bad("The body is an object of filters")
    q = {k: ("1" if v is True else "" if v is False or v is None else str(v)) for k, v in body.items()}
    seen = []
    with c.pool.tx(readonly=True) as tx:
        out = LP.list_requests(tx, c.principal, q, seen)
        c.disclosed(LP.record_pairs(tx, seen))
    return out


@router.post("/labportal/requests", status_code=201, summary="Place a request in your client team")
def requests_create(c: Ctx = Depends(ctx), body: Any = Body(None)):
    from fastapi.responses import JSONResponse
    with c.pool.tx() as tx:
        return JSONResponse(LP.create_request(tx, c.principal, c.actor, body, c.settings), status_code=201)


@router.get("/labportal/requests/{req}", summary="One request")
def requests_read(req: str, request: Request, c: Ctx = Depends(ctx)):
    seen = []
    with c.pool.tx(readonly=True) as tx:
        out = LP.read_request(tx, c.principal, req, query_dict(request), seen)
        c.disclosed(LP.record_pairs(tx, seen))
    return out


@router.patch("/labportal/requests/{req}", summary="Change a request's status, assignee or due date")
def requests_update(req: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return LP.update_request(tx, c.principal, c.actor, req, body)


@router.post("/labportal/requests/{req}/messages", summary="Add a message to a request")
def requests_message(req: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return LP.post_message(tx, c.principal, c.actor, req, body, c.settings)


@router.post("/labportal/requests/{req}/release", summary="Release results to the client")
def requests_release(req: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return LP.release(tx, c.principal, c.actor, req, body, c.settings)


@router.post("/labportal/requests/{req}/files", status_code=201, summary="Attach a file to a request")
def requests_file_add(req: str, request: Request, c: Ctx = Depends(ctx), file: UploadFile = File(...),
                      comment: Optional[str] = Form(None)):
    q = query_dict(request)
    with c.pool.tx(readonly=True) as tx:
        LP.may_attach(tx, c.principal, req, q)
    mime = _kept_type(file)
    sha, size = _stored(c, file)
    with c.pool.tx() as tx:
        uid = LP.attach_file(tx, c.settings, c.principal, c.actor, req, file.filename, mime, sha, size, comment or None, q)
    return Response(status_code=201, headers={"Location": c.location("oap/labportal/requests/%s/files/%d" % (req, uid))})


@router.get("/labportal/requests/{req}/files/{file_id}", summary="Download a file of a request")
def requests_file_get(req: str, file_id: str, request: Request, c: Ctx = Depends(ctx)):
    seen = []
    with c.pool.tx(readonly=True) as tx:
        up = LP.file_for_download(tx, c.principal, req, file_id, query_dict(request), seen)
        c.disclosed(LP.record_pairs(tx, seen))
    return _stream(c, up)
