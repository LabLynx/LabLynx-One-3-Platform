# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A lab's Welcome page, for the account owner (#157 step 4, R14, R16). Rules and names: people/welcome.py. The public page itself
is oap/api/lab_public.py.

  GET    /api/v2/oap/labs/{lab}/welcome                  the editor's view: draft, state, held address, files
  PUT    /api/v2/oap/labs/{lab}/welcome                  {title, tagline, blocks}: save the draft
  POST   /api/v2/oap/labs/{lab}/welcome/publish          publish the draft
  DELETE /api/v2/oap/labs/{lab}/welcome/published        take the page down
  GET    /api/v2/oap/labs/{lab}/welcome/preview          the draft as the public would see it (HTML, for the lab's own people)
  POST   /api/v2/oap/labs/{lab}/welcome/files            add a picture or a document (a file upload)
  GET    /api/v2/oap/labs/{lab}/welcome/files/{file}     a file of the page, for the editor and the preview
  DELETE /api/v2/oap/labs/{lab}/welcome/files/{file}     remove one
  POST   /api/v2/oap/labs/{lab}/welcome/approve          a site administrator approves a web name close to a well-known lab's
  POST   /api/v2/oap/labs/{lab}/welcome/refuse           a site administrator refuses it: the page comes down
  GET    /api/v2/oap/welcome-reviews                     the pages waiting for that (a site administrator)
"""
from typing import Any

from fastapi import APIRouter, Body, Depends, File, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from ... import errors
from ...files import filetype
from ...files import store as fstore
from ...files import uploads as U
from ...people import labs as L
from ...people import welcome as W
from ..deps import Ctx, ctx

router = APIRouter(prefix="/api/v2/oap", tags=["welcome"])


@router.get("/labs/{lab}/welcome", summary="A lab's Welcome page, as the editor sees it")
def welcome_view(lab: str, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return W.view(tx, c.principal, lab)


@router.put("/labs/{lab}/welcome", summary="Save the lab's Welcome page draft")
def welcome_save(lab: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return W.save(tx, c.principal, c.actor, lab, body)


@router.post("/labs/{lab}/welcome/publish", summary="Publish the lab's Welcome page")
def welcome_publish(lab: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return W.publish(tx, c.principal, c.actor, lab)


@router.delete("/labs/{lab}/welcome/published", summary="Take the lab's Welcome page down")
def welcome_unpublish(lab: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return W.unpublish(tx, c.principal, c.actor, lab)


@router.get("/labs/{lab}/welcome/preview", summary="Preview the draft", response_class=HTMLResponse)
def welcome_preview(lab: str, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        v = W.view(tx, c.principal, lab)
        row = tx.one("SELECT id, name, web_name, branding FROM oap.labs WHERE id = :i", i=v["lab"])
    page = W.render_page(row, v["draft"] or {"title": row["name"], "blocks": []}, "", "files/", "#")
    return HTMLResponse(page, headers={"Cache-Control": "no-store", "Content-Security-Policy": W.PAGE_CSP.replace("frame-ancestors 'none'", "frame-ancestors 'self'"),
                                 "Referrer-Policy": "no-referrer"})   # the editor shows it in a frame of its own site


@router.post("/labs/{lab}/welcome/files", status_code=201, summary="Add a picture or a document to the page")
def welcome_file_add(lab: str, c: Ctx = Depends(ctx), file: UploadFile = File(...)):
    fh = file.file
    fh.seek(0)
    head = fh.read(filetype.HEAD)
    fh.seek(0)
    fh.seek(0, 2)
    size = fh.tell()
    fh.seek(0)
    with c.pool.tx(readonly=True) as tx:
        W.may_add_file(tx, c.principal, lab, size)       # A10: over the lab owner's storage is refused before anything is kept
    mime, kind = W.classify(file.filename, head, size)
    sha, size = U.put_stream(c.settings, iter(lambda: fh.read(fstore.CHUNK), b""),
                             W.PICTURE_MAX if kind == "picture" else W.DOCUMENT_MAX)
    with c.pool.tx() as tx:
        out = W.add_file(tx, c.settings, c.principal, c.actor, lab, file.filename, mime, kind, sha, size)
    return JSONResponse(out, status_code=201)


@router.get("/labs/{lab}/welcome/files/{file}", summary="A file of the page, for its own people")
def welcome_file_read(lab: str, file: str, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        row = W.owner_file(tx, c.principal, lab, file)
    return file_response(c.settings, row)


@router.delete("/labs/{lab}/welcome/files/{file}", summary="Remove a file from the page")
def welcome_file_remove(lab: str, file: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return W.remove_file(tx, c.settings, c.principal, c.actor, lab, file)


@router.post("/labs/{lab}/welcome/approve", summary="Approve a web name close to a well-known lab's (site administrator)")
def welcome_approve(lab: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return W.approve(tx, c.principal, c.actor, lab)


@router.post("/labs/{lab}/welcome/refuse", summary="Refuse a web name close to a well-known lab's (site administrator)")
def welcome_refuse(lab: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return W.refuse(tx, c.principal, c.actor, lab)


@router.get("/welcome-reviews", summary="Welcome pages waiting for a site administrator")
def welcome_reviews(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return W.reviews(tx, c.principal)


def file_response(cfg, row):
    """A picture is shown in place; a document is only ever a download. Nothing a person uploaded is rendered as a page."""
    st = fstore.for_settings(cfg)
    try:
        fh = st.open(bytes(row["sha256"]))
    except FileNotFoundError:
        raise errors.OAPError(404, "The file is missing from the store.")
    h = {"X-Content-Type-Options": "nosniff", "Content-Length": str(row["size"]), "Content-Security-Policy": "default-src 'none'; sandbox",
         "Cache-Control": "no-cache"}
    if row["kind"] == "picture":
        return StreamingResponse(fstore.iter_file(fh), media_type=row["mime"], headers=h)
    h["Content-Disposition"] = U.disposition(row["name"])
    return StreamingResponse(fstore.iter_file(fh), media_type=row["mime"], headers=h)
