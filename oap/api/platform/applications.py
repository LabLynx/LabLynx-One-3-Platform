# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The package routes and the record of what should be running, under /api/v2/oap/.

A site administrator uploads, approves and says what is wanted. LabLynx OAP Host reads the record with its
own key and reports back. These routes keep rows: nothing here unpacks, loads or starts a package, and no
route makes a connection to the Host, which starts every one itself (Charter 6.2, 12.10). No route approves
a rollback: going back is a command on the server, so a stolen administrator key cannot do it.

An application learns who is signed in from a one-use ticket (packages/tickets.py). Its address comes from the
server's web settings alone, so no request and no route here can send a ticket anywhere else, or change an address.
"""
from typing import Any
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Body, Depends, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool

from ... import errors
from ...audit import writer as audit
from ...auth import sessions
from ...files import store as store_mod
from ...packages import manifest as M
from ...packages import record as R
from ...packages import tickets as T
from ..deps import Ctx, ctx, top_level

router = APIRouter(prefix="/api/v2/oap", tags=["applications"])
MAX_PACKAGE = 512 * 1024 * 1024
CHUNK = 1024 * 1024


def _is_host(p):
    return bool(p.limit) and p.limit["role"] == "host"


def _administrator(c: Ctx):
    if not c.principal.is_sysadmin or not c.principal.can_write:
        raise errors.forbidden("Only a site administrator can do that.")


def _reader(c: Ctx):
    if not c.principal.is_sysadmin and not _is_host(c.principal):
        raise errors.forbidden("Only a site administrator or LabLynx OAP Host can read that.")


@router.post("/packages", status_code=201, summary="Upload a package (site administrator). Stored as data; only its manifest is read")
async def upload(request: Request, c: Ctx = Depends(ctx)):
    _administrator(c)
    form = await request.form(max_files=1, max_fields=5)
    part = form.get("file")
    if part is None or not hasattr(part, "read"):
        raise M.refuse("Send the package as multipart field 'file'.")

    def keep():
        m = M.check(M.read(part.file))
        part.file.seek(0)
        store = store_mod.for_settings(c.settings)
        try:
            sha, size = store.put(iter(lambda: part.file.read(CHUNK), b""), max_size=MAX_PACKAGE)
        except store_mod.TooLarge:
            raise M.refuse("This package is larger than LabLynx OAP keeps.")
        with c.pool.tx() as tx:
            store_mod.register(tx, store, sha, size)
            return R.add(tx, c.actor, c.principal, m, sha, size)
    return JSONResponse(await run_in_threadpool(keep), status_code=201)


@router.get("/packages", summary="Every stored package (site administrator or the Host's key)")
def list_packages(c: Ctx = Depends(ctx)):
    _reader(c)
    with c.pool.tx(readonly=True) as tx:
        return R.list_all(tx)


@router.get("/packages/{package_id}", summary="One stored package (site administrator or the Host's key)")
def read_package(package_id: int, c: Ctx = Depends(ctx)):
    _reader(c)
    with c.pool.tx(readonly=True) as tx:
        return R.one(tx, package_id)


@router.get("/packages/{package_id}/archive", summary="A package's stored bytes (site administrator or the Host's key)")
def read_archive(package_id: int, c: Ctx = Depends(ctx)):
    _reader(c)
    with c.pool.tx(readonly=True) as tx:
        sha, name = R.archive(tx, package_id)
    return StreamingResponse(store_mod.iter_file(store_mod.for_settings(c.settings).open(sha)), media_type="application/octet-stream",
                             headers={"Content-Disposition": 'attachment; filename="%s"' % name, "X-Content-Type-Options": "nosniff"})


@router.post("/packages/{package_id}/approve", summary="Approve exactly what a package asks for (site administrator)")
def approve(package_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        return R.approve(tx, c.actor, c.principal, package_id, body)


@router.get("/wanted", summary="What should be running (site administrator or the Host's key)")
def wanted(request: Request, c: Ctx = Depends(ctx)):
    _reader(c)
    pepper = request.app.state.pepper() if _is_host(c.principal) else None
    with c.pool.tx(readonly=True) as tx:
        return R.wanted_all(tx, pepper)


@router.put("/wanted/{app}", summary="Say which package should be running for an application (site administrator)")
def want(app: str, request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        return R.want(tx, c.actor, c.principal, request.app.state.pepper(), app, body)


@router.delete("/wanted/{app}", summary="Ask for an application's removal; the row stays until the Host reports (site administrator)")
def unwant(app: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        return R.unwant(tx, c.actor, c.principal, app, body)


@router.post("/host/keys", status_code=201, summary="Make a key for LabLynx OAP Host; its text is answered once (site administrator)")
def host_key(request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    name = str((body or {}).get("name") or "").strip() if isinstance(body, dict) else ""
    if not name:
        raise errors.bad("Incorrect value for name: it is empty")
    with c.pool.tx() as tx:
        kid, key = R.make_host_key(tx, c.actor, c.principal, request.app.state.pepper(), name)
    return JSONResponse({"id": kid, "key": key}, status_code=201, headers={"Cache-Control": "no-store"})


@router.post("/application-keys", status_code=201, summary="Make an application's key that may act for a person; its text is answered once (site administrator)")
def application_key(request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        kid, key = R.make_acting_key(tx, c.actor, c.principal, request.app.state.pepper(), body)
    return JSONResponse({"id": kid, "key": key}, status_code=201, headers={"Cache-Control": "no-store"})


@router.post("/reports", status_code=201, summary="Report what happened (the Host's key only)")
def report(c: Ctx = Depends(ctx), body: Any = Body(None)):
    if not _is_host(c.principal):
        raise errors.forbidden("Only LabLynx OAP Host reports.")
    own = T.own_host_app(T.web_settings(c.settings))
    with c.pool.tx() as tx:
        return JSONResponse(R.report(tx, c.actor, body, own), status_code=201)


@router.get("/reported", summary="The last report for each application (site administrator or the Host's key)")
def reported(c: Ctx = Depends(ctx)):
    _reader(c)
    with c.pool.tx(readonly=True) as tx:
        return R.reported(tx)


def _bare_redirect(url):
    return RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


@router.get("/application-tickets/start", summary="Send a signed-in person back to an application's own address with a one-use ticket",
            response_class=Response, responses={302: {"description": "to the application's address, or to sign in"}})
def ticket_start(request: Request, app: str = Query(..., max_length=64), state: str = Query(..., min_length=1, max_length=T.MAX_STATE)):
    """Reached by moving the whole tab here, so the session cookie comes along. The ticket travels in the fragment, which
    no server sees. A ticket is signed and not stored, so a GET here changes no data: a ticket is spent at redeem."""
    if request.headers.get("authorization"):
        raise errors.forbidden("A ticket is for a person signed in, not for a key.")
    if "sec-fetch-mode" in request.headers and not top_level(request):
        raise errors.forbidden("A ticket starts only by moving the whole tab here.")
    try:
        c = ctx(request)
    except errors.OAPError as e:
        if e.status != 401:
            raise
        root = request.app.state.settings.root_path or ""
        back = "%s%s/application-tickets/start?%s" % (root, router.prefix, urlencode({"app": app, "state": state}))
        return _bare_redirect("%s/auth/saml/login?next=%s" % (root, quote(back, safe="")))
    host = T.address(T.web_settings(c.settings), app)
    with c.pool.tx(readonly=True) as tx:
        allowed = host is not None and T.may_ask(tx, app)
    if not allowed:
        raise errors.forbidden("This application cannot ask who is signed in.")
    ticket = T.make(request.app.state.pepper(), app, c.principal.user_id, state, request.cookies.get(sessions.cookie_name(c.settings)))
    return _bare_redirect("https://%s/#%s" % (host, urlencode({"ticket": ticket, "state": state})))


@router.post("/application-tickets/redeem", summary="An application's own key presents a ticket and learns who is signed in")
def ticket_redeem(request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    """Any try at a real ticket uses it up, so the spending commits before the refusal is raised: a refusal raised
    inside the transaction would undo it and leave the ticket good."""
    body = body if isinstance(body, dict) else {}
    claims = T.read(request.app.state.pepper(), body.get("ticket"))
    who = None
    if claims is not None:
        with c.pool.tx() as tx:
            if T.spend(tx, claims) and T.fits(claims, c.principal.limit, body.get("state")):
                who = T.person(tx, claims)
                if who is not None:
                    opened = T.open_session(tx, c.principal, claims)
                    detail = {"app": claims["app"]}
                    if opened:
                        detail["app_session"], who["app_session"] = opened
                    audit.write(tx, c.actor, "application.identity", target="user", new=str(who["userid"]), detail=detail)
    if who is None:
        raise errors.forbidden("That ticket is not good for this application.")
    return JSONResponse(who, headers={"Cache-Control": "no-store"})


@router.get("/addresses", summary="Where each application answers, from the server's web settings (site administrator)")
def addresses(c: Ctx = Depends(ctx)):
    if not c.principal.is_sysadmin:
        raise errors.forbidden("Only a site administrator can read that.")
    web = T.web_settings(c.settings)
    with c.pool.tx(readonly=True) as tx:
        apps = [r["app"] for r in tx.all("SELECT app FROM oap.wanted WHERE app <> :p ORDER BY app", p=M.PLATFORM)]
    own = T.own_host_app(web)
    named = sorted(set(apps) | set(web.get("sites") or {}) | ({own} if own else set()))
    return [{"app": app, "host": T.address(web, app), "own_host": app == own} for app in named]
