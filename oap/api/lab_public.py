# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A lab's public Welcome page (#157 step 4, R14 to R16). No session, no key: anyone may ask. Rules and names: people/welcome.py.

  GET /lab/{web}              the page, when the lab's page is live; the lab's former web name sends the browser on to the current one
  GET /lab/{web}/sign-in      the lab's own sign-in screen: its branding, and a button on to the site's normal sign-in
  GET /lab/{web}/file/{id}    a picture or a document the published page names

The web server maps https://<site>/<web> to these (build/front: the site's rule for a lab's address), naming the address the visitor
used in X-Lab-Base so the page's own links point at it. Every refusal, whatever its reason (no such lab, no purchased LabPortal, a
trial, a lapsed license, nothing published, a name under review), is the SAME answer: 404 and one fixed body, so this route never
tells a visitor whether a lab exists. Nothing here writes.
"""
import re
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from ..auth import handoff
from ..people import welcome as W
from .sitelinks import signin_target
from .v2.welcome import file_response

router = APIRouter(tags=["lab welcome page"])
BASE_OK = re.compile(r"/[a-z0-9-]{0,63}\Z|\Z")
WEB_OK = re.compile(r"[a-z0-9-]{1,63}\Z")
HEADERS = {"Cache-Control": "no-cache", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"}


def not_found_page():
    return HTMLResponse(W.NOT_FOUND_BODY, status_code=404,
                        headers={**HEADERS, "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"})


def _base(request, web):
    """The address the visitor used for the page, which the web server names; the Platform's own address when it is reached directly."""
    given = request.headers.get("x-lab-base")
    if given is not None and BASE_OK.match(given.strip()):
        return given.strip()
    return "/lab/" + web


def _signin_go(cfg):
    """The site's normal sign-in, which brings a client back to the site's /one, where a client in one team with one app opens
    straight into LabPortal (R6, R15)."""
    t = signin_target(cfg)
    return t.replace("next=%2F", "next=%2Fone") if "next=%2F" in t else t + ("&" if "?" in t else "?") + urlencode({"next": "/one"})


def _web(request, web):
    return W.address_of(path_segment=web)


@router.get("/lab/{web}", summary="A lab's public Welcome page", response_class=HTMLResponse)
def lab_page(web: str, request: Request):
    if not WEB_OK.match(web or ""):
        return not_found_page()
    with request.app.state.pool.tx(readonly=True) as tx:
        got = W.public_lab(tx, _web(request, web))
    if got is None:
        return not_found_page()
    cur = got["lab"]["web_name"]
    base = _base(request, web)
    if got["forwards"]:
        return RedirectResponse((base.rsplit("/", 1)[0] + "/" + cur) if base else "/lab/" + cur, status_code=308, headers=HEADERS)
    page = W.render_page(got["lab"], got["content"], base, base + "/file/", base + "/sign-in")
    return HTMLResponse(page, headers={**HEADERS, "Content-Security-Policy": W.PAGE_CSP})


@router.get("/lab/{web}/sign-in", summary="A lab's own sign-in screen", response_class=HTMLResponse)
def lab_signin(web: str, request: Request):
    if not WEB_OK.match(web or ""):
        return not_found_page()
    with request.app.state.pool.tx(readonly=True) as tx:
        got = W.public_lab(tx, _web(request, web))
    if got is None:
        return not_found_page()
    base = _base(request, web)
    if got["forwards"]:
        return RedirectResponse((base.rsplit("/", 2)[0] + "/" + got["lab"]["web_name"] + "/sign-in"), status_code=308, headers=HEADERS)
    page = W.render_signin(got["lab"], _signin_go(request.app.state.settings), base or "/")
    return HTMLResponse(page, headers={**HEADERS, "Content-Security-Policy": W.PAGE_CSP})


@router.get("/lab/{web}/file/{file_id}", summary="A picture or document of a lab's Welcome page")
def lab_file(web: str, file_id: str, request: Request):
    if not WEB_OK.match(web or ""):
        return not_found_page()
    with request.app.state.pool.tx(readonly=True) as tx:
        row = W.public_file(tx, _web(request, web), file_id)
    if row is None:
        return not_found_page()
    return file_response(request.app.state.settings, row)
