# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Invitations by email (#152 R4): send, list and withdraw them through the API, and the page an invitation link opens.

  POST   /api/v2/teams/{team}/invitations        {"emails": [...]}: invite; no limit on how many people a team invites
  GET    /api/v2/teams/{team}/invitations        the team's invitations (?state=pending|accepted|revoked|expired)
  DELETE /api/v2/teams/{team}/invitations/{id}   withdraw one not yet accepted
  GET    /invite/{token}                         the link's page: says what the link does now, and offers the sign-in

Only an owner or administrator of the team (or a site administrator) sends, lists or withdraws. The link is accepted by
signing in from its page (api/sso.py acs); the page itself changes nothing.
"""
from html import escape
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Body, Depends, Request
from fastapi.responses import HTMLResponse

from ...auth import address, sessions
from ...people import invitations as I
from ..deps import Ctx, ctx

router = APIRouter(tags=["invitations"])


@router.post("/api/v2/teams/{team}/invitations", summary="Invite people to the team by email")
def send_invitations(team: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return I.send(tx, c.principal, c.actor, c.settings, team, body)


@router.get("/api/v2/teams/{team}/invitations", summary="The team's invitations")
def list_invitations(team: str, request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return I.list_for(tx, c.principal, team, request.query_params.get("state"))


@router.delete("/api/v2/teams/{team}/invitations/{inv_id}", summary="Withdraw an invitation not yet accepted")
def revoke_invitation(team: str, inv_id: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return I.revoke(tx, c.principal, c.actor, team, inv_id)


PAGE = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
        'content="width=device-width,initial-scale=1"><title>%(title)s</title></head>'
        '<body style="font:15px/1.6 system-ui,sans-serif;max-width:34rem;margin:14vh auto;padding:0 1.5rem">'
        '<h1 style="font-size:1.25rem">%(title)s</h1><p>%(words)s</p>%(action)s</body></html>')


def _page(status, title, words, action=""):
    resp = HTMLResponse(PAGE % {"title": escape(title), "words": escape(words), "action": action}, status_code=status)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"     # the link's secret never leaves in a Referer header
    resp.headers["X-Frame-Options"] = "DENY"             # no other page may frame it
    resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return resp


def _button(href, label):
    return '<p><a href="%s" style="font-weight:600">%s</a></p>' % (escape(href, quote=True), escape(label))


@router.get("/invite/{token}", summary="The page an invitation link opens", response_class=HTMLResponse)
def invitation_page(token: str, request: Request):
    cfg = request.app.state.settings
    pool = request.app.state.pool
    cookie = request.cookies.get(sessions.cookie_name(cfg))
    with pool.tx(readonly=True) as tx:
        inv = I.find(tx, token)
        if inv is None:
            return _page(404, "Invitation not found", I.UNKNOWN)
        inv = I.shown(inv)
        team = tx.val("SELECT name FROM oap.teams WHERE id = :t", t=inv["team_id"]) or "the team"
        # Who is signed in, read only (the session's idle clock is moved by the API, not by this page).
        me = tx.one("SELECT s.user_id, lower(u.email) AS email FROM oap.sessions s JOIN oap.users u ON u.id = s.user_id "
                    "WHERE s.id_hash = :h AND s.revoked_at IS NULL AND s.expires_at > now()",
                    h=sessions.hash_cookie(cookie)) if cookie and len(cookie) <= 200 else None
        email = me["email"] if me else None
    home = _button(address.url(cfg, "/"), "Open LabLynx.One")
    if inv["state"] == "accepted":
        if me is not None and me["user_id"] == inv.get("accepted_by"):
            return _page(200, "You have joined %s" % team, "You are now a member of the team %s." % team, home)
        return _page(410, "Invitation already used", I.USED)
    if inv["state"] == "expired":
        return _page(410, "Invitation expired", I.EXPIRED)
    if inv["state"] == "revoked":
        return _page(410, "Invitation withdrawn", I.REVOKED)
    here = (cfg.root_path or "") + "/invite/" + token
    signin = address.url(cfg, "/auth/saml/login") + "?" + urlencode({"next": here})
    if email is not None and email != inv["email"]:
        return _page(403, "This invitation is for someone else", I.WRONG_EMAIL,
                     _button(signin, "Sign in with the address the invitation was sent to"))
    return _page(200, "Join %s" % team,
                 "You are invited to join the team %s on LabLynx.One. Sign in with the email address the invitation "
                 "was sent to, and you will be a member of the team. If you do not have an account yet, signing in "
                 "makes one." % team, _button(signin, "Sign in and join"))
