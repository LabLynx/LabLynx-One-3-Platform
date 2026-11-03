# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Single sign-on routes: start a sign-in, receive the identity provider's answer, publish the
service provider's metadata, and single logout. The SAML work is in auth/saml.py; this file is
the HTTP side: cookies, redirects and the database rows a sign-in writes.

Signing in without being asked again. A screen that needs a LabLynx OAP session and has none sends the
browser (a top-level navigation, not a background request) to
    <root>/auth/saml/login?passive=1&next=<the page it is on>
The identity provider is asked not to show a sign-in page. If its own session is live it signs
the person straight back in; LabLynx OAP sets its cookie and returns to next. If it is not live the
browser still returns to next, with oap_sso=none added, and the screen can offer a normal sign-in
(the same URL without passive=1).
"""
import secrets
import time

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import errors
from ..audit import writer as audit
from ..auth import binding, saml, sessions, signup
from . import old_names

router = APIRouter(prefix="/auth/saml", tags=["single sign-on"])


def _sp(request):
    try:
        return saml.sp_from_settings(request.app.state.settings)
    except saml.SamlError as e:
        raise errors.OAPError(e.status, e.message)


def _err(e):
    return errors.OAPError(e.status, e.message)


def _cookie_path(request):
    cfg = request.app.state.settings
    return "/" if cfg.session_cookie_host_prefix else (cfg.root_path or "") + "/auth/saml"


def _set_pending(request, resp, pending):
    # SameSite=None: the identity provider answers with a cross-site POST, and a Lax cookie would
    # not come back with it. The cookie holds only signed request ids, so it is no credential.
    resp.set_cookie(saml.req_cookie_name(request.app.state.settings), saml.pack_pending(request.app.state.pepper(), pending), max_age=saml.REQUEST_TTL,
                    path=_cookie_path(request), secure=True, httponly=True, samesite="none")


def _pepper(request):
    from ..auth import apikeys
    try:
        return request.app.state.pepper()
    except apikeys.PepperMissing:
        raise errors.OAPError(503, "Single sign-on is not set up on this server: the server's key pepper is missing.")


def _send(sp, request, binding, location, param, xml_text, relay_state, sign_id, extra_headers=None):
    """Send a message to the identity provider by its binding: a 302, or a page that posts it."""
    if binding == saml.BINDING_REDIRECT:
        resp = RedirectResponse(saml.redirect_url(sp, location, param, xml_text, relay_state), status_code=302)
    else:
        nonce = secrets.token_urlsafe(16)
        resp = HTMLResponse(saml.post_page(sp, location, param, xml_text, relay_state, nonce, sign_id=sign_id),
                            headers={"Content-Security-Policy": saml.post_csp(location, nonce)})
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@router.get("/login", summary="Start single sign-on", response_class=Response,
            responses={302: {"description": "to the identity provider"}})
def login(request: Request, idp: int = Query(None), next: str = Query(""), passive: int = Query(0)):
    cfg = request.app.state.settings
    sp = _sp(request)
    pepper = _pepper(request)
    try:
        dest = saml.safe_next(next, cfg.base_url)
        with request.app.state.pool.tx(readonly=True) as tx:
            provider = saml.load_idp(tx, idp_id=idp)
    except saml.SamlError as e:
        raise _err(e)
    if provider.sso is None:
        raise errors.OAPError(503, "Single sign-on is not set up on this server: the identity provider has no "
                                   "sign-in address.")
    rid = saml.new_id()
    pending = saml.unpack_pending(pepper, request.cookies.get(saml.req_cookie_name(request.app.state.settings)))
    pending.append({"rid": rid, "next": dest, "passive": 1 if passive else 0, "idp": provider.id,
                    "exp": int(time.time()) + saml.REQUEST_TTL})
    xml_text = saml.authn_request(sp, provider, rid, passive=bool(passive))
    resp = _send(sp, request, provider.sso[0], provider.sso[1], "SAMLRequest", xml_text, rid, sign_id=rid)
    _set_pending(request, resp, pending[-saml.MAX_PENDING:])
    return resp


def _team_for(tx, user_id):
    """The team a new session starts in: the team of the person's latest session when they are
    still a member of it, else their first team."""
    last = tx.val("SELECT s.team_id FROM oap.sessions s JOIN oap.memberships m ON m.team_id = s.team_id "
                  "AND m.user_id = s.user_id AND NOT m.is_archived WHERE s.user_id = :u "
                  "ORDER BY s.created_at DESC LIMIT 1", u=user_id)
    if last is not None:
        return last
    return tx.val("SELECT team_id FROM oap.memberships WHERE user_id = :u AND NOT is_archived ORDER BY team_id "
                  "LIMIT 1", u=user_id)


@router.post("/acs", summary="Receive the identity provider's assertion; set the session cookie",
             response_class=Response, responses={302: {"description": "to next"}})
def acs(request: Request, SAMLResponse: str = Form(""), RelayState: str = Form("")):
    sp = _sp(request)
    pepper = _pepper(request)
    pool = request.app.state.pool
    pending = saml.unpack_pending(pepper, request.cookies.get(saml.req_cookie_name(request.app.state.settings)))
    by_rid = {p["rid"]: p for p in pending}
    # RelayState is the request id LabLynx OAP sent; the response's InResponseTo must agree with it.
    ids = {RelayState} & set(by_rid) if RelayState else set(by_rid)

    def provider(entityid):
        with pool.tx(readonly=True) as tx:
            try:
                return saml.load_idp(tx, entityid=entityid)
            except saml.SamlError:
                raise saml.SamlError(403, "The assertion comes from an identity provider this site does not trust.")

    try:
        login_ = saml.read_response(sp, SAMLResponse, provider, ids)
    except saml.ProviderStatus as e:
        p = by_rid.get(e.rid)
        if p and p.get("passive"):
            # Asked not to prompt, and the provider has no live session: back to the page, marked.
            resp = RedirectResponse(saml._with_marker(p["next"], "oap_sso", "none"), status_code=302)
            _set_pending(request, resp, [x for x in pending if x["rid"] != e.rid])
            return resp
        raise _err(e)
    except saml.SamlError as e:
        raise _err(e)
    p = by_rid[login_.in_response_to]
    with pool.tx() as tx:
        if not saml.remember_assertion(tx, login_):
            raise errors.OAPError(403, "This assertion has already been used: sign in again.")
    rid_ = getattr(request.state, "request_id", None)
    try:
        with pool.tx() as tx:
            user_id = binding.admit(tx, login_, rid_)
            team = _team_for(tx, user_id)
            if team is None:
                raise errors.forbidden("Your account is not a member of any team.")
            ident = binding.identifier(tx, login_)
            tx.run("UPDATE oap.users SET last_login_at = now() WHERE id = :u", u=user_id)
            cookie = sessions.create(tx, pepper, user_id, team, idp_id=login_.idp_id, name_id=login_.name_id,
                                     session_index=login_.session_index, user_agent=request.headers.get("user-agent"))
            actor = audit.Actor(kind="user", user_id=user_id, team_id=team, request_id=rid_)
            audit.write(tx, actor, "auth.signin", team_id=team, target="session",
                        detail={"idp": login_.idp_id, "passive": bool(p.get("passive")), "identifier": bool(ident)})
    except signup.Refused as refusal:      # nothing was created: the transaction rolled back
        raise errors.forbidden(refusal.message, refusal.hint or "")
    except binding.Refused as refusal:
        with pool.tx() as tx:      # the refused sign-in rolled back; its refusal is kept
            binding.write_refusal(tx, refusal, rid_)
        raise errors.forbidden(refusal.message)
    resp = RedirectResponse(p["next"], status_code=302)
    resp.set_cookie(sessions.cookie_name(request.app.state.settings), cookie, path=sessions.cookie_path(request.app.state.settings), secure=True, httponly=True, samesite="lax")
    old_names.clear_old_cookie(resp)      # a session cookie of the former name is never read (Charter 4.3)
    _set_pending(request, resp, [x for x in pending if x["rid"] != login_.in_response_to])
    resp.headers["Cache-Control"] = "no-store"
    return resp


@router.get("/metadata", summary="Service provider metadata", response_class=Response,
            responses={200: {"content": {"application/samlmetadata+xml": {}}}})
def metadata(request: Request):
    sp = _sp(request)
    return Response(saml.metadata_xml(sp), media_type="application/samlmetadata+xml",
                    headers={"Content-Disposition": 'inline; filename="oap-sp-metadata.xml"'})


def _clear_session(request, resp):
    resp.delete_cookie(sessions.cookie_name(request.app.state.settings), path=sessions.cookie_path(request.app.state.settings), secure=True, httponly=True, samesite="lax")


@router.get("/sls", summary="Single logout endpoint", response_class=Response,
            responses={302: {"description": "to the identity provider or back to the site"}})
def sls(request: Request):
    sp = _sp(request)
    cfg = request.app.state.settings
    pool = request.app.state.pool
    qs = request.url.query
    q = saml.query_dict(qs)
    cookie = request.cookies.get(sessions.cookie_name(cfg))
    try:
        if q.get("SAMLRequest"):
            # The identity provider asks LabLynx OAP to end a person's sessions.
            root, issuer = saml.read_redirect_message(q["SAMLRequest"], "LogoutRequest")
            with pool.tx(readonly=True) as tx:
                provider = saml.load_idp(tx, entityid=issuer)
            signed = saml.verify_redirect(provider, qs, "SAMLRequest")
            nid = root.find(saml.SAML, "NameID")
            name_id = nid.text().strip() if nid is not None else ""
            indexes = [s.text().strip() for s in root.find_all(saml.SAMLP, "SessionIndex")]
            with pool.tx() as tx:
                if signed and name_id:
                    # A signed request is the provider speaking: end every session it names.
                    rows = tx.all("UPDATE oap.sessions SET revoked_at = now() WHERE idp_id = :i AND saml_name_id = :n "
                                  "AND revoked_at IS NULL AND (CAST(:any AS boolean) OR saml_session_index = ANY(:ix)) "
                                  "RETURNING user_id, team_id", i=provider.id, n=name_id, any=not indexes,
                                  ix=indexes or [""])
                elif cookie:
                    # Unsigned: only this browser's own session, and only when it is the person named.
                    rows = tx.all("UPDATE oap.sessions SET revoked_at = now() WHERE id_hash = :h AND idp_id = :i "
                                  "AND saml_name_id = :n AND revoked_at IS NULL RETURNING user_id, team_id",
                                  h=sessions.hash_cookie(cookie), i=provider.id, n=name_id)
                else:
                    rows = []
                for r in rows:
                    audit.write(tx, audit.Actor(kind="user", user_id=r["user_id"], team_id=r["team_id"],
                                                request_id=getattr(request.state, "request_id", None)),
                                "auth.signout", team_id=r["team_id"], target="session", detail={"by": "idp"})
            if provider.slo is None:
                resp = RedirectResponse("/", status_code=302)
            else:
                xml_text = saml.logout_response(sp, provider, root.get("ID") or "")
                resp = _send(sp, request, provider.slo[0], provider.slo[1], "SAMLResponse", xml_text,
                             q.get("RelayState"), sign_id=None)
            if signed or rows:      # an unsigned request that ended nothing clears nothing: a link anywhere could send one
                _clear_session(request, resp)
            return resp
        if q.get("SAMLResponse"):
            # The provider finishes a sign-out LabLynx OAP began (the session was already ended then).
            _root, issuer = saml.read_redirect_message(q["SAMLResponse"], "LogoutResponse")
            with pool.tx(readonly=True) as tx:
                provider = saml.load_idp(tx, entityid=issuer)
            saml.verify_redirect(provider, qs, "SAMLResponse")
            if cookie:
                with pool.tx() as tx:
                    sessions.revoke(tx, cookie)
            try:
                dest = saml.safe_next(q.get("RelayState") or "/", cfg.base_url)
            except saml.SamlError:
                dest = "/"
            resp = RedirectResponse(dest, status_code=302)
            _clear_session(request, resp)
            return resp
    except saml.SamlError as e:
        raise _err(e)
    raise errors.bad("Expected SAMLRequest or SAMLResponse.")


def logout_url(request, tx, cookie, relay_state="/"):
    """For signing out with slo=1: the identity provider's single-logout address, carrying a signed
    LogoutRequest for this session (HTTP-Redirect binding), or None when it cannot be built: the
    session did not come from single sign-on, the server has no service provider key, or the
    provider records no redirect-binding logout address. relay_state (a path on this site, already
    checked by safe_next) travels as RelayState; /sls sends the browser there when the provider's
    LogoutResponse comes back."""
    s = tx.one("SELECT idp_id, saml_name_id, saml_session_index FROM oap.sessions WHERE id_hash = :h",
               h=sessions.hash_cookie(cookie))
    if s is None or s["idp_id"] is None or not s["saml_name_id"]:
        return None
    try:
        sp = saml.sp_from_settings(request.app.state.settings)
        provider = saml.load_idp(tx, idp_id=s["idp_id"])
    except saml.SamlError:
        return None
    if provider.slo is None or provider.slo[0] != saml.BINDING_REDIRECT:
        return None
    fmt = saml.EMAIL_FORMAT if "@" in s["saml_name_id"] else None
    _rid, xml_text = saml.logout_request(sp, provider, s["saml_name_id"], s["saml_session_index"], fmt)
    return saml.redirect_url(sp, provider.slo[1], "SAMLRequest", xml_text, relay_state or "/")

