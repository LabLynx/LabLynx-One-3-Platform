# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Single sign-on routes: start a sign-in, receive the identity provider's answer, publish the
service provider's metadata, and single logout. The SAML work is in auth/saml.py; this file is
the HTTP side: cookies, redirects and the database rows a sign-in writes.

Every sign-in is started by the person (#103 R42). None is passive: /auth/saml/login?passive=1 is refused, and so is
any answer to a request this browser did not start or that was passive. No request carries ForceAuthn: a person already
signed in at the provider is not asked again, which is the point of single sign-on (John Jones, 2026-12-09; #103 R42
v41, D.4711). So an AuthnInstant before the request (the provider's own session) is accepted; a missing one, or one more
than 60 seconds ahead of this server's clock, is refused, and so is a provider session that has ended.

Whether a sign-in used more than one factor is decided at the provider by the customer, not here (John Jones,
2026-12-09; #103 R95 v41, D.4712): any AuthnContextClassRef is accepted, and the values the provider reported are kept in
the sign-in's audit entry (detail.authn_class) so the customer can see them. A screen with no live session shows its
notice with a Sign in button; nothing sends the browser to the provider by itself.
"""
import datetime as dt
import logging
import secrets
import time
from html import escape
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import errors, logs, pagepolicy, ratelimit
from ..audit import refused as refused_tries
from ..audit import writer as audit
from ..auth import address, binding, emergency, handoff, saml, sessions, signup
from ..people import invitations, standing
from . import old_names, teamname

router = APIRouter(prefix="/auth/saml", tags=["single sign-on"])
log = logging.getLogger("oap.sso")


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
    # Kept within what a browser stores and a proxy passes: a long page is trimmed here rather than the cookie
    # silently dropped or the answer refused.
    name = saml.req_cookie_name(request.app.state.settings)
    resp.set_cookie(name, saml.fit_pending(request.app.state.pepper(), pending, name), max_age=saml.REQUEST_TTL,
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
        resp = HTMLResponse(saml.post_page(sp, location, param, xml_text, relay_state, sign_id=sign_id),
                            headers={"Content-Security-Policy": saml.post_csp(location)})
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


ADMIN_HOME = "/admin/"        # D.4030: where LabLynx OAP Admin is, under the Platform's root path


@router.get("/login", summary="Start single sign-on", response_class=Response,
            responses={302: {"description": "to the identity provider"}})
def login(request: Request, idp: int = Query(None), next: str = Query(""), passive: int = Query(0), team: int = Query(None),
          bind: str = Query("")):
    cfg = request.app.state.settings
    if passive:
        # a sign-in is never started without the person (#103 R42): there is no passive sign-in
        raise _err(saml.SamlError(400, "A sign-in is never started without the person: press Sign in."))
    if handoff.on_site(cfg, request):
        return _to_platform(request, cfg, idp, next, passive, team)
    sp = _sp(request)
    pepper = _pepper(request)
    try:
        page = handoff.site_page(cfg, next)
        if page is not None:
            # A sign-in started on LabLynx.One's site: it goes back there through the hand-over, and only
            # with the hash of the binding cookie the site set on that browser.
            if not handoff.BIND_HASH.fullmatch(bind or ""):
                raise saml.SamlError(400, "A sign-in for LabLynx.One's site starts on that site.")
            dest = handoff.site_url(cfg, saml.safe_next(page, cfg.base_url))
        elif (next or "").strip():
            dest = saml.safe_next(next, cfg.base_url)
        else:
            # D.4030: a sign-in started at the Platform's own address with no page to return to goes to LabLynx OAP Admin,
            # the one page that address has. Sent to its root, the person landed on a 404 (the stack's front serves the
            # Platform's API there, which has no page).
            dest = (cfg.root_path or "") + ADMIN_HOME
        with request.app.state.pool.tx(readonly=True) as tx:
            provider = saml.load_idp(tx, idp_id=idp)
    except saml.SamlError as e:
        raise _err(e)
    if provider.sso is None:
        raise errors.OAPError(503, "Single sign-on is not set up on this server: the identity provider has no "
                                   "sign-in address.")
    rid = saml.new_id()
    pending = saml.unpack_pending(pepper, request.cookies.get(saml.req_cookie_name(request.app.state.settings)))
    sent_at = int(time.time())
    item = {"rid": rid, "next": dest, "passive": 0, "idp": provider.id, "at": sent_at,
            "exp": sent_at + saml.REQUEST_TTL, "team": int(team) if team else None}
    if page is not None:
        item["handoff"] = bind
    pending.append(item)
    xml_text = saml.authn_request(sp, provider, rid)
    resp = _send(sp, request, provider.sso[0], provider.sso[1], "SAMLRequest", xml_text, rid, sign_id=rid)
    _set_pending(request, resp, pending[-saml.MAX_PENDING:])
    return resp


def _to_platform(request, cfg, idp, next, passive, team):
    """On the site: set the binding cookie and send the sign-in on to the Platform's own address, where the identity
    provider answers, carrying the page as an address on the site and only the binding cookie's hash."""
    try:
        page = saml.safe_next(next, handoff.site_url(cfg, ""))
    except saml.SamlError as e:
        raise _err(e)
    value = handoff.bind_value(request, cfg)
    q = {"next": handoff.site_url(cfg, page), "bind": handoff.bind_hash(value)}
    if team:
        q["team"] = int(team)
    if idp is not None:
        q["idp"] = int(idp)
    resp = RedirectResponse(address.url(cfg, "/auth/saml/login") + "?" + urlencode(q), status_code=302)
    handoff.set_bind(resp, cfg, value)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


def _team_for(tx, user_id, hint=None):
    """The team a new session starts in: the team of the person's latest session when they are
    still a member of it; for a person the platform has never seen, the team the application that sent them
    named (LabLynx.One names the person's last team on 2.x) when they are a member of it; else their
    first team. The hint is only a preference among the person's own teams: it never opens another team."""
    last = tx.val("SELECT s.team_id FROM oap.sessions s JOIN oap.memberships m ON m.team_id = s.team_id "
                  "AND m.user_id = s.user_id AND NOT m.is_archived WHERE s.user_id = :u "
                  "ORDER BY s.created_at DESC LIMIT 1", u=user_id)
    if last is not None:
        return last
    if hint:
        member = tx.val("SELECT team_id FROM oap.memberships WHERE user_id = :u AND team_id = :t AND NOT is_archived",
                        u=user_id, t=int(hint))
        if member is not None:
            return member
    return tx.val("SELECT team_id FROM oap.memberships WHERE user_id = :u AND NOT is_archived ORDER BY team_id "
                  "LIMIT 1", u=user_id)


REFUSED_PAGE = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Not signed in</title></head>'
                '<body><h1>Not signed in</h1><p>%s</p>%s<p>Nothing was signed in.</p>'
                '<p><a href="%s">Sign in again</a></p>%s</body></html>')


def _wants_page(request):
    """A browser's own form post (the identity provider's answer) asks for a page; a program asks for anything."""
    return "text/html" in (request.headers.get("accept") or "").lower()


def _refused_page(request, e):
    """D.4163: a refusal at the ACS, answered to a browser as a page with words meant for the person and a way on, under
    the page policy (#103 R101). The words are the refusal's own; the reference lets an administrator find the log line."""
    request.state.refusal_message = e.message          # kept as a refused try, as the JSON answer's handler does
    cfg = request.app.state.settings
    rid_ = getattr(request.state, "request_id", None)
    hint = "<p>%s</p>" % escape(e.description) if e.description else ""
    ref = "<p>Reference: %s</p>" % escape(str(rid_)) if rid_ else ""
    resp = HTMLResponse(REFUSED_PAGE % (escape(e.message), hint, escape((cfg.root_path or "") + "/"), ref),
                        status_code=e.status, headers=dict(e.headers or {}))
    resp.headers["Content-Security-Policy"] = pagepolicy.page_policy()
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@router.post("/acs", summary="Receive the identity provider's assertion; set the session cookie",
             response_class=Response, responses={302: {"description": "to next"}})
def acs(request: Request, SAMLResponse: str = Form(""), RelayState: str = Form("")):
    """Every refusal is logged with its reason (D.4161). A browser gets it as a page (D.4163); a program gets JSON."""
    try:
        return _acs(request, SAMLResponse, RelayState)
    except errors.OAPError as e:
        if not _wants_page(request):
            raise
        return _refused_page(request, e)


def _acs(request, SAMLResponse, RelayState):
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
        refused_tries.mark(request)
        logs.security_event(request, "auth.signin.refused", "the identity provider did not sign the person in: %s"
                            % (e.sub or e.code))                                                    # D.4161
        raise _err(e)
    except saml.SamlError as e:
        refused_tries.mark(request)      # #103 R95 (3), R108: a refused sign-in is a refused try
        logs.security_event(request, "auth.signin.refused", e)
        raise _err(e)
    p = by_rid[login_.in_response_to]
    # #103 R42: never an answer to a passive request (one made before this rule, still in a cookie). The provider's
    # earlier session is accepted (v41, D.4711): no sign-in time is compared with when the request was sent.
    if p.get("passive"):
        refused_tries.mark(request)      # #103 R95 (3), R108: a refused sign-in is a refused try
        logs.security_event(request, "auth.signin.refused", "answer to a passive request")
        raise errors.forbidden("A sign-in is never started without the person: sign in again.")
    if p.get("idp") is not None and str(p.get("idp")) != str(login_.idp_id):
        refused_tries.mark(request)      # #103 R95 (3), R108: a refused sign-in is a refused try
        logs.security_event(request, "auth.signin.refused", "answered by another identity provider")
        # The answer must come from the provider the sign-in was started at, or a person of one
        # enabled provider could answer a sign-in begun at another
        raise errors.forbidden("The answer came from a different identity provider than the one this sign-in was "
                               "started at: sign in again.")
    with pool.tx() as tx:
        if not saml.remember_assertion(tx, login_):
            refused_tries.mark(request)      # #103 R95 (3), R108: a refused sign-in is a refused try
            logs.security_event(request, "auth.signin.refused", "assertion replayed")
            raise errors.OAPError(403, "This assertion has already been used: sign in again.")
    rid_ = getattr(request.state, "request_id", None)
    from .. import writelock
    locked = writelock.is_locked(pool, request.app.state.settings)       # #103 R115 (3a): R78 makes no account
    waiting = False
    fresh = None
    # A sign-in started from an invitation link (#152 R4): the link's page is where it returns. The sign-in accepts the
    # invitation in the same transaction, and for a person with no account makes one with no team of its own. A
    # refused acceptance does not refuse the sign-in: it is recorded (invite.refused) and the invitation's page says why.
    invite = None if p.get("passive") else invitations.token_in(p.get("next"), request.app.state.settings.root_path)
    try:
        with pool.tx() as tx:
            existed = tx.val("SELECT id FROM oap.users WHERE email = :e", e=login_.email)
            user_id = binding.admit(tx, login_, rid_, locked, invite=invite, source=ratelimit.client_host(request))
            # #103 R93 (4a), R113 (2): an account waiting for approval or past its end date gets no session, and the
            # person is told only that they can't sign in. An account this sign-in made stays, waiting (R113 (8)).
            u = tx.one("SELECT validated, valid_until FROM oap.users WHERE id = :u", u=user_id)
            waiting = not standing.in_standing(u["validated"], u["valid_until"])
            if not waiting:
                joined = None
                if invite:
                    try:
                        joined = invitations.accept(tx, invite, user_id, login_.email, rid_)
                    except invitations.Refused:
                        pass
                # T36 (D.5802): LabPortal staff named by this address before it had an account become staff now
                from ..people import labportal as _labportal
                _labportal.activate_pending(tx, user_id, login_.email, rid_)
                team = joined or _team_for(tx, user_id, p.get("team"))
                # #152 T6b: an account made just now in its own new Free sign-up team: its first stop is the page
                # that offers to rename the team (api/teamname.py).
                fresh = None if existed is not None or joined else signup.made_team(tx, user_id)
                if fresh is not None and team != fresh:
                    team = fresh
                if team is None:
                    refused_tries.mark(request)
                    logs.security_event(request, "auth.signin.refused",
                                        "account %s is not a member of any team" % user_id)          # D.4161
                    raise errors.forbidden("Your account is not a member of any team.")
                ident = binding.identifier(tx, login_)
                if not p.get("handoff"):
                    # ASVS V7.2.4: a sign-in ends the session this browser already had (both of its sign-in's sessions).
                    # A sign-in for the site is ended at the hand-over instead, so two tabs' sign-ins both complete.
                    _end_previous(tx, request, rid_)
                tx.run("UPDATE oap.users SET last_login_at = now() WHERE id = :u", u=user_id)
                cookie = sessions.create(tx, pepper, user_id, team, idp_id=login_.idp_id, name_id=login_.name_id,
                                         session_index=login_.session_index,
                                         user_agent=request.headers.get("user-agent"))
                actor = audit.Actor(kind="user", user_id=user_id, team_id=team, request_id=rid_)
                audit.write(tx, actor, "auth.signin", team_id=team, target="session",
                            detail={"idp": login_.idp_id, "passive": False, "identifier": bool(ident),
                                    # what the provider reported, for the customer to see (#103 R95 v41, D.4712)
                                    "authn_class": list(login_.authn_classes),
                                    # the session it opened, by a hash only: an access grant's approval reads this
                                    # sign-in's class from here (D.4714)
                                    "session": sessions.signin_reference(sessions.hash_cookie(cookie))})
    except signup.Refused as refusal:      # nothing was created: the transaction rolled back
        refused_tries.mark(request)
        logs.security_event(request, "auth.signin.refused", "no account made: %s%s"                # D.4161
                            % (refusal.message, (" " + refusal.hint) if refusal.hint else ""))
        if getattr(refusal, "audit", None):    # a refusal by the sign-up rate limit is kept (#152 R7)
            with pool.tx() as tx:
                audit.write(tx, audit.Actor(kind="system", request_id=rid_), "signup.refused", target="email",
                            new=refusal.audit.get("email"), detail=refusal.audit)
            logs.security_event(request, "auth.signup.limited", refusal.audit.get("limit"))
        if invite:
            with pool.tx(readonly=True) as tx:
                why = invitations.why_not(tx, invite, login_.email)
            if why:     # the person came with an invitation: its own reason is the one that helps them
                raise errors.forbidden(why, refusal.message)
        raise errors.forbidden(refusal.message, refusal.hint or "")
    except binding.Refused as refusal:
        refused_tries.mark(request)
        logs.security_event(request, "auth.signin.refused", "sign-in identity refused: %s (account %s, provider %s)"
                            % (refusal.why, refusal.user_id, refusal.idp_id))                       # D.4161
        with pool.tx() as tx:      # the refused sign-in rolled back; its refusal is kept
            binding.write_refusal(tx, refusal, rid_)
        raise errors.forbidden(refusal.message)
    if waiting:      # committed without a session: an account this sign-in made stays, waiting for approval
        refused_tries.mark(request)      # #103 R95 (3), R108: a refused sign-in is a refused try
        logs.security_event(request, "auth.signin.refused", "account not approved or past its end date")
        raise errors.forbidden(standing.CANT_SIGN_IN)
    if fresh is not None:          # #152 T6b: the new team's name, to keep or change, then on to the page
        p = dict(p)
        if p.get("handoff"):
            on = handoff.site_page(request.app.state.settings, p["next"])
            if on is not None:
                p["next"] = teamname.page_url(request.app.state.settings, on, on_site=True)
        else:
            p["next"] = teamname.page_url(request.app.state.settings, p["next"])
    if p.get("handoff"):
        resp = _handoff_page(request, pepper, p, user_id, team, cookie)
    else:
        resp = RedirectResponse(p["next"], status_code=302)
    resp.set_cookie(sessions.cookie_name(request.app.state.settings), cookie, path=sessions.cookie_path(request.app.state.settings), secure=True, httponly=True, samesite="lax")
    old_names.clear_old_cookie(resp)      # a session cookie of the former name is never read (Charter 4.3)
    _set_pending(request, resp, [x for x in pending if x["rid"] != login_.in_response_to])
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _end_previous(tx, request, rid_):
    """ASVS V7.2.4: end the session the browser presents, with the other session its sign-in opened, in the transaction
    that opens the new one. Each one ended is recorded as a sign-out by a new sign-in."""
    old = request.cookies.get(sessions.cookie_name(request.app.state.settings))
    if not old:
        return
    for r in handoff.revoke_both(tx, request.app.state.settings, old):
        audit.write(tx, audit.Actor(kind="user", user_id=r["user_id"], team_id=r["team_id"], request_id=rid_),
                    "auth.signout", team_id=r["team_id"], target="session", detail={"by": "new sign-in"})


def _handoff_page(request, pepper, p, user_id, team, cookie):
    """After a sign-in started on the site: a page that posts a hand-over code to the site in a form body, never in an
    address. It goes only to the site the stack file names."""
    cfg = request.app.state.settings
    page = handoff.site_page(cfg, p["next"])
    if page is None:
        raise errors.bad("This sign-in was for a site this server no longer names: sign in again.")
    code = handoff.make(pepper, user_id, team, cookie, p["handoff"], page)
    action = handoff.site_url(cfg, handoff.site_prefix(cfg) + handoff.HANDOFF_PATH)
    resp = HTMLResponse(handoff.page_form(action, code), headers={"Content-Security-Policy": saml.post_csp(action)})
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


HANDOFF_REFUSED = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sign in again</title></head>'
                   '<body><h1>Sign in again</h1><p>Your sign-in could not be finished on this site: %s. '
                   'Nothing was signed in.</p><p><a href="/">Sign in again</a></p></body></html>')


def _handoff_refused(request, why, claims=None):
    """A refused hand-over: no session, the reason recorded, and plain words for the person."""
    rid_ = getattr(request.state, "request_id", None)
    refused_tries.mark(request)          # #103 R108: a refused sign-in hand-over is a refused try
    log.warning("sign-in hand-over refused: %s", why)
    if claims is not None:      # a code this Platform signed earns a row in the audit log; anything else is only logged
        with request.app.state.pool.tx() as tx:
            audit.write(tx, audit.Actor(kind="system", request_id=rid_), "auth.handoff_refused", target="session",
                        detail={"user": claims.get("user"), "team": claims.get("team"), "why": why})
    resp = HTMLResponse(HANDOFF_REFUSED % escape(why), status_code=403,
                        headers={"Content-Security-Policy": pagepolicy.page_policy()})
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@router.post("/handoff", summary="On LabLynx.One's site: redeem a sign-in hand-over code and set the site's session cookie",
             response_class=Response, responses={303: {"description": "to the page the sign-in started on"}})
def handoff_redeem(request: Request, code: str = Form("")):
    cfg = request.app.state.settings
    if not handoff.on_site(cfg, request):
        raise errors.not_found("Nothing here: a sign-in is handed over only on LabLynx.One's own site.")
    pepper = _pepper(request)
    pool = request.app.state.pool
    claims = handoff.read(pepper, code)
    if claims is None:
        return _handoff_refused(request, "the sign-in code is not one this server made, or it is more than a minute old")
    with pool.tx() as tx:
        first = handoff.spend(tx, claims)
    if not first:
        return _handoff_refused(request, "the sign-in code has already been used", claims)
    if not handoff.bound(claims, request.cookies.get(handoff.bind_cookie_name(cfg))):
        return _handoff_refused(request, "the sign-in was started in another browser", claims)
    try:
        page = saml.safe_next(claims.get("next"), handoff.site_url(cfg, ""))
    except saml.SamlError:
        return _handoff_refused(request, "the sign-in code names no page on this site", claims)
    rid_ = getattr(request.state, "request_id", None)
    with pool.tx() as tx:
        row = handoff.platform_session(tx, claims)
        if row is not None:
            _end_previous(tx, request, rid_)      # ASVS V7.2.4: the site session this browser already had, and its pair
            cookie = sessions.create(tx, pepper, row["user_id"], row["team_id"], idp_id=row["idp_id"],
                                     name_id=row["saml_name_id"], session_index=row["saml_session_index"],
                                     user_agent=request.headers.get("user-agent"), signed_in_at=row["created_at"],
                                     idle_from=row["last_seen_at"])      # one idle clock for both addresses (#103 R42)
            audit.write(tx, audit.Actor(kind="user", user_id=row["user_id"], team_id=row["team_id"], request_id=rid_),
                        "auth.handoff", team_id=row["team_id"], target="session", detail={"idp": row["idp_id"]})
    if row is None:
        return _handoff_refused(request, "the sign-in it came from has ended", claims)
    resp = RedirectResponse(page, status_code=303)
    resp.set_cookie(sessions.cookie_name(cfg), cookie, path=sessions.cookie_path(cfg), secure=True, httponly=True,
                    samesite="lax")
    old_names.clear_old_cookie(resp)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


EMERGENCY_REFUSED = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Link not accepted</title></head>'
                     '<body><h1>This link cannot be used</h1><p>It has ended, was used already, or is not one this '
                     'server made. Nothing was signed in.</p></body></html>')


def _emergency_refused(request, why, claims=None):
    """A refused emergency link: no session, the reason kept, and the same plain page whatever the reason. A token this
    Platform signed earns a row in the audit log; anything else is only a refused try and a log line."""
    refused_tries.mark(request)          # #103 R108: a refused sign-in is a refused try
    log.warning("emergency sign-in refused: %s", why)
    if claims is not None:
        with request.app.state.pool.tx() as tx:
            audit.write(tx, audit.Actor(kind="system", request_id=getattr(request.state, "request_id", None)),
                        "auth.emergency_refused", target="session",
                        detail={"user": claims.get("user"), "why": why, "issued_by": claims.get("by")})
    resp = HTMLResponse(EMERGENCY_REFUSED, status_code=403, headers={"Content-Security-Policy": pagepolicy.page_policy()})
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


EMERGENCY_PAGE = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Emergency sign-in</title></head>'
                  '<body><h1>Emergency sign-in</h1><p>This signs you in as a site administrator without the sign-in '
                  'provider. It works once.</p><form method="post" action="%s"><input type="hidden" name="t" value="%s">'
                  '<button type="submit">Sign in</button></form></body></html>')


@router.get("/emergency", summary="The emergency sign-in link's page: a button that signs in; opening it changes nothing",
            response_class=Response, responses={200: {"description": "the page with the Sign in button"}})
def emergency_page(request: Request, t: str = Query("")):
    """A GET never signs anyone in (a mail scanner or a browser's preview opening the address must not spend it): it shows
    one button that posts the same token to this address."""
    cfg = request.app.state.settings
    action = cfg.base_url.rstrip("/") + (cfg.root_path or "") + "/auth/saml" + "/emergency"
    resp = HTMLResponse(EMERGENCY_PAGE % (escape(action, quote=True), escape(t[:emergency.MAX_TOKEN], quote=True)),
                        headers={"Content-Security-Policy": pagepolicy.page_policy(action)})
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@router.post("/emergency", summary="Use the emergency sign-in link a person at the server console made for a site administrator",
             response_class=Response, responses={303: {"description": "to the page the link names"},
                                                 403: {"description": "the link ended, was used, or is not this server's"}})
def emergency_signin(request: Request, t: str = Form("")):
    """Works once, without the identity provider (oap/auth/emergency.py). It reads no provider setting, so a wrong
    provider registration cannot stop it. Every other rule of a session stands: it ends by the site's idle and total
    limits, and the account must still be an active site administrator."""
    cfg = request.app.state.settings
    pepper = _pepper(request)
    pool = request.app.state.pool
    claims, why = emergency.read(pepper, t)
    if claims is None:
        return _emergency_refused(request, "not a link this server made")
    if why:
        return _emergency_refused(request, "the link has ended", claims)
    rid_ = getattr(request.state, "request_id", None)
    with pool.tx() as tx:
        first = emergency.spend(tx, claims)
    if not first:
        return _emergency_refused(request, "the link was used already", claims)
    try:
        page = saml.safe_next(claims["next"], cfg.base_url)
    except saml.SamlError:
        page = "/"
    with pool.tx() as tx:
        admin = emergency.site_admin(tx, claims["user"])
        team = _team_for(tx, claims["user"]) if admin is not None else None
        if admin is not None and team is not None:
            tx.run("UPDATE oap.users SET last_login_at = now() WHERE id = :u", u=claims["user"])
            cookie = sessions.create(tx, pepper, claims["user"], team,
                                     user_agent=emergency.MARK + (request.headers.get("user-agent") or ""))
            audit.write(tx, audit.Actor(kind="user", user_id=claims["user"], team_id=team, request_id=rid_),
                        "auth.emergency_signin", team_id=team, target="session",
                        detail={"issued_by": claims["by"],
                                "issued_at": dt.datetime.fromtimestamp(claims["at"], dt.timezone.utc).isoformat(),
                                "session": sessions.handle(sessions.hash_cookie(cookie))})
    if admin is None or team is None:
        return _emergency_refused(request, "the account is not an active site administrator now", claims)
    resp = RedirectResponse(page, status_code=303)
    resp.set_cookie(sessions.cookie_name(cfg), cookie, path=sessions.cookie_path(cfg), secure=True, httponly=True,
                    samesite="lax")
    old_names.clear_old_cookie(resp)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@router.get(saml.SUBMIT_PATH, summary="The one script the page that posts a sign-in message runs", response_class=Response,
            responses={200: {"content": {"text/javascript": {}}}})
def submit_script():
    """#103 R101 (X-120): no page carries an inline script, so the posting pages load this one file from the site."""
    return Response(saml.SUBMIT_JS, media_type="text/javascript",
                    headers={"Cache-Control": "public, max-age=3600", "Content-Security-Policy": pagepolicy.page_policy()})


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
    try:
        q = saml.query_dict(qs)
    except saml.SamlError as e:
        raise _err(e)
    cookie = request.cookies.get(sessions.cookie_name(cfg))
    try:
        if q.get("SAMLRequest"):
            # The identity provider asks LabLynx OAP to end a person's sessions.
            root, issuer = saml.read_redirect_message(q["SAMLRequest"], "LogoutRequest")
            with pool.tx(readonly=True) as tx:
                provider = saml.load_idp(tx, entityid=issuer)
            signed = saml.verify_redirect(provider, qs, "SAMLRequest")
            vouched = signed or _sent_by_provider(request, provider)
            nid = root.find(saml.SAML, "NameID")
            name_id = nid.text().strip() if nid is not None else ""
            indexes = [s.text().strip() for s in root.find_all(saml.SAMLP, "SessionIndex")]
            with pool.tx() as tx:
                if signed or vouched:
                    saml.check_logout_request(tx, sp, provider, root)        # fresh, here, once (F-009)
                if signed and name_id:
                    # A signed request is the provider speaking: end every session it names.
                    rows = tx.all("UPDATE oap.sessions SET revoked_at = now() WHERE idp_id = :i AND saml_name_id = :n "
                                  "AND revoked_at IS NULL AND (CAST(:any AS boolean) OR saml_session_index = ANY(:ix)) "
                                  "RETURNING user_id, team_id", i=provider.id, n=name_id, any=not indexes,
                                  ix=indexes or [""])
                elif cookie and vouched:
                    # Unsigned but navigated here from the provider's own pages: only this browser's own session, and only
                    # when it is the person named. Without that, a link on any site could sign a person out (F-011).
                    rows = tx.all("UPDATE oap.sessions SET revoked_at = now() WHERE id_hash = :h AND idp_id = :i "
                                  "AND saml_name_id = :n AND revoked_at IS NULL RETURNING user_id, team_id",
                                  h=sessions.hash_cookie(cookie), i=provider.id, n=name_id)
                else:
                    rows = []
                if rows:
                    saml.spend_logout_request(tx, provider, root)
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
            # The provider finishes a sign-out LabLynx OAP began (the session was already ended then). 3.0.1 F-015: it
            # counts only as the answer to a sign-out this browser asked this provider for, at this address, while
            # fresh, and once; anything else is refused and ends nothing.
            root, issuer = saml.read_redirect_message(q["SAMLResponse"], "LogoutResponse")
            with pool.tx(readonly=True) as tx:
                provider = saml.load_idp(tx, entityid=issuer)
            # A provider that does not sign its answer (OpenSocial's sign-in service sends it unsigned, and the browser's
            # Referer is this site after the provider's redirect) is still believed: the answer must carry the id of a
            # LogoutRequest this browser's own signed sign-out cookie holds, which only the provider and this browser
            # saw, at this address, fresh and once (check_logout_response). Anything else raises and ends nothing.
            waiting = saml.unpack_pending(_pepper(request), request.cookies.get(saml.slo_cookie_name(cfg)),
                                          saml.SLO_PURPOSE, saml.MAX_SLO)
            with pool.tx() as tx:
                entry = saml.check_logout_response(tx, sp, provider, root, waiting)
                if cookie:
                    handoff.revoke_both(tx, cfg, cookie)      # both sessions one sign-in opened
            try:
                dest = saml.safe_next(entry.get("next") or "/", cfg.base_url)      # the page kept, not the message's
            except saml.SamlError:
                dest = "/"
            resp = RedirectResponse(dest, status_code=302)
            _clear_session(request, resp)
            _set_slo(request, resp, [w for w in waiting if w is not entry])
            return resp
    except saml.SamlError as e:
        if q.get("SAMLResponse") and not q.get("SAMLRequest"):
            logs.security_event(request, "auth.signout.refused", e)      # 3.0.1 F-015: kept, with its reason
        raise _err(e)
    raise errors.bad("Expected SAMLRequest or SAMLResponse.")


def _sent_by_provider(request, provider):
    """True when the browser came to /sls from one of the identity provider's own pages.

    A logout message the provider did not sign proves nothing about who sent it, and the session cookie is SameSite=Lax,
    so a link or redirect from any site arrives with it. An earlier design decision let an unsigned message end the presenting
    browser's own session, reasoning that a forger could only sign out themselves; but the presenting browser is the
    victim's when the forger's page sends it. An unsigned message is therefore honored only when the browser says it
    navigated from the provider's sign-in or sign-out host (Referer, or Origin), which a page elsewhere cannot make it
    say. A provider that signs its logout messages is never affected."""
    from urllib.parse import urlsplit
    came = (request.headers.get("referer") or request.headers.get("origin") or "").strip()
    host = urlsplit(came).netloc.lower() if came else ""
    if not host:
        return False
    hosts = {urlsplit(ep[1]).netloc.lower() for ep in (provider.sso, provider.slo) if ep and ep[1]}
    return host in hosts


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
    rid, xml_text = saml.logout_request(sp, provider, s["saml_name_id"], s["saml_session_index"], fmt)
    # 3.0.1 F-015: the provider's answer counts only in this browser, and only as the answer to this request
    request.state.slo_sent = {"rid": rid, "idp": provider.id, "next": relay_state or "/",
                              "exp": int(time.time()) + saml.REQUEST_TTL}
    return saml.redirect_url(sp, provider.slo[1], "SAMLRequest", xml_text, relay_state or "/")


def remember_logout(request, resp):
    """After logout_url: keep the request it built in this browser's signed sign-out cookie, so /sls can match the
    provider's LogoutResponse to it (3.0.1 F-015). Nothing to keep when no request was built."""
    sent = getattr(request.state, "slo_sent", None)
    if sent is None:
        return
    cfg = request.app.state.settings
    waiting = saml.unpack_pending(_pepper(request), request.cookies.get(saml.slo_cookie_name(cfg)), saml.SLO_PURPOSE,
                                  saml.MAX_SLO)
    _set_slo(request, resp, waiting + [sent])


def _set_slo(request, resp, waiting):
    # SameSite=Lax: the provider sends the browser back to /sls with a top-level GET, which a Lax cookie comes back with
    name = saml.slo_cookie_name(request.app.state.settings)
    waiting = waiting[-saml.MAX_SLO:]
    if not waiting:
        resp.delete_cookie(name, path=_cookie_path(request), secure=True, httponly=True, samesite="lax")
        return
    resp.set_cookie(name, saml.pack_pending(_pepper(request), waiting, saml.SLO_PURPOSE), max_age=saml.REQUEST_TTL,
                    path=_cookie_path(request), secure=True, httponly=True, samesite="lax")



# #103 R115 (3): signing in and out, and the hand-over of #114 R45, are not covered by the installation write lock. They
# don't use the request context, so the lock never reaches them; the marks say so for the catalog (R115 (9)).
acs.oap_lock = "open"
handoff_redeem.oap_lock = "open"
emergency_signin.oap_lock = "open"
emergency_page.oap_lock = "open"
