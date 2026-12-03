# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Signing in on a stack server: handing a sign-in over from the Platform's own address to LabLynx.One's site.

On a stack server LabLynx.One answers at its own site (the stack file's OAP_SITE_ADDRESS, settings.stack_site), and the
Platform's own address, the one its sign-in is registered at with the identity provider, is another host (OAP_BASE_URL),
where LabLynx OAP Admin also answers. The identity provider answers only at the Platform's own address, so a sign-in
started on the site goes there first and is then handed back:

1. On the site, /auth/saml/login (published at /oap/auth/saml/login) sets a binding cookie on the site and sends the
   browser on to the same route at the Platform's own address, carrying the page as an address on the site and only a
   hash of the binding cookie.
2. The identity provider answers at the Platform's own address exactly as before; that address keeps its own session.
3. The Platform then answers a page that posts a hand-over code to the site's /oap/auth/saml/handoff in a form body. The
   code is signed with a key derived from the server's pepper, good for 60 seconds and once (spent in oap.saml_replay,
   under a hash no assertion or ticket can share), and names the person, the team, the platform session it came from,
   the binding hash and the page. It holds no session cookie.
4. The site redeems it only with the matching binding cookie, while that platform session is live, and opens a new
   platform session there for the same person and team, carrying the same identity-provider session.

The hand-over goes only to the site the stack file names, never to an address taken from the request. Where the site
and the Platform's own address are one host, or the stack names no site, none of this is switched on.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from urllib.parse import urlparse

from .. import settings as settings_mod
from . import sessions

LIFETIME_SECONDS = 60
SPENT_FOR_SECONDS = 3600         # past any code's life, so a used one is refused as expired from then on
BIND_COOKIE = "oap_signin_bind"
BIND_TTL = 600                   # as long as a sign-in may take (saml.REQUEST_TTL)
SITE_PREFIX = "/oap"             # the default of OAP_SITE_SIGNIN_PREFIX; where the stack's front publishes the Platform on the site (build/front/lablynxone-front.conf)
HANDOFF_PATH = "/auth/saml/handoff"
# A page may be 2048 characters (saml.safe_next), and base64 grows it by a third: 4096 holds it with the other claims.
# A page that would still not fit (one whose characters JSON escapes) is trimmed to its path, so no code is ever made
# that read() would refuse.
MAX_CODE = 4096
_BIND_VALUE = re.compile(r"[A-Za-z0-9_-]{43}")
BIND_HASH = re.compile(r"[0-9a-f]{64}")


def site(cfg):
    """The site's host when the hand-over is switched on: the stack names a site (OAP_SITE_APP, OAP_SITE_ADDRESS) and it
    is not the Platform's own host. Else None, and nothing in this module is used. It also needs the __Host- cookie
    names (OAP_SESSION_COOKIE_HOST_PREFIX, which every stack sets): without them a neighboring host could plant a binding
    cookie on the site, and the binding is what stops a code made in one browser signing in another."""
    named = settings_mod.stack_site(cfg)
    if not named or not cfg.session_cookie_host_prefix:
        return None
    own = (urlparse(cfg.base_url).hostname or "").lower()
    return None if named[1] == own else named[1]


def site_prefix(cfg):
    """Where the front publishes the Platform on the site: OAP_SITE_SIGNIN_PREFIX, /oap unless the stack says otherwise."""
    return cfg.site_signin_prefix


def request_host(request):
    return (request.url.hostname or "").lower()


def on_site(cfg, request):
    """True for a request that arrived at the site while the hand-over is switched on."""
    s = site(cfg)
    return bool(s) and request_host(request) == s


def site_url(cfg, path):
    return "https://%s%s" % (site(cfg), path)


def site_page(cfg, value):
    """The path on the site a page address names, or None. Only the site the stack file names counts."""
    s = site(cfg)
    prefix = "https://%s/" % s if s else None
    if not prefix or not isinstance(value, str) or not value.startswith(prefix):
        return None
    return value[len(prefix) - 1:]


# --------------------------------------------------------------------------------------------- the binding cookie
def bind_cookie_name(cfg):
    return sessions.HOST_PREFIX + BIND_COOKIE if cfg.session_cookie_host_prefix else BIND_COOKIE


def bind_value(request, cfg):
    """This browser's binding value on the site: the one it holds (so several tabs share one), else a new one. A
    redemption does not clear it (it expires after BIND_TTL), so sign-ins started in two tabs both complete; a
    code is still spent once, and is still redeemed only in the browser that holds this value."""
    held = request.cookies.get(bind_cookie_name(cfg)) or ""
    return held if _BIND_VALUE.fullmatch(held) else secrets.token_urlsafe(32)


def bind_hash(value):
    return hashlib.sha256(b"oap sign-in binding\0" + value.encode("ascii")).hexdigest()


def set_bind(resp, cfg, value):
    # SameSite=Lax: the hand-over is posted by a page on the Platform's own address, a top-level navigation
    # from the same site (<site>-teams and <site>-platform share the stack's domain), which a Lax cookie goes with; a
    # cross-site post from anywhere else does not carry it. The cookie alone is no credential: it only says which browser
    # started the sign-in.
    resp.set_cookie(bind_cookie_name(cfg), value, max_age=BIND_TTL, path="/", secure=True, httponly=True, samesite="lax")


# ------------------------------------------------------------------------------------------------------- the code
def _key(pepper):
    return hashlib.sha256(b"oap sign-in hand-over\0" + pepper).digest()


def _mac(pepper, body):
    return base64.urlsafe_b64encode(hmac.new(_key(pepper), body, hashlib.sha256).digest()).rstrip(b"=")


def make(pepper, user_id, team_id, cookie, bind, page, now=None):
    """A hand-over code for the platform session this cookie opened. It holds that session's stored hash, never the cookie.
    It always fits MAX_CODE: a page too long for it is trimmed to its path, and a path too long to "/"."""
    path = page.split("#", 1)[0].split("?", 1)[0] or "/"
    for candidate in dict.fromkeys((page, path, "/")):
        claims = {"user": int(user_id), "team": int(team_id), "session": sessions.hash_cookie(cookie).hex(), "bind": bind,
                  "next": candidate, "expires": int(now or time.time()) + LIFETIME_SECONDS, "number": secrets.token_urlsafe(16)}
        body = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).rstrip(b"=")
        code = (body + b"." + _mac(pepper, body)).decode("ascii")
        if len(code) <= MAX_CODE:
            return code
    raise ValueError("a sign-in hand-over code does not fit even with the page /")      # cannot happen: "/" is a few bytes


def read(pepper, code):
    """What a code says, or None for anything this Platform did not sign, that is malformed or that has expired."""
    if not isinstance(code, str) or len(code) > MAX_CODE or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", code):
        return None
    body, mac = code.encode("ascii").split(b".")
    if not hmac.compare_digest(_mac(pepper, body), mac):
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(body + b"=" * (-len(body) % 4)))
    except (ValueError, UnicodeError):
        return None
    if not isinstance(claims, dict) or not isinstance(claims.get("expires"), int):
        return None
    return claims if claims["expires"] > time.time() else None


def spend(tx, claims):
    """True the first time a code is tried, and False from then on."""
    return tx.val("INSERT INTO oap.saml_replay (id_hash, expires_at) VALUES (:h, now() + make_interval(secs => :s)) "
                  "ON CONFLICT DO NOTHING RETURNING 1",
                  h=hashlib.sha256(b"sign-in hand-over\n" + str(claims.get("number")).encode()).digest(),
                  s=SPENT_FOR_SECONDS) == 1


def bound(claims, presented):
    """Whether the browser presenting the code holds the binding cookie the sign-in started with."""
    want = claims.get("bind")
    if not presented or not _BIND_VALUE.fullmatch(presented) or not isinstance(want, str):
        return False
    return hmac.compare_digest(bind_hash(presented), want)


def platform_session(tx, claims):
    """The live platform session the code came from, when it is still the code's person and team; else None."""
    try:
        h = bytes.fromhex(str(claims.get("session")))
    except ValueError:
        return None
    row = tx.one("SELECT user_id, team_id, idp_id, saml_name_id, saml_session_index, created_at, last_seen_at FROM oap.sessions WHERE id_hash = :h "
                 "AND revoked_at IS NULL AND expires_at > now()", h=h)
    if row is None or row["user_id"] != claims.get("user") or row["team_id"] != claims.get("team"):
        return None
    return row


def page_form(action, code, nonce):
    """The page that posts the code to the site at once (a button if scripts are off)."""
    from html import escape
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Signing in</title></head>'
            '<body><form id="f" method="post" action="%s"><input type="hidden" name="code" value="%s">'
            '<noscript><button type="submit">Continue</button></noscript></form>'
            '<script nonce="%s">document.getElementById("f").submit();</script></body></html>'
            % (escape(action, quote=True), escape(code, quote=True), nonce))


# ------------------------------------------------------------------------------------------------------ sign-out
def revoke_both(tx, cfg, cookie):
    """End the session this cookie names and, where the hand-over is switched on, the other session the same sign-in
    opened (at the other address): the one for the same person from the same identity-provider session.
    "The same sign-in" is the session the hand-over opened from this one, or the one it was opened from: the hand-over
    gives the new session the first one's created_at (sessions.create signed_in_at), so a provider that sends no
    SessionIndex, with a name_id that is stable per person, never lets one sign-out end the person's other browsers.
    Returns the (user_id, team_id) rows ended."""
    return revoke_sign_in(tx, cfg, sessions.hash_cookie(cookie))


def revoke_sign_in(tx, cfg, h):
    """revoke_both for a session named by its stored hash rather than its cookie (ending one of a person's other sessions)."""
    if not site(cfg):
        return tx.all("UPDATE oap.sessions SET revoked_at = now() WHERE id_hash = :h AND revoked_at IS NULL "
                      "RETURNING user_id, team_id", h=h)
    return tx.all("UPDATE oap.sessions s SET revoked_at = now() FROM oap.sessions me WHERE me.id_hash = :h AND s.revoked_at IS NULL "
                  "AND (s.id_hash = me.id_hash OR (me.idp_id IS NOT NULL AND me.saml_name_id IS NOT NULL "
                  "AND s.user_id = me.user_id AND s.idp_id = me.idp_id AND s.saml_name_id = me.saml_name_id "
                  "AND s.saml_session_index IS NOT DISTINCT FROM me.saml_session_index AND s.created_at = me.created_at)) "
                  "RETURNING s.user_id, s.team_id", h=h)
