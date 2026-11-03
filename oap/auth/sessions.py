# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Browser sessions from single sign-on.

Reading a session, making one (create()), and the session additions: read the session (with the
CSRF token), switch team, and sign out. The oap_session cookie carries 32 random bytes; the database keeps only their SHA-256
(oap.sessions.id_hash), so a session is found by hashing the cookie. Expired and revoked sessions
are refused.

The CSRF token is derived, not stored, so there is no token table to keep or clean up: token =
HMAC-SHA256(pepper, "csrf:" + cookie value), url-safe base64; oap.sessions.csrf_hash keeps
SHA-256(token). Reading the session can therefore hand the same token to every tab of one session without
keeping it anywhere, and a token is worthless without the cookie it was derived from.

Making a session: only single sign-on does it (api/sso.py, after auth/saml.py has accepted the
identity provider's assertion), through create() below. LabLynx OAP has no password sign-in.
"""
import base64
import datetime as dt
import hashlib
import hmac
import secrets

from . import principal as _principal

COOKIE = "oap_session"     # renamed on 2026-10-30 (Charter 4.3); the former name is never read (api/old_names.py)
HOST_PREFIX = "__Host-"    # a browser accepts such a cookie only if Secure, Path=/ and with no Domain


def cookie_name(cfg):
    """The session cookie's name at this install. It reads only this name, so a cookie of the other is no session."""
    return HOST_PREFIX + COOKIE if cfg.session_cookie_host_prefix else COOKIE


def cookie_path(cfg):
    """The path the session cookie is set and cleared on; both must name the same one. The setting, else the
    root path, else /: the cookie reaches no further than the install unless the install says so."""
    return cfg.session_cookie_path or cfg.root_path or "/"


def hash_cookie(value):
    return hashlib.sha256(value.encode("utf-8")).digest()


def resolve(tx, cookie_value):
    """A Principal for a presented session cookie, or None."""
    if not cookie_value or len(cookie_value) > 200:
        return None
    row = tx.one("SELECT user_id, team_id FROM oap.sessions WHERE id_hash = :h AND revoked_at IS NULL "
                 "AND expires_at > now()", h=hash_cookie(cookie_value))
    if row is None:
        return None
    # 12 hours idle: each use (at most once a minute) moves the expiry 12 hours on.
    tx.run("UPDATE oap.sessions SET last_seen_at = now(), expires_at = now() + make_interval(hours => :hrs) "
           "WHERE id_hash = :h AND last_seen_at < now() - interval '1 minute'", h=hash_cookie(cookie_value),
           hrs=IDLE_HOURS)
    return _principal.load(tx, row["user_id"], row["team_id"], via="session")


def csrf_token_for(pepper, cookie_value):
    mac = hmac.new(pepper, b"csrf:" + cookie_value.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")


IDLE_HOURS = 12      # 12 hours idle, as eLabFTW's cookie_validity_time


def create(tx, pepper, user_id, team_id, hours=IDLE_HOURS, idp_id=None, name_id=None, session_index=None,
           user_agent=None):
    """A new session row; returns the cookie value (shown to the browser once, never stored)."""
    cookie = secrets.token_urlsafe(32)
    token = csrf_token_for(pepper, cookie)
    tx.run("INSERT INTO oap.sessions (id_hash, user_id, team_id, csrf_hash, idp_id, saml_name_id, "
           "saml_session_index, expires_at, user_agent) VALUES (:h, :u, :t, :c, :i, :n, :s, :e, :a)",
           h=hash_cookie(cookie), u=user_id, t=team_id, c=hashlib.sha256(token.encode()).digest(), i=idp_id,
           n=name_id, s=session_index, e=dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=hours),
           a=(user_agent or "")[:300] or None)
    return cookie


def row(tx, cookie_value):
    return tx.one("SELECT user_id, team_id, expires_at, created_at FROM oap.sessions WHERE id_hash = :h "
                  "AND revoked_at IS NULL AND expires_at > now()", h=hash_cookie(cookie_value))


def switch_team(tx, cookie_value, team_id):
    tx.run("UPDATE oap.sessions SET team_id = :t WHERE id_hash = :h", t=team_id, h=hash_cookie(cookie_value))


def revoke(tx, cookie_value):
    return tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE id_hash = :h AND revoked_at IS NULL",
                  h=hash_cookie(cookie_value))

