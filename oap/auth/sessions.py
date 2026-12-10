# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Browser sessions from single sign-on.

Reading a session, making one (create()), and the session additions: read the session (with the
CSRF token), switch team, sign out, and list and end a person's other sessions (live(), handle()). The oap_session cookie carries 32 random bytes; the database keeps only their SHA-256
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


def signin_reference(id_hash):
    """How a sign-in's audit entry names the session it opened (work list D.4714): a hash of the stored id_hash, so the
    audit log holds neither the cookie nor the value the sessions table finds it by. An access grant's approval reads
    the sign-in class the provider reported from the entry with its session's reference (auth/grants.py)."""
    return hashlib.sha256(bytes(id_hash)).hexdigest()[:32]


def resolve(tx, cookie_value):
    """A Principal for a presented session cookie, or None."""
    if not cookie_value or len(cookie_value) > 200:
        return None
    idle, life = limits(tx)
    # #103 R42: the session is decided from the stored session and the CURRENT limits, so a changed limit applies to an
    # open (not yet ended) session at its next request, shorter or longer: idle since the last activity signal
    # (last_seen_at, set when the session opened and moved only by activity()), and open since the sign-in (created_at).
    # The stored expires_at is then brought into line with the current limits; that never moves the idle clock itself.
    row = tx.one("SELECT user_id, team_id, expires_at, LEAST(last_seen_at + make_interval(mins => :idle), "
                 "created_at + make_interval(mins => :life)) AS due FROM oap.sessions WHERE id_hash = :h "
                 "AND revoked_at IS NULL AND expires_at > now() AND last_seen_at > now() - make_interval(mins => :idle) "
                 "AND created_at > now() - make_interval(mins => :life)",
                 h=hash_cookie(cookie_value), idle=idle, life=life)
    if row is None:
        return None
    if row["due"] != row["expires_at"]:
        tx.run("UPDATE oap.sessions SET expires_at = :d WHERE id_hash = :h", d=row["due"], h=hash_cookie(cookie_value))
    p = _principal.load(tx, row["user_id"], row["team_id"], via="session")
    if p is None:
        # #103 R93 (4a): a person no longer approved, past an end date, archived or deleted: the session ends at this
        # request, and stays ended if the account is put right later (a new sign-in is needed)
        tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE id_hash = :h AND revoked_at IS NULL",
               h=hash_cookie(cookie_value))
        return None
    # #103 R42: no read, save, autosave, poll, key, ticket or reopened application session moves the idle expiry. Only
    # the activity signal does (activity() below, POST /api/v2/oap/session/activity).
    return p


# 6.2 review P62-07: a session is live only as resolve() decides it: not revoked, before expires_at, and within the
# CURRENT idle and total limits. A stored expires_at from before a limit was shortened never keeps it open. LIVE is that
# test for a row aliased s, with live_params(tx) as its values; acting for a person and an application session use it.
LIVE = ("s.revoked_at IS NULL AND s.expires_at > now() AND s.last_seen_at > now() - make_interval(mins => :live_idle) "
        "AND s.created_at > now() - make_interval(mins => :live_total)")


def live_params(tx):
    idle, life = limits(tx)
    return {"live_idle": idle, "live_total": life}


def activity(tx, cookie_value):
    """The activity signal (#103 R42): moves this session's idle expiry on, never past its total limit, at most once a
    minute. Returns (accepted, expires_at)."""
    idle, life = limits(tx)
    moved = tx.val("UPDATE oap.sessions SET last_seen_at = now(), expires_at = LEAST(now() + make_interval(mins => :idle), "
                   "created_at + make_interval(mins => :life)) "
                   "WHERE id_hash = :h AND revoked_at IS NULL AND expires_at > now() "
                   "AND last_seen_at < now() - interval '1 minute' RETURNING expires_at",
                   h=hash_cookie(cookie_value), idle=idle, life=life)
    if moved is not None:
        # #103 R42: the sessions one sign-in opened at both addresses (the hand-over, auth/handoff.py) share ONE idle
        # clock: the other session of the same sign-in (same person, provider session and sign-in time) moves with it
        tx.run("UPDATE oap.sessions s SET last_seen_at = me.last_seen_at, expires_at = me.expires_at FROM oap.sessions me "
               "WHERE me.id_hash = :h AND s.id_hash <> me.id_hash AND s.revoked_at IS NULL AND s.expires_at > now() "
               "AND me.idp_id IS NOT NULL AND me.saml_name_id IS NOT NULL AND s.user_id = me.user_id "
               "AND s.idp_id = me.idp_id AND s.saml_name_id = me.saml_name_id "
               "AND s.saml_session_index IS NOT DISTINCT FROM me.saml_session_index AND s.created_at = me.created_at",
               h=hash_cookie(cookie_value))
        return True, moved
    return False, tx.val("SELECT expires_at FROM oap.sessions WHERE id_hash = :h", h=hash_cookie(cookie_value))


# HOW LONG A SESSION LASTS (#103 R42). A session ends when it has been idle for the idle limit or open for the total
# limit, whichever comes first. The starting settings are 15 minutes idle and 12 hours in total; each installation's
# site administrators set both (autologout_time and cookie_validity_time, whole minutes), shorter or longer, and the
# platform sets no maximum. The only floors are technical: at least MIN_IDLE_MINUTES idle and MIN_TOTAL_MINUTES in total,
# so a mistake cannot lock everyone out and there is time to warn a person and save work (people/config.py refuses a
# lower value; a lower value already stored is read as the floor). Read at most once a minute per process, so a changed
# limit applies to open sessions at their next request.
IDLE_MINUTES = 15
ABSOLUTE_MINUTES = 12 * 60
MIN_IDLE_MINUTES = 5
MIN_TOTAL_MINUTES = 30
_LIMITS = {"at": 0.0, "v": None}


def limits(tx):
    """(idle minutes, absolute minutes) of a browser session at this site."""
    import time
    if _LIMITS["v"] is not None and time.monotonic() - _LIMITS["at"] < 60:
        return _LIMITS["v"]
    rows = {r["name"]: r["value"] for r in tx.all(
        "SELECT name, value FROM oap.site_config WHERE name IN ('autologout_time', 'cookie_validity_time') "
        "AND NOT is_secret")}

    def minutes(name, default, floor):
        try:
            n = int(str(rows.get(name) or "").strip())
        except ValueError:
            return default
        return max(n, floor) if n > 0 else default
    v = (minutes("autologout_time", IDLE_MINUTES, MIN_IDLE_MINUTES),
         minutes("cookie_validity_time", ABSOLUTE_MINUTES, MIN_TOTAL_MINUTES))
    _LIMITS.update(at=time.monotonic(), v=v)
    return v


def csrf_token_for(pepper, cookie_value):
    mac = hmac.new(pepper, b"csrf:" + cookie_value.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")


def create(tx, pepper, user_id, team_id, hours=None, idp_id=None, name_id=None, session_index=None,
           user_agent=None, signed_in_at=None, idle_from=None):
    """A new session row; returns the cookie value (shown to the browser once, never stored). signed_in_at is for a
    session one sign-in opens at a second address (auth/handoff.py): it carries the first session's created_at, which is
    what ties the two together for signing out, so another sign-in of the same person is never ended with them.
    idle_from, with it, is the first session's last activity: a hand-over never restarts the idle clock (#103 R42)."""
    # the first idle period is the site's, as every later one is (security code review of the 0.3.0 test copy, F-015)
    if hours is None:
        idle, life = limits(tx)
        minutes = min(idle, life)
    else:
        minutes = hours * 60
    cookie = secrets.token_urlsafe(32)
    token = csrf_token_for(pepper, cookie)
    ends = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=minutes)
    if idle_from is not None and hours is None:
        idle, life = limits(tx)
        ends = min(idle_from + dt.timedelta(minutes=idle), signed_in_at + dt.timedelta(minutes=life)) \
            if signed_in_at is not None else idle_from + dt.timedelta(minutes=idle)
    tx.run("INSERT INTO oap.sessions (id_hash, user_id, team_id, csrf_hash, idp_id, saml_name_id, "
           "saml_session_index, expires_at, user_agent, created_at, last_seen_at) VALUES (:h, :u, :t, :c, :i, :n, :s, :e, "
           ":a, COALESCE(CAST(:w AS timestamptz), now()), COALESCE(CAST(:l AS timestamptz), now()))",
           h=hash_cookie(cookie), u=user_id, t=team_id, c=hashlib.sha256(token.encode()).digest(), i=idp_id,
           n=name_id, s=session_index, e=ends, a=(user_agent or "")[:300] or None, w=signed_in_at, l=idle_from)
    return cookie


def expires_in(expires_at, now=None):
    """Whole seconds until a session ends (#105 R52 (4)): what a page counts down from, so its own clock and time zone
    never matter. 0 once it has ended."""
    if expires_at is None:
        return None
    now = now or dt.datetime.now(dt.timezone.utc)
    return max(0, int((expires_at - now).total_seconds()))


def row(tx, cookie_value):
    return tx.one("SELECT user_id, team_id, expires_at, created_at FROM oap.sessions WHERE id_hash = :h "
                  "AND revoked_at IS NULL AND expires_at > now()", h=hash_cookie(cookie_value))


def switch_team(tx, cookie_value, team_id):
    tx.run("UPDATE oap.sessions SET team_id = :t WHERE id_hash = :h", t=team_id, h=hash_cookie(cookie_value))


def revoke(tx, cookie_value):
    return tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE id_hash = :h AND revoked_at IS NULL",
                  h=hash_cookie(cookie_value))



# A PERSON'S OTHER SESSIONS (3.0.2 review F-020). A person lists their own live sessions and ends any of them, and a site
# administrator ends all of one person's, so a session left open on a shared or lost device can be ended. A session is
# named by a handle derived one way from its stored hash: never the cookie, never the hash, so nothing in a listing can
# open or find a session without the database.
def handle(id_hash):
    """A session's non-secret handle: 32 hex characters, one way from its stored hash."""
    return hashlib.sha256(b"oap session handle\0" + bytes(id_hash)).hexdigest()[:32]


def sign_in_key(r, paired):
    """What ties the sessions one sign-in opened together. Where the stack hand-over is on (paired), it is the person, the
    identity-provider session and the sign-in time, the rule handoff.revoke_both ends both by; otherwise the session alone."""
    if paired and r["idp_id"] is not None and r["saml_name_id"] is not None:
        return (r["user_id"], r["idp_id"], r["saml_name_id"], r["saml_session_index"], r["created_at"])
    return bytes(r["id_hash"])


def live(tx, user_id):
    """A person's live sessions, newest first: the rows resolve() would still accept."""
    _idle, life = limits(tx)
    return tx.all("SELECT id_hash, user_id, team_id, idp_id, saml_name_id, saml_session_index, created_at, last_seen_at, "
                  "expires_at, user_agent FROM oap.sessions WHERE user_id = :u AND revoked_at IS NULL AND expires_at > now() "
                  "AND created_at > now() - make_interval(mins => :life) ORDER BY created_at DESC, last_seen_at DESC",
                  u=user_id, life=life)


def revoke_hash(tx, id_hash):
    """End one session by its stored hash; the (user_id, team_id) rows ended."""
    return tx.all("UPDATE oap.sessions SET revoked_at = now() WHERE id_hash = :h AND revoked_at IS NULL "
                  "RETURNING user_id, team_id", h=bytes(id_hash))
