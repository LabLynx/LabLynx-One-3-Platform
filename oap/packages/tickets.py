# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""How an application learns who is signed in, and where an application answers.

A ticket says: this person, for this application, under this state, until this time, from this platform session. It is
signed and not stored, so making one writes nothing. It is good once: the first try at it records its number, right or
wrong, and no later try counts. The numbers sit in oap.saml_replay, the table of one-use ids that expire, under a hash no
assertion can share.

Redeeming a ticket with a key that holds a scope opens an application session, and its token goes to the application's
server, once. Only the token's hash is kept. The session stands beside the key: an acting request presents both, so a key
alone reads and writes as nobody. It is read from the database on every request, with the platform session it was opened
under, so every way of ending that one ends this one, and nothing has to be swept. Using it moves its last use and nothing
else: it never moves the twelve hours and never keeps the platform session alive. Only a new ticket opens another, and
that needs the person's browser and a live platform session.

A unit whose kind declares act-for redeems the same ticket with its own key, bound to its team: the application's service,
having the ticket from the person's browser, hands it to that team's unit instead of redeeming it itself. The ticket must be
the unit's application's, and the person must be in the unit's team; the session it opens reaches that team alone.

An application's address comes from the server's web settings alone, read each time from the file and never from the
request or the database, so no API caller can send a ticket anywhere else. On a lablynxone stack the one application its
front serves on the stack's own site answers there, as the stack file says (OAP_SITE_APP, OAP_SITE_ADDRESS). The web step (deploy/oap-web-apply.py) is
what opens or refuses a route. This makes the same host, and gives none for a reserved host or an over-long name.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time

from ..auth import sessions as sessions_mod

from .. import settings as settings_mod
from . import limits
from . import manifest as M

LIFETIME_SECONDS = 60
MAX_STATE = 256
MAX_TICKET = 1024
LABEL_LIMIT = 63
SPENT_FOR_SECONDS = 3600      # past any ticket's life, so a used one is refused as expired from then on
SESSION_IDLE_MINUTES = 30
SESSION_MOST_HOURS = 12
SESSION_TOKEN_BYTES = 32
_STILL_OPEN = ("a.last_used_at > now() - make_interval(mins => :idle) AND a.opened_at > now() - make_interval(hours => :most) "
               "AND EXISTS (SELECT 1 FROM oap.sessions s WHERE s.id_hash = a.session_hash AND " + sessions_mod.LIVE + ")")
# The platform session counts only while sessions.resolve would accept it (6.2 review P62-07): every query using
# _STILL_OPEN also passes sessions_mod.live_params(tx).


def web_settings(cfg):
    """The server's web settings. {} when they cannot be read: then no application has an address."""
    try:
        return settings_mod.read_web_settings(cfg.web_settings_file)
    except (OSError, ValueError):
        return {}


def own_host_app(web):
    """The one application named to answer at the platform's own host, or None."""
    named = web.get("own_host_application")
    return named.get("app") if isinstance(named, dict) else None


def address(web, app):
    """The host an application answers at, or None when it has none."""
    if not isinstance(app, str) or not M.NAME.match(app) or not web.get("apps_domain"):
        return None
    platform = web.get("platform_host")
    if app == own_host_app(web):
        return platform
    entry = (web.get("sites") or {}).get(app)
    if entry:
        host = entry.get("host")
    else:
        label = str(web.get("host_prefix") or "") + app
        host = "%s.%s" % (label, web["apps_domain"]) if len(label) <= LABEL_LIMIT else None
    closed = [platform] + list(web.get("other_platform_hosts") or []) + list(web.get("reserved_hosts") or [])
    return None if not host or host in closed else host


def app_address(cfg, app):
    """The host a ticket for this application goes back to: the stack's own site for the application the stack names
    there (settings.stack_site), else what the web settings give (address). None where it has none."""
    site = settings_mod.stack_site(cfg)
    if site and isinstance(app, str) and app == site[0]:
        return site[1]
    return address(web_settings(cfg), app)


def app_path(cfg, app):
    """D.4017: the path a ticket for this application comes back to: OAP_SITE_TICKET_PATH for the application the stack
    names on its own site, else the root. Like the host, it comes from the stack file alone, never from a request."""
    site = settings_mod.stack_site(cfg)
    if site and isinstance(app, str) and app == site[0] and getattr(cfg, "site_ticket_path", ""):
        return cfg.site_ticket_path
    return "/"


def _key(pepper):
    return hashlib.sha256(b"oap application ticket\0" + pepper).digest()


def _mac(pepper, body):
    return base64.urlsafe_b64encode(hmac.new(_key(pepper), body, hashlib.sha256).digest()).rstrip(b"=")


def _state_hash(state):
    return hashlib.sha256(state.encode("utf-8", "replace")).hexdigest()


def make(pepper, app, user_id, state, cookie=None):
    """A ticket. cookie is the platform session making it, and the ticket holds that session's stored hash, never the cookie."""
    claims = {"app": app, "user": user_id, "state": _state_hash(state), "expires": int(time.time()) + LIFETIME_SECONDS,
              "number": secrets.token_urlsafe(16), "session": sessions_mod.hash_cookie(cookie).hex() if cookie else None}
    body = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).rstrip(b"=")
    return (body + b"." + _mac(pepper, body)).decode("ascii")


def read(pepper, ticket):
    """What a ticket says, or None for anything this platform did not sign or that has expired."""
    if not isinstance(ticket, str) or len(ticket) > MAX_TICKET or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", ticket):
        return None
    body, mac = ticket.encode("ascii").split(b".")
    if not hmac.compare_digest(_mac(pepper, body), mac):
        return None
    claims = json.loads(base64.urlsafe_b64decode(body + b"=" * (-len(body) % 4)))
    return claims if claims["expires"] > time.time() else None


def spend(tx, claims):
    """True the first time a ticket is tried, and False from then on."""
    return tx.val("INSERT INTO oap.saml_replay (id_hash, expires_at) VALUES (:h, now() + make_interval(secs => :s)) "
                  "ON CONFLICT DO NOTHING RETURNING 1", h=hashlib.sha256(b"application ticket\n" + claims["number"].encode()).digest(),
                  s=SPENT_FOR_SECONDS) == 1


def fits(claims, limit, state):
    """Whether this ticket was made for the application holding this key, or for the application whose unit holds it with
    act-for in its own team, under this state."""
    if not limit or limit["role"] not in ("application", "unit") or limit["app"] != claims["app"] or not isinstance(state, str):
        return False
    if limit["role"] == "unit" and limit.get("act_for_scope") != "team":
        return False
    return hmac.compare_digest(claims["state"], _state_hash(state))


def in_units_team(tx, key, claims):
    """For a unit's key, whether the person the ticket names is an active member of the key's own team: a unit of another
    team learns nothing. Any other key answers True, as it did before units."""
    if not key.limit or key.limit["role"] != "unit":
        return True
    return tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t AND NOT is_archived",
                  u=claims["user"], t=key.team_id) is not None


def may_ask(tx, app):
    """Whether this application may ask who is signed in: it holds api:identity.read. With a package on the record that is
    what the package asks and an administrator approved; with none, what a site administrator approved when making its
    acting key (POST /application-keys), the same rule an acting request's permissions follow (limits.held_for_a_person).
    Reading only the package's let an installation with no Host, which gives its application its key that way, sign
    nobody in (6.0 review, the 3.x demo)."""
    return limits.IDENTITY in limits.held_for_a_person(tx, app)


def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8", "replace")).digest()


def open_session(tx, key, claims):
    """(the session's id, its token, its team reach) for a ticket a key with a scope redeemed, or None when there is nothing
    to open. The team reach is the person's active memberships now, under the key's scope, so a membership added later needs
    a new ticket. The reach is answered too, so the application starts in one of them with one check
    instead of asking team by team."""
    named = claims.get("session")
    if not limits.may_name_someone(key.limit) or not named:
        return None
    platform_session = bytes.fromhex(named)
    if tx.val("SELECT 1 FROM oap.sessions s WHERE s.id_hash = :h AND " + sessions_mod.LIVE, h=platform_session,
              **sessions_mod.live_params(tx)) is None:
        return None
    teams = [r["team_id"] for r in tx.all("SELECT team_id FROM oap.memberships WHERE user_id = :u AND NOT is_archived ORDER BY team_id", u=claims["user"])]
    if key.limit["act_for_scope"] == "team":
        teams = [t for t in teams if t == key.team_id]
    from ..auth import signup      # #152 R3: a team whose app list leaves this application out is not in its reach
    teams = [t for t in teams if signup.may_use(tx, t, key.limit["app"])]
    token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
    return tx.val("INSERT INTO oap.application_sessions (token_hash, user_id, app, api_key_id, session_hash, teams) "
                  "VALUES (:t, :u, :a, :k, :s, CAST(:r AS int[])) RETURNING id", t=_token_hash(token), u=claims["user"], a=key.limit["app"],
                  k=key.api_key_id, s=platform_session, r=teams), token, teams


def session_team(tx, claims, reach):
    """The team the platform session that made this ticket is in, when it is in the application session's reach, else None
    (#152 T40, D.5980). The application starts its session there, so the Platform's session and the application's name the
    same team: after a person accepts an invitation (their platform session opens in the team that invited them) and at
    every fresh sign-in (it opens in the team of their latest session), the application no longer starts in a team of its
    own choosing while the top bar, the Teams page and the lab's branding read the platform session's."""
    named = claims.get("session")
    if not named:
        return None
    team = tx.val("SELECT team_id FROM oap.sessions WHERE id_hash = :h", h=bytes.fromhex(named))
    return team if team in (reach or []) else None


def open_session_id(tx, token, key, person_id, team):
    """The id of the open application session this token names for this key, person and team, or None. Whatever is wrong
    with it, the answer is the same, so a caller cannot tell one reason from another."""
    return tx.val("SELECT a.id FROM oap.application_sessions a WHERE a.token_hash = :t AND a.api_key_id = :k AND a.app = :app "
                  "AND a.user_id = :u AND :team = ANY(a.teams) AND " + _STILL_OPEN, t=_token_hash(token), k=key.api_key_id, app=key.limit["app"],
                  u=person_id, team=team, idle=SESSION_IDLE_MINUTES, most=SESSION_MOST_HOURS, **sessions_mod.live_params(tx))


def session_used(tx, session_id):
    """At most once a minute, as a platform session's last use, so a steady reader does not write a row for every read."""
    tx.run("UPDATE oap.application_sessions SET last_used_at = now() WHERE id = :i AND last_used_at <= now() - interval '1 minute'", i=session_id)


def remove_ended_sessions(tx):
    """Ended ones, however they ended. This only tidies: a request never relies on it."""
    return tx.run("DELETE FROM oap.application_sessions a WHERE NOT (" + _STILL_OPEN + ") OR EXISTS (SELECT 1 FROM oap.api_keys k "
                  "WHERE k.id = a.api_key_id AND k.revoked_at IS NOT NULL)", idle=SESSION_IDLE_MINUTES, most=SESSION_MOST_HOURS,
                  **sessions_mod.live_params(tx))


def person(tx, claims):
    r = tx.one("SELECT id, email, firstname, lastname FROM oap.users WHERE id = :u AND deleted_at IS NULL AND archived_at IS NULL", u=claims["user"])
    return r and {"userid": r["id"], "email": r["email"], "firstname": r["firstname"], "lastname": r["lastname"]}
