# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The emergency sign-in link: a site administrator's way back in when the sign-in provider cannot be used.

A provider registration that is wrong (the site moved to another provider address, a certificate ran out) must not
lock the site administrator out of the site that can fix it. A person at the server console runs

    oap emergency-signin --email ADDRESS [--minutes N] [--next PATH]

which prints one address. Opening it in a browser signs that administrator in, once, without the provider.

How it is held, with no table or column of its own:
  * The link carries a token the Platform signs with a key derived from the server's pepper (as the sign-in hand-over
    code does, auth/handoff.py). It names the account, the time it ends (at most MAX_MINUTES, DEFAULT_MINUTES when none
    is given), who ran the command, and a random number. Nothing is stored when it is made except the audit row.
  * Using it spends the random number in oap.saml_replay, as a hash, never the token: the second try finds the hash
    and is refused. The table is the one the hand-over code and every sign-in assertion already use.
  * The account must be an active site administrator when the link is made and again when it is used.
  * The session it opens has no identity provider, and its user-agent text starts with MARK, so the person's session
    list shows it; the audit row 'auth.emergency_signin' names who ran the command and when.
The route is api/sso.py's /auth/saml/emergency. It works whatever the provider settings say, because it never reads them.
"""
import base64
import datetime as dt
import hashlib
import hmac
import json
import re
import secrets
import time

DEFAULT_MINUTES = 10
MAX_MINUTES = 30
SPENT_FOR_SECONDS = 3600          # past any token's life, so a used one is refused as used and then as expired
MARK = "[emergency sign-in] "      # begins the session's user-agent text
PATH = "/auth/saml/emergency"
MAX_TOKEN = 1024


class Refused(Exception):
    pass


def _key(pepper):
    return hashlib.sha256(b"oap emergency sign-in\0" + pepper).digest()


def _mac(pepper, body):
    return base64.urlsafe_b64encode(hmac.new(_key(pepper), body, hashlib.sha256).digest()).rstrip(b"=")


def make(pepper, user_id, operator, minutes=DEFAULT_MINUTES, next_path="/", now=None):
    """(token, claims). The token is single-use and ends after `minutes` (1 to MAX_MINUTES)."""
    if not isinstance(minutes, int) or not 1 <= minutes <= MAX_MINUTES:
        raise ValueError("minutes must be a whole number from 1 to %d" % MAX_MINUTES)
    issued = int(now or time.time())
    claims = {"user": int(user_id), "by": str(operator)[:120], "at": issued, "expires": issued + minutes * 60,
              "next": next_path, "number": secrets.token_urlsafe(18)}
    body = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).rstrip(b"=")
    return (body + b"." + _mac(pepper, body)).decode("ascii"), claims


def read(pepper, token):
    """(claims, why). claims is None for a token this Platform did not sign (why 'unknown'); an expired one still
    returns its claims, with why 'expired', so the refusal can be recorded against the account."""
    if not isinstance(token, str) or len(token) > MAX_TOKEN or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token):
        return None, "unknown"
    body, mac = token.encode("ascii").split(b".")
    if not hmac.compare_digest(_mac(pepper, body), mac):
        return None, "unknown"
    try:
        claims = json.loads(base64.urlsafe_b64decode(body + b"=" * (-len(body) % 4)))
    except (ValueError, UnicodeError):
        return None, "unknown"
    if (not isinstance(claims, dict) or not isinstance(claims.get("expires"), int) or not isinstance(claims.get("user"), int)
            or not isinstance(claims.get("number"), str) or not isinstance(claims.get("at"), int)
            or not isinstance(claims.get("next"), str) or not isinstance(claims.get("by"), str)):
        return None, "unknown"
    return claims, ("expired" if claims["expires"] <= time.time() else None)


def spend(tx, claims):
    """True the first time a token is used, False from then on. Only the hash of its random number is stored."""
    return tx.val("INSERT INTO oap.saml_replay (id_hash, expires_at) VALUES (:h, now() + make_interval(secs => :s)) "
                  "ON CONFLICT DO NOTHING RETURNING 1",
                  h=hashlib.sha256(b"emergency sign-in\n" + claims["number"].encode()).digest(),
                  s=SPENT_FOR_SECONDS) == 1


def site_admin(tx, user_id):
    """The Principal of an active site administrator, else None: approved, not archived, deleted or past an end date."""
    from . import principal
    team = tx.val("SELECT team_id FROM oap.memberships WHERE user_id = :u AND NOT is_archived ORDER BY team_id LIMIT 1", u=user_id)
    if team is None:
        return None
    p = principal.load(tx, user_id, team, via="emergency")
    return p if p is not None and p.is_sysadmin else None


def issue(tx, pepper, email, operator, minutes=DEFAULT_MINUTES, next_path="/"):
    """(token, claims) for the active site administrator with this address, with the audit row of its making. Raises
    Refused, in words for the person at the console, for any other account."""
    from ..audit import writer as audit
    row = tx.one("SELECT id FROM oap.users WHERE lower(email) = lower(:e)", e=(email or "").strip())
    p = site_admin(tx, row["id"]) if row else None
    if p is None:
        raise Refused("%s is not an active site administrator account. A link is made only for one." % (email or "(no address)"))
    try:
        token, claims = make(pepper, p.user_id, operator, minutes, next_path)
    except ValueError as e:
        raise Refused(str(e))
    audit.write(tx, audit.Actor(kind="system"), "auth.emergency_issued", target="session",
                detail={"user": p.user_id, "by": claims["by"], "minutes": minutes,
                        "ends": dt.datetime.fromtimestamp(claims["expires"], dt.timezone.utc).isoformat()})
    return token, claims
