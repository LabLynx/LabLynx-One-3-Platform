# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Invitations by email (#152 R4, plan line T5).

A team owner or administrator (or a site administrator) invites people by email address, with no limit on how many.
Each invitation is an email with a one-time link (auth/address.invitation_link, made from the site's address setting).
Accepting it, signed in through the sign-in network with the address it was sent to, makes the person a member of
that team; a person with no account gets one at that sign-in (auth/signup.create, invite=), and no new team is made
for them from that link. An invitation expires after invite_expiry_days days (a site setting, default 14), can be
revoked before it is accepted, and cannot be used twice or by a different email address.

WHERE THEY ARE KEPT. The Platform has no table for invitations and its structure is frozen, so each one is a row of
oap.site_config named team_invite_<id> whose value is a JSON object (the same way auth/signup.py keeps a team's app
list). The link's secret is never stored: only its SHA-256. The rows are not site settings: GET /api/v2/config leaves
them out and PATCH /api/v2/config cannot write them.

THE AUDIT LOG has a row for each send (invite.send), accept (invite.accept, with membership.add), expiry
(invite.expire) and revoke (invite.revoke), and for each refused use of a link (invite.refused, with the reason).
Expiry is written by the hourly invitations-expire job, or at once when a sign-in from an expired link or a revoke
finds it first, so the log never shows a use of an invitation past its end. Reading a list or opening the link's page
writes nothing (a GET never changes data): a pending invitation past its end simply reads expired there.
"""
import datetime as dt
import hashlib
import hmac
import json
import re
import secrets

from .. import errors, mail
from ..audit import writer as audit
from ..auth import address

PREFIX = "team_invite_"
EXPIRY_SETTING = "invite_expiry_days"
DEFAULT_DAYS = 14
ID_LEN = 12
TOKEN_RE = re.compile(r"^[0-9a-f]{%d}[A-Za-z0-9_-]{32}$" % ID_LEN)
MAX_PER_REQUEST = 1000          # one request's size only; there is no limit on how many a team sends

# What a person reads when a link cannot be used. Plain words, and nothing about anyone else.
USED = "This invitation has already been used. Ask the team's administrator to send you a new one."
EXPIRED = "This invitation has expired. Ask the team's administrator to send you a new one."
REVOKED = "This invitation was withdrawn by the team. Ask the team's administrator if you still need to join."
WRONG_EMAIL = ("This invitation was sent to a different email address from the one you signed in with. Sign in with "
               "the address the invitation was sent to, or ask the team's administrator to invite your address.")
UNKNOWN = "This invitation link is not valid. Check that you opened the whole link from the email."
NOT_ADMIN = "Only an owner or administrator of the team can invite people or withdraw an invitation."


class Refused(Exception):
    def __init__(self, message, reason):
        super().__init__(message)
        self.message, self.reason = message, reason


def _now():
    return dt.datetime.now(dt.timezone.utc)


def _iso(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(s):
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def _hash(secret):
    return hashlib.sha256(secret.encode("ascii")).hexdigest()


def expiry_days(tx):
    raw = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=EXPIRY_SETTING)
    try:
        days = int(str(raw).strip())
    except (TypeError, ValueError):
        return DEFAULT_DAYS
    return days if days > 0 else DEFAULT_DAYS


def _load(tx, inv_id, lock=False):
    row = tx.one("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret" + (" FOR UPDATE" if lock else ""),
                 n=PREFIX + inv_id)
    return json.loads(row["value"]) if row else None


def _save(tx, inv, by=None):
    tx.run("INSERT INTO oap.site_config (name, value, updated_by) VALUES (:n, :v, :u) ON CONFLICT (name) DO UPDATE "
           "SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by",
           n=PREFIX + inv["id"], v=json.dumps(inv, separators=(",", ":"), sort_keys=True), u=by)


def _team_rows(tx, team_id, lock=False):
    rows = tx.all("SELECT value FROM oap.site_config WHERE name LIKE 'team\\_invite\\_%' AND NOT is_secret "
                  "AND CAST(value AS jsonb)->>'team_id' = :t ORDER BY name" + (" FOR UPDATE" if lock else ""),
                  t=str(int(team_id)))
    return [json.loads(r["value"]) for r in rows]


def may_invite(tx, p, team_id):
    """Owners and administrators of the team, and a site administrator. A plain member, a read-only key, and a key on
    another team may not."""
    if p.is_sysadmin:
        return True
    return bool(tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t AND NOT is_archived "
                       "AND (is_admin OR is_owner)", u=p.user_id, t=int(team_id)))


def _team(tx, team):
    try:
        team_id = int(team)
    except (TypeError, ValueError):
        raise errors.not_found()
    name = tx.val("SELECT name FROM oap.teams WHERE id = :t", t=team_id)
    if name is None:
        raise errors.not_found()
    return team_id, name


def _check(tx, p, team_id, write=True):
    if write and not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    if not may_invite(tx, p, team_id):
        raise errors.forbidden(NOT_ADMIN)


def _expire(tx, inv, request_id=None):
    """Mark one pending invitation past its end as expired, with its audit row. True when it did."""
    if inv["state"] != "pending" or _parse(inv["expires_at"]) > _now():
        return False
    inv["state"], inv["expired_at"] = "expired", _iso(_now())
    _save(tx, inv)
    audit.write(tx, audit.Actor(kind="system", team_id=inv["team_id"], request_id=request_id), "invite.expire",
                team_id=inv["team_id"], target="email", old="pending", new="expired",
                detail={"invitation": inv["id"], "email": inv["email"], "expires_at": inv["expires_at"]})
    return True


def expire_due(tx):
    """Every pending invitation past its end, marked expired with an audit row each. Returns how many."""
    rows = tx.all("SELECT value FROM oap.site_config WHERE name LIKE 'team\\_invite\\_%' AND NOT is_secret "
                  "AND CAST(value AS jsonb)->>'state' = 'pending' AND CAST(value AS jsonb)->>'expires_at' <= :now "
                  "FOR UPDATE SKIP LOCKED", now=_iso(_now()))
    n = 0
    for r in rows:
        n += _expire(tx, json.loads(r["value"]))
    return n


def shown(inv):
    """The invitation as it stands now, for a reader: a pending one past its end reads expired. Writes nothing (a read
    never changes data); the expiry's audit row is written by the hourly job or the first use of the link."""
    if inv["state"] == "pending" and _parse(inv["expires_at"]) <= _now():
        inv = dict(inv, state="expired")
    return inv


def _public(inv):
    return {k: inv.get(k) for k in ("id", "team_id", "email", "state", "invited_by", "created_at", "expires_at",
                                    "accepted_by", "accepted_at", "revoked_by", "revoked_at", "expired_at")}


def _email_text(cfg, team_name, inviter, link, days):
    return ("%s has invited you to join the team \"%s\" on LabLynx.One.\n\n"
            "To accept, open this link and sign in with this email address:\n\n%s\n\n"
            "The link works once, only for this email address, and expires in %d days. If you were not expecting "
            "this invitation, you can ignore this email." % (inviter, team_name, link, days))


def send(tx, p, actor, cfg, team, body, by_lab=False):
    """Invite each address in body["emails"] (a list, or one string with addresses separated by commas, spaces or
    lines) to the team. Answers one result per address: sent, already a member, or not an email address.
    by_lab: the caller is the team's lab (people/labportal.py has already checked the person manages that lab and that the team
    is its client team), so the team-admin check does not apply (#157 R15)."""
    team_id, team_name = _team(tx, team)
    if by_lab:
        if not p.can_write:
            raise errors.forbidden("This API key is read-only.")
    else:
        _check(tx, p, team_id)
    if tx.val("SELECT 1 FROM oap.team_archives WHERE team_id = :t AND restored_at IS NULL", t=team_id):
        raise errors.OAPError(409, "This team is archived, so nobody can be invited to it.")
    raw =(body or {}).get("emails") if isinstance(body, dict) else None
    if isinstance(raw, str):
        raw = raw.replace(",", " ").replace(";", " ").split()
    if not isinstance(raw, list) or not raw:
        raise errors.bad("Send the addresses to invite as {\"emails\": [\"name@example.com\", ...]}")
    if len(raw) > MAX_PER_REQUEST:
        raise errors.bad("Send at most %d addresses in one request; send the rest in another (there is no limit on "
                         "how many people a team invites)." % MAX_PER_REQUEST)
    expire_due(tx)
    days = expiry_days(tx)
    inviter = tx.one("SELECT firstname, lastname, email FROM oap.users WHERE id = :u", u=p.user_id) or {}
    inviter_name = (" ".join(x for x in (inviter.get("firstname"), inviter.get("lastname")) if x).strip()
                    or inviter.get("email") or "A team administrator")
    pending = {i["email"]: i for i in _team_rows(tx, team_id, lock=True) if i["state"] == "pending"}
    results, seen = [], set()
    for a in raw:
        email = str(a or "").strip().lower()
        if email in seen:
            continue
        seen.add(email)
        if not mail.valid_address(email):
            results.append({"email": email[:254], "result": "not an email address"})
            continue
        if tx.val("SELECT 1 FROM oap.memberships m JOIN oap.users u ON u.id = m.user_id WHERE m.team_id = :t "
                  "AND lower(u.email) = :e AND NOT m.is_archived", t=team_id, e=email):
            results.append({"email": email, "result": "already a member"})
            continue
        old = pending.get(email)
        if old is not None:          # a new invitation replaces the one still open: only the newest link works
            old["state"], old["revoked_at"], old["revoked_by"] = "revoked", _iso(_now()), p.user_id
            _save(tx, old, p.user_id)
            audit.write(tx, actor, "invite.revoke", team_id=team_id, target="email", old="pending", new="revoked",
                        detail={"invitation": old["id"], "email": email, "why": "replaced by a new invitation"})
        inv_id, secret = secrets.token_hex(ID_LEN // 2), secrets.token_urlsafe(24)
        now = _now()
        inv = {"id": inv_id, "team_id": team_id, "email": email, "token_sha256": _hash(secret), "state": "pending",
               "invited_by": p.user_id, "created_at": _iso(now), "expires_at": _iso(now + dt.timedelta(days=days))}
        link = address.invitation_link(cfg, inv_id + secret)
        inv["outbox_id"] = mail.queue(tx, email, "You are invited to join %s on LabLynx.One" % team_name[:150],
                                      _email_text(cfg, team_name, inviter_name, link, days))
        _save(tx, inv, p.user_id)
        audit.write(tx, actor, "invite.send", team_id=team_id, target="email", new=email,
                    detail={"invitation": inv_id, "email": email, "expires_at": inv["expires_at"],
                            "outbox_id": inv["outbox_id"]})
        results.append({"email": email, "result": "sent", "id": inv_id, "expires_at": inv["expires_at"]})
    return {"team": team_id, "sent": sum(1 for r in results if r["result"] == "sent"), "results": results}


def list_for(tx, p, team, state=None):
    team_id, _name = _team(tx, team)
    _check(tx, p, team_id, write=False)
    rows = [_public(shown(i)) for i in _team_rows(tx, team_id)]
    if state:
        rows = [r for r in rows if r["state"] == state]
    return sorted(rows, key=lambda r: (r["created_at"], r["id"]), reverse=True)


def revoke(tx, p, actor, team, inv_id):
    team_id, _name = _team(tx, team)
    _check(tx, p, team_id)
    inv = _load(tx, str(inv_id), lock=True) if re.fullmatch(r"[0-9a-f]{%d}" % ID_LEN, str(inv_id)) else None
    if inv is None or inv["team_id"] != team_id:
        raise errors.not_found("There is no such invitation in this team.")
    if _expire(tx, inv):
        raise errors.OAPError(409, EXPIRED)
    if inv["state"] != "pending":
        raise errors.OAPError(409, {"accepted": "This invitation has already been accepted, so it cannot be "
                                                "withdrawn.", "revoked": "This invitation was already withdrawn.",
                                    "expired": EXPIRED}[inv["state"]])
    inv["state"], inv["revoked_at"], inv["revoked_by"] = "revoked", _iso(_now()), p.user_id
    _save(tx, inv, p.user_id)
    audit.write(tx, actor, "invite.revoke", team_id=team_id, target="email", old="pending", new="revoked",
                detail={"invitation": inv["id"], "email": inv["email"]})
    return _public(inv)


def withdraw(tx, actor, inv_id, why):
    """Withdraw one invitation for a caller that has already settled the right to (people/labportal.py, when a lab removes a
    pending staff grant). Does nothing to an invitation no longer pending. True when it withdrew it."""
    inv = _load(tx, str(inv_id), lock=True) if re.fullmatch(r"[0-9a-f]{%d}" % ID_LEN, str(inv_id or "")) else None
    if inv is None or _expire(tx, inv) or inv["state"] != "pending":
        return False
    inv["state"], inv["revoked_at"], inv["revoked_by"] = "revoked", _iso(_now()), actor.user_id
    _save(tx, inv, actor.user_id)
    audit.write(tx, actor, "invite.revoke", team_id=inv["team_id"], target="email", old="pending", new="revoked",
                detail={"invitation": inv["id"], "email": inv["email"], "why": why})
    return True


# ------------------------------------------------------------------------------------- the link
def find(tx, token, lock=False):
    """The invitation a link's token opens, or None for a token that is not one (wrong form, unknown, wrong secret)."""
    token = str(token or "")
    if not TOKEN_RE.match(token):
        return None
    inv = _load(tx, token[:ID_LEN], lock=lock)
    if inv is None or not hmac.compare_digest(inv["token_sha256"], _hash(token[ID_LEN:])):
        return None
    return inv


def check(tx, token, email, request_id=None, lock=False):
    """The invitation, when this link may be accepted by this email address now; else Refused. An invitation found past
    its end is marked expired here, with its audit row."""
    inv = find(tx, token, lock=lock)
    if inv is None:
        raise Refused(UNKNOWN, "unknown")
    if inv["state"] == "pending" and _expire(tx, inv, request_id):
        raise Refused(EXPIRED, "expired")
    if inv["state"] != "pending":
        raise Refused({"accepted": USED, "revoked": REVOKED, "expired": EXPIRED}[inv["state"]], inv["state"])
    if str(email or "").strip().lower() != inv["email"]:
        raise Refused(WRONG_EMAIL, "wrong email")
    return inv


def usable(tx, token, email):
    """Whether this link may be accepted by this address now, without writing anything (sign-up asks this before it
    makes an account)."""
    inv = find(tx, token)
    return (inv is not None and inv["state"] == "pending" and _parse(inv["expires_at"]) > _now()
            and str(email or "").strip().lower() == inv["email"])


def accept(tx, token, user_id, email, request_id=None):
    """Accept the invitation for this signed-in person: they become a member of the team (not an administrator or
    owner). Returns the team id. Raises Refused, after writing an invite.refused row (and an invite.expire row for an
    invitation found past its end) that the caller must commit."""
    try:
        inv = check(tx, token, email, request_id, lock=True)
    except Refused as r:
        inv = find(tx, token)
        audit.write(tx, audit.Actor(kind="user", user_id=user_id, team_id=inv["team_id"] if inv else None,
                                    request_id=request_id), "invite.refused",
                    team_id=inv["team_id"] if inv else None, target="email", new=str(email or "")[:254],
                    detail={"invitation": inv["id"] if inv else None, "why": r.reason})
        raise
    team_id = inv["team_id"]
    actor = audit.Actor(kind="user", user_id=user_id, team_id=team_id, request_id=request_id)
    was = tx.one("SELECT is_archived FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=user_id, t=team_id)
    if was is None:
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, false, false)",
               u=user_id, t=team_id)
        audit.write(tx, actor, "membership.add", team_id=team_id, target="team", new=team_id,
                    detail={"userid": user_id, "by": "invitation", "invitation": inv["id"]})
    elif was["is_archived"]:
        tx.run("UPDATE oap.memberships SET is_archived = false WHERE user_id = :u AND team_id = :t", u=user_id, t=team_id)
        audit.write(tx, actor, "membership.add", team_id=team_id, target="team", new=team_id,
                    detail={"userid": user_id, "by": "invitation", "invitation": inv["id"], "restored": True})
    inv["state"], inv["accepted_at"], inv["accepted_by"] = "accepted", _iso(_now()), user_id
    _save(tx, inv, user_id)
    audit.write(tx, actor, "invite.accept", team_id=team_id, target="email", old="pending", new="accepted",
                detail={"invitation": inv["id"], "email": inv["email"], "userid": user_id})
    return team_id


def token_in(url, root_path=""):
    """The invitation token in a page address (…/invite/<token>), or None."""
    from urllib.parse import urlparse
    path = urlparse(str(url or "")).path
    if root_path and path.startswith(root_path):
        path = path[len(root_path):]
    m = re.fullmatch(r"/invite/([0-9a-f]{%d}[A-Za-z0-9_-]{32})" % ID_LEN, path)
    return m.group(1) if m else None


def why_not(tx, token, email):
    """The plain reason this link cannot be accepted by this address now, or None when it can. Writes nothing."""
    inv = find(tx, token)
    if inv is None:
        return UNKNOWN
    if inv["state"] == "pending" and _parse(inv["expires_at"]) <= _now():
        return EXPIRED
    if inv["state"] != "pending":
        return {"accepted": USED, "revoked": REVOKED, "expired": EXPIRED}[inv["state"]]
    if str(email or "").strip().lower() != inv["email"]:
        return WRONG_EMAIL
    return None
