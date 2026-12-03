# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A person with no account who signs in gets a minimal one, when the site allows it.

TWO SITE SETTINGS DECIDE IT, both on the Sign-in providers screen:

  * saml_user_default: 1 makes the account at sign-in; anything else (0, or never set) refuses the
    person, and nothing is created.
  * saml_team_default: the number of the one team the account joins. When it names no team that
    exists, or an archived one, sign-in is refused with a message naming the setting, and nothing is
    created.

THE ACCOUNT IS MINIMAL. It takes the email address the identity provider sent, and the first and last
name when the provider's record names the attributes that carry them and the answer has them. It is a
member of that one team and no other, not a team admin or owner, not a site administrator, not
write-exempt, and it has no key. Every other saml_ setting, a team the provider sends among them, has
no effect.

AN ADDRESS ALREADY TAKEN STAYS TAKEN. An address held by an archived or deleted account never becomes a
second account: the sign-in is refused. Read-only mode does not refuse the creation, as it does not
refuse a session: it governs writes made through the API, and this is the sign-in itself.

The audit log records the creation (user.create) and the team (membership.add), with the sign-in's
request id, in the same transaction as the account, so a refused sign-in leaves neither.
"""
from ..audit import writer as audit

USER_DEFAULT = "saml_user_default"
TEAM_DEFAULT = "saml_team_default"

CLOSED = "There is no LabLynx.One account for this email address."
CLOSED_HINT = "This site does not create accounts at sign-in; ask a site administrator."
NO_TEAM = ("Your account cannot be created: the site setting saml_team_default names no team that exists, "
           "or names an archived team. Ask a site administrator.")
LOCKED_HINT = ("This installation is locked against changes, so no account is made at sign-in; ask a site "
               "administrator.")
RETIRED = "The account for this email address is archived or deleted, so it cannot sign in. Ask a site administrator."


class Refused(Exception):
    """The person is refused and nothing is created. hint is the second sentence an answer may carry."""

    def __init__(self, message, hint=None):
        super().__init__(message)
        self.message, self.hint = message, hint


def allowed(tx):
    """True when saml_user_default is 1."""
    v = tx.val("SELECT value FROM oap.site_config WHERE name = 'saml_user_default' AND NOT is_secret")
    return str(v or "0").strip().lower() in ("1", "true", "yes", "on")


def team(tx):
    """The team saml_team_default names, or None when it names no team that exists. An archived team counts as
    none: its people are archived and it is hidden, so a newcomer is not put in it."""
    raw = tx.val("SELECT value FROM oap.site_config WHERE name = 'saml_team_default' AND NOT is_secret")
    try:
        team_id = int(str(raw or "").strip())
    except ValueError:
        return None
    if team_id <= 0:
        return None
    return tx.val("SELECT t.id FROM oap.teams t WHERE t.id = :t AND NOT EXISTS (SELECT 1 FROM oap.team_archives a "
                  "WHERE a.team_id = t.id AND a.restored_at IS NULL)", t=team_id)


def _names(tx, login):
    """The first and last name the answer carries, by the attribute names on the provider's record."""
    row = tx.one("SELECT fname_attr, lname_attr FROM oap.idps WHERE id = :i", i=login.idp_id)
    out = []
    for attr in ((row["fname_attr"], row["lname_attr"]) if row else (None, None)):
        vals = (login.attributes or {}).get(attr, []) if attr else []
        out.append(next((v.strip() for v in vals if v and v.strip()), "")[:255])
    return out


def create(tx, login, request_id=None, locked=False):
    """The new account's id, made for an answer whose email address no live account holds. Raises Refused. While the
    installation write lock is on, no account is made at sign-in (#103 R115 (3a))."""
    if locked:
        raise Refused(CLOSED, LOCKED_HINT)
    if tx.val("SELECT id FROM oap.users WHERE email = :e AND (archived_at IS NOT NULL OR deleted_at IS NOT NULL)",
              e=login.email) is not None:
        raise Refused(RETIRED)
    if not allowed(tx):
        raise Refused(CLOSED, CLOSED_HINT)
    team_id = team(tx)
    if team_id is None:
        raise Refused(NO_TEAM)
    first, last = _names(tx, login)
    # #103 R113 (8): while admin_validate is on, the account starts waiting for a site administrator's approval
    from ..people.standing import new_accounts_wait
    uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, :f, :l, :v) "
                 "ON CONFLICT (email) DO NOTHING RETURNING id", e=login.email, f=first, l=last,
                 v=not new_accounts_wait(tx))
    if uid is None:
        # Another sign-in for the same address made it a moment ago: that one is the account.
        uid = tx.val("SELECT id FROM oap.users WHERE email = :e AND deleted_at IS NULL AND archived_at IS NULL",
                     e=login.email)
        if uid is None:
            raise Refused(RETIRED)
        return uid
    tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, false, false)",
           u=uid, t=team_id)
    actor = audit.Actor(kind="user", user_id=uid, team_id=team_id, request_id=request_id)
    audit.write(tx, actor, "user.create", team_id=team_id, target="email", new=login.email,
                detail={"userid": uid, "by": "sign-in", "idp": login.idp_id})
    audit.write(tx, actor, "membership.add", team_id=team_id, target="team", new=team_id,
                detail={"userid": uid, "by": "sign-in"})
    return uid
