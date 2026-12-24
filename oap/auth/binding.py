# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Binding a sign-in to the identity provider's stable identifier.

THE ADDRESS IS NOT THE PERSON. The identity provider's answer carries an email address, and a match
on the address alone makes whoever holds that address at the provider the account's owner. So each
account is bound to the provider's stable identifier for the person, and once binding is on, the
identifier decides who signs in:

  * An identifier already held by an account signs in as that account, whatever address it arrives
    with. The account keeps its own email address and name: sign-in never changes them.
  * An identifier nobody holds, arriving with the address of an account that is not bound, binds to
    that account at this first sign-in.
  * An identifier nobody holds, arriving with the address of an account bound to another
    identifier, is refused, and the refusal is in the audit log.
  * An identifier nobody holds, arriving with an address no account holds, makes a new account when the
    site allows it (auth/signup.py), and binds to it at that sign-in.
  * An answer with no identifier is refused.
  * An account bound to an identifier at ANOTHER enabled provider is refused, with binding on or off: an
    address asserted by one provider never signs in as an account another provider vouches for.
  * A rejected identifier is refused, with binding on or off.

MORE THAN ONE PROVIDER. An account seen at one enabled provider is never signed in through another
(bound_elsewhere). An account that has not yet been seen at any enabled provider (one made ahead of its first
sign-in, or carried over from a 2.x whose providers arrive enabled) signs in for the first time only through the
provider a site administrator names (signin_first_provider, set_first_provider), with binding on or off; with none
named it is refused and audited, so no provider can claim it by asserting its address first. With one enabled provider nothing is named and nothing changes.

Sign-in never moves an identifier from one account to another, with binding on or off: the store
holds each (provider, identifier) pair once, for one account.

WHERE IT IS KEPT. The identifiers are the rows of oap.user_identities (provider, identifier, the
address it last arrived with, first and last seen). The switch, the attribute that carries the
identifier, the preflight's answers and the rejected identifiers are rows of oap.site_config. Nothing
here changes the database's structure.

THE IDENTIFIER is the value of the assertion attribute named by signin_identifier_attribute, or the
assertion's NameID when no attribute is named. When the attribute is changed, identifiers recorded
before the change were read from the old source, so they no longer count as a binding: an account is
bound by the identifiers seen since the change (signin_identifier_since).

OFF UNTIL A PREFLIGHT. Binding starts off. With it off, sign-in matches on email address as before,
the identifier is recorded, and it is never moved to another account. A new account made at sign-in
records its identifier the same way. preflight() reads what those
sign-ins recorded and answers: whether every sign-in carried the identifier, whether each person has
one value, whether two people ever presented the same value, whether the value is computed from the
address or opaque, and which site administrators have not been seen with one. turn_on() refuses
without recorded preflight answers that hold, and refuses, naming them, while any site administrator
has no identifier seen, so binding cannot lock every administrator out.

ONE LIMIT, stated so it is not forgotten. When the provider computes the identifier from the address,
someone who registers or claims that address at the provider gets the same identifier. Binding stops
an address being taken over by changing one's own address to it, and stops an identifier moving
between accounts; it does not close a claimed or re-registered address. Only an opaque identifier,
or the provider's confirmation that an address cannot be claimed again, closes that.
"""
import datetime as dt
import json

from ..audit import writer as audit
from . import signup

ON = "signin_binding"
ATTRIBUTE = "signin_identifier_attribute"
SINCE = "signin_identifier_since"
PREFLIGHT = "signin_binding_preflight"
REJECTED = "signin_rejected_identifiers"
FIRST = "signin_first_provider"
NAMES = frozenset((ON, ATTRIBUTE, SINCE, PREFLIGHT, REJECTED, FIRST))

REFUSED_REJECTED = "A site administrator rejected this sign-in identity, so it cannot sign in here."
REFUSED_HELD = "This sign-in identity belongs to another account. Ask a site administrator."
REFUSED_DIFFERENT = ("This account is bound to a different sign-in identity at the identity provider. "
                     "Ask a site administrator.")
REFUSED_ELSEWHERE = ("This account signs in through a different identity provider, so this one cannot sign in "
                     "as it. Ask a site administrator.")
REFUSED_FIRST = ("This account has not signed in here yet, and this site has more than one identity provider, so its "
                 "first sign-in goes through the provider a site administrator names. Ask a site administrator.")
REFUSED_NONE = "The identity provider sent no identifier for this person, so the sign-in cannot be checked."


class Refused(Exception):
    """A sign-in refused for a reason that belongs in the audit log."""

    def __init__(self, message, why, user_id=None, idp_id=None, identifier=None, holder=None):
        super().__init__(message)
        self.message, self.why = message, why
        self.user_id, self.idp_id, self.identifier, self.holder = user_id, idp_id, identifier, holder


class BindingError(Exception):
    """An administrator's act that cannot be done, and why."""


# ---------------------------------------------------------------------------------- stored state
def _get(tx, name):
    return tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=name)


def _put(tx, name, value, by=None):
    tx.run("INSERT INTO oap.site_config (name, value, updated_by) VALUES (:n, :v, :u) ON CONFLICT (name) DO UPDATE "
           "SET value = EXCLUDED.value, is_secret = false, value_enc = NULL, updated_at = now(), "
           "updated_by = EXCLUDED.updated_by", n=name, v=value, u=by)


def is_on(tx):
    return str(_get(tx, ON) or "0").strip() == "1"


def attribute(tx):
    return (_get(tx, ATTRIBUTE) or "").strip()


def since(tx):
    v = _get(tx, SINCE)
    return dt.datetime.fromisoformat(v) if v else None


def _rejected(tx, lock=False):
    if lock:
        raw = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret FOR UPDATE", n=REJECTED)
    else:
        raw = _get(tx, REJECTED)
    try:
        out = json.loads(raw) if raw else []
    except ValueError:
        out = []
    return out if isinstance(out, list) else []


def is_rejected(tx, idp_id, identifier):
    return any(r.get("idp") == idp_id and r.get("identifier") == identifier for r in _rejected(tx))


def identifier(tx, login):
    """The provider's identifier for the person in this answer, or None."""
    name = attribute(tx)
    if not name:
        return (login.name_id or "").strip() or None
    for v in (login.attributes or {}).get(name, []):
        if v and v.strip():
            return v.strip()
    return None


def bound(tx, user_id, idp_id):
    """The identifiers this account is bound to at this provider (since the identifier's source was set)."""
    return [r["name_id"] for r in tx.all("SELECT name_id FROM oap.user_identities WHERE user_id = :u AND idp_id = :i "
                                         "AND (CAST(:since AS timestamptz) IS NULL OR last_seen_at >= :since) "
                                         "ORDER BY first_seen_at", u=user_id, i=idp_id, since=since(tx))]


def bound_elsewhere(tx, user_id, idp_id):
    """The ENABLED providers other than this one at which this account has an identifier (since the identifier's source
    was set). A disabled provider signs nobody in, so moving everyone to a new provider needs no clearing."""
    return [r["idp_id"] for r in tx.all("SELECT DISTINCT i.idp_id FROM oap.user_identities i JOIN oap.idps p ON p.id = i.idp_id "
                                        "WHERE i.user_id = :u AND i.idp_id <> :i AND p.enabled AND "
                                        "(CAST(:since AS timestamptz) IS NULL OR i.last_seen_at >= :since) "
                                        "ORDER BY i.idp_id", u=user_id, i=idp_id, since=since(tx))]


def first_provider(tx):
    """The provider an account never seen at any enabled provider signs in through for the first time, or None."""
    v = (_get(tx, FIRST) or "").strip()
    return int(v) if v.isdigit() else None


def _first_sign_in_refused(tx, user_id, idp_id):
    """True when this is the account's first sign-in at a site with two or more enabled providers and this is not the
    provider named for first sign-ins. Seen means an identifier at an enabled provider, whenever."""
    if (tx.val("SELECT count(*) FROM oap.idps WHERE enabled") or 0) < 2:
        return False
    if tx.val("SELECT 1 FROM oap.user_identities i JOIN oap.idps p ON p.id = i.idp_id WHERE i.user_id = :u "
              "AND p.enabled LIMIT 1", u=user_id):
        return False
    return first_provider(tx) != idp_id


def _holder(tx, idp_id, ident):
    return tx.val("SELECT user_id FROM oap.user_identities WHERE idp_id = :i AND name_id = :n", i=idp_id, n=ident)


def _active(tx, user_id):
    return tx.val("SELECT id FROM oap.users WHERE id = :u AND deleted_at IS NULL AND archived_at IS NULL", u=user_id)


# ------------------------------------------------------------------------------------- sign-in
def admit(tx, login, request_id=None, locked=False, invite=None, source=None):
    """The account this provider answer signs in as. Raises Refused or signup.Refused. Records the
    identifier. An address no live account holds gets a new account when the site allows it (signup.create),
    and the new account records or binds its identifier exactly as an existing account's first sign-in does."""
    ident = identifier(tx, login)
    by_email = tx.val("SELECT id FROM oap.users WHERE email = :e AND deleted_at IS NULL AND archived_at IS NULL",
                      e=login.email)
    if ident and is_rejected(tx, login.idp_id, ident):
        raise Refused(REFUSED_REJECTED, "rejected", by_email, login.idp_id, ident, _holder(tx, login.idp_id, ident))
    if not is_on(tx):
        if by_email is not None and bound_elsewhere(tx, by_email, login.idp_id):
            raise Refused(REFUSED_ELSEWHERE, "bound at another provider", by_email, login.idp_id, ident)
        if by_email is not None and _first_sign_in_refused(tx, by_email, login.idp_id):
            raise Refused(REFUSED_FIRST, "first sign-in at a provider not named for it", by_email, login.idp_id, ident)
        if by_email is None:
            by_email = signup.create(tx, login, request_id, locked, invite=invite, source=source)
        if ident:
            _record(tx, by_email, login, ident)
        return by_email
    if not ident:
        raise Refused(REFUSED_NONE, "no identifier", by_email, login.idp_id)
    held = _holder(tx, login.idp_id, ident)
    if held is not None:
        if _active(tx, held) is None:
            raise signup.Refused(signup.RETIRED)      # the identifier's account is archived or deleted
        _record(tx, held, login, ident)
        return held
    if by_email is not None and _first_sign_in_refused(tx, by_email, login.idp_id):
        raise Refused(REFUSED_FIRST, "first sign-in at a provider not named for it", by_email, login.idp_id, ident)
    if by_email is None:
        by_email = signup.create(tx, login, request_id, locked, invite=invite, source=source)
    tx.val("SELECT id FROM oap.users WHERE id = :u FOR UPDATE", u=by_email)   # two first sign-ins must not both bind
    if bound(tx, by_email, login.idp_id):
        raise Refused(REFUSED_DIFFERENT, "a different identifier for a bound account", by_email, login.idp_id, ident)
    if bound_elsewhere(tx, by_email, login.idp_id):
        raise Refused(REFUSED_ELSEWHERE, "bound at another provider", by_email, login.idp_id, ident)
    _record(tx, by_email, login, ident)
    audit.write(tx, audit.Actor(kind="user", user_id=by_email), "auth.bind", target="user",
                detail={"user": by_email, "idp": login.idp_id, "identifier": ident})
    return by_email


def _record(tx, user_id, login, ident):
    """Note the identifier for this account; refuse when another account holds it (it is never moved)."""
    got = tx.val("INSERT INTO oap.user_identities (user_id, idp_id, name_id, email_at_idp) VALUES (:u, :i, :n, :e) "
                 "ON CONFLICT (idp_id, name_id) DO UPDATE SET email_at_idp = EXCLUDED.email_at_idp, last_seen_at = now() "
                 "WHERE oap.user_identities.user_id = EXCLUDED.user_id RETURNING user_id",
                 u=user_id, i=login.idp_id, n=ident, e=login.email)
    if got is None:
        raise Refused(REFUSED_HELD, "the identifier is held by another account", user_id, login.idp_id, ident,
                      _holder(tx, login.idp_id, ident))


def write_refusal(tx, refusal, request_id=None):
    """The refusal in the audit log, in its own transaction so it outlives the refused sign-in."""
    audit.write(tx, audit.Actor(kind="system", request_id=request_id), "auth.bind_refused", target="user",
                detail={"user": refusal.user_id, "idp": refusal.idp_id, "identifier": refusal.identifier,
                        "holder": refusal.holder, "why": refusal.why})


# ------------------------------------------------------------------------------------ preflight
def _computed(ident, email):
    """True when the identifier is plainly made from the address (the address itself, or its local part
    and domain joined, under the provider's own domain)."""
    i, e = (ident or "").lower(), (email or "").lower()
    if not i or "@" not in e:
        return False
    local, _, domain = e.partition("@")
    return i == e or i.split("@")[0] == local + "." + domain


def preflight(tx):
    """What the sign-ins recorded since the identifier's source was set say about it. Reads only."""
    s = since(tx)
    sign_ins = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'auth.signin' "
                      "AND (CAST(:since AS timestamptz) IS NULL OR at >= :since)", since=s)
    missing = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'auth.signin' "
                     "AND detail->>'identifier' = 'false' AND (CAST(:since AS timestamptz) IS NULL OR at >= :since)",
                     since=s)
    shared = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'auth.bind_refused' "
                    "AND detail->>'why' = 'the identifier is held by another account' "
                    "AND (CAST(:since AS timestamptz) IS NULL OR at >= :since)", since=s)
    rows = tx.all("SELECT i.user_id, i.idp_id, i.name_id, u.email, u.orgid FROM oap.user_identities i "
                  "JOIN oap.users u ON u.id = i.user_id "
                  "WHERE CAST(:since AS timestamptz) IS NULL OR i.last_seen_at >= :since", since=s)
    per = {}
    for r in rows:
        per.setdefault((r["user_id"], r["idp_id"]), []).append(r)
    unstable = sorted({rs[0]["email"] for rs in per.values() if len(rs) > 1})
    computed = sum(1 for r in rows if _computed(r["name_id"], r["email"]))
    follows = "unknown" if not rows else ("computed" if computed == len(rows) else
                                          "opaque" if computed == 0 else "mixed")
    differs_from_orgid = sorted(r["email"] for r in rows if r["orgid"] and r["orgid"].strip() != r["name_id"])
    seen = {r["user_id"] for r in rows}
    admins_unseen = [r["email"] for r in tx.all("SELECT id, email FROM oap.users WHERE is_sysadmin AND "
                                                "deleted_at IS NULL AND archived_at IS NULL ORDER BY email")
                     if r["id"] not in seen]
    answers = {
        "source": ("attribute " + attribute(tx)) if attribute(tx) else "NameID",
        "since": s.isoformat() if s else None,
        "sign_ins": sign_ins,
        "every_sign_in_carried_it": sign_ins > 0 and missing == 0,
        "sign_ins_without_it": missing,
        "same_value_each_time": bool(rows) and not unstable,
        "people_with_more_than_one_value": unstable,
        "different_people_different_values": shared == 0,
        "presented_by_another_account": shared,
        "follows_the_address": follows,
        "differs_from_the_account_orgid": differs_from_orgid,
        "people_seen": len(seen),
        "site_administrators_not_seen": admins_unseen,
    }
    answers["holds"] = bool(answers["every_sign_in_carried_it"] and answers["same_value_each_time"]
                            and answers["different_people_different_values"])
    return answers


def record_preflight(tx, by):
    _sysadmin(tx, by)
    answers = dict(preflight(tx), recorded_at=_now().isoformat(), recorded_by=by)
    _put(tx, PREFLIGHT, json.dumps(answers, sort_keys=True), by)
    audit.write(tx, audit.Actor(kind="user", user_id=by), "auth.binding", target="preflight",
                detail={"holds": answers["holds"], "follows_the_address": answers["follows_the_address"]})
    return answers


def recorded_preflight(tx):
    raw = _get(tx, PREFLIGHT)
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


# ---------------------------------------------------------------------------- administrator acts
def _now():
    return dt.datetime.now(dt.timezone.utc)


def _sysadmin(tx, user_id):
    if not tx.val("SELECT is_sysadmin FROM oap.users WHERE id = :u AND deleted_at IS NULL AND archived_at IS NULL",
                  u=user_id):
        raise BindingError("Only a site administrator can do that.")


def set_attribute(tx, name, by):
    """Name the assertion attribute that carries the identifier ('' for the NameID). Identifiers seen
    before count no longer, and a recorded preflight no longer applies. Refused while binding is on."""
    _sysadmin(tx, by)
    if is_on(tx):
        raise BindingError("Turn binding off before changing where the identifier is read from.")
    name = (name or "").strip()
    old = attribute(tx)
    _put(tx, ATTRIBUTE, name, by)
    _put(tx, SINCE, _now().isoformat(), by)
    tx.run("DELETE FROM oap.site_config WHERE name = :n", n=PREFLIGHT)
    audit.write(tx, audit.Actor(kind="user", user_id=by), "auth.binding", target="attribute", old=old or "NameID",
                new=name or "NameID")


def turn_on(tx, by):
    _sysadmin(tx, by)
    rec = recorded_preflight(tx)
    if rec is None:
        raise BindingError("Binding cannot be turned on without a recorded preflight.")
    s = since(tx)
    if rec.get("since") != (s.isoformat() if s else None) or not rec.get("holds"):
        raise BindingError("The recorded preflight does not hold for the identifier as it is read now. Record it again.")
    now = preflight(tx)
    if now["site_administrators_not_seen"]:
        raise BindingError("These site administrators have not been seen signing in with an identifier: %s."
                           % ", ".join(now["site_administrators_not_seen"]))
    _put(tx, ON, "1", by)
    audit.write(tx, audit.Actor(kind="user", user_id=by), "auth.binding", target="switch", old="0", new="1")


LOCK = 0x6F617066          # 'oapf': every change to which providers are enabled or which one is named takes this first
REFUSED_CHOICE = ("This site has two or more enabled identity providers, so one of them must be named for first sign-ins. "
                  "Name another enabled provider in the same request (first_sign_in 1 on it, or first_sign_in_to), "
                  "or name one first.")


def lock(tx):
    """One change at a time to the enabled providers and the named one, so two requests cannot each pass the rule and
    together break it. Held to the end of the transaction."""
    tx.val("SELECT pg_advisory_xact_lock(:k)", k=LOCK)


def enabled_ids(tx):
    return [r["id"] for r in tx.all("SELECT id FROM oap.idps WHERE enabled ORDER BY id")]


def _name(tx, idp_id, actor):
    """Store the named provider (None clears) and audit old and new with who did it, when it changes."""
    old = first_provider(tx)
    if old == idp_id:
        return
    _put(tx, FIRST, "" if idp_id is None else str(int(idp_id)), actor.user_id)
    audit.write(tx, actor, "auth.binding", target="first-provider", old=old, new=idp_id)


def settle(tx, actor, names=None):
    """The rule of #103 R94, checked after a change to the providers, in the same transaction. names: an enabled provider
    the same request names for first sign-ins. With one enabled provider, that one is named. With two or more, the
    named one must be enabled (a change that leaves it not is refused, unless names gives another enabled one). With
    none enabled, nothing is named. Raises BindingError (the transaction rolls back and nothing changes)."""
    ids = enabled_ids(tx)
    if names is not None:
        if names not in ids:
            raise BindingError("Identity provider %s is not enabled, so it cannot be named for first sign-ins." % names)
        _name(tx, names, actor)
    named = first_provider(tx)
    if not ids:
        _name(tx, None, actor)
    elif len(ids) == 1:
        _name(tx, ids[0], actor)
    elif named not in ids:
        raise BindingError(REFUSED_CHOICE)


def set_first_provider(tx, idp_id, by):
    """Name the provider through which an account never seen at any enabled provider signs in for the first time on a
    site with more than one enabled provider. It is always one enabled provider while any is enabled (#103 R94): it is
    changed to another, never cleared while a provider is enabled (None is allowed only when none is)."""
    _sysadmin(tx, by)
    lock(tx)
    if idp_id is not None and not tx.val("SELECT id FROM oap.idps WHERE id = :i", i=idp_id):
        raise BindingError("There is no identity provider %s." % idp_id)
    actor = audit.Actor(kind="user", user_id=by)
    if idp_id is None and enabled_ids(tx):
        raise BindingError("A provider is named for first sign-ins while any provider is enabled: name another one instead.")
    if idp_id is not None and idp_id not in enabled_ids(tx):
        raise BindingError("Identity provider %s is not enabled, so it cannot be named for first sign-ins." % idp_id)
    _name(tx, idp_id, actor)


def turn_off(tx, by):
    _sysadmin(tx, by)
    _put(tx, ON, "0", by)
    audit.write(tx, audit.Actor(kind="user", user_id=by), "auth.binding", target="switch", old="1", new="0")


def _end_sessions(tx, user_id):
    return tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE user_id = :u AND revoked_at IS NULL", u=user_id)


def clear(tx, user_id, by):
    """Clear an account's binding and end its sessions, so the same identifier, or a new one, may bind."""
    _sysadmin(tx, by)
    gone = [r["name_id"] for r in tx.all("DELETE FROM oap.user_identities WHERE user_id = :u RETURNING name_id",
                                         u=user_id)]
    _end_sessions(tx, user_id)
    audit.write(tx, audit.Actor(kind="user", user_id=by), "auth.bind_cleared", target="user",
                detail={"user": user_id, "identifiers": gone})
    return gone


def reject(tx, by, idp_id, identifier_=None, user_id=None):
    """Reject an identifier (or every identifier an account is bound to): it binds no account again,
    with binding on or off. Clears it from the account that held it and ends that account's sessions."""
    _sysadmin(tx, by)
    if identifier_:
        idents = [identifier_]
    elif user_id is not None:
        idents = bound(tx, user_id, idp_id)
        if not idents:
            raise BindingError("That account is not bound to an identifier, so there is nothing to reject.")
    else:
        raise BindingError("Name the identifier or the account.")
    tx.run("INSERT INTO oap.site_config (name, value, updated_by) VALUES (:n, '[]', :u) ON CONFLICT (name) DO NOTHING",
           n=REJECTED, u=by)
    current = _rejected(tx, lock=True)     # two rejections at once must not lose one
    for ident in idents:
        holder = _holder(tx, idp_id, ident)
        if not any(r.get("idp") == idp_id and r.get("identifier") == ident for r in current):
            current.append({"idp": idp_id, "identifier": ident, "user": holder, "by": by, "at": _now().isoformat()})
        if holder is not None:
            tx.run("DELETE FROM oap.user_identities WHERE idp_id = :i AND name_id = :n", i=idp_id, n=ident)
            _end_sessions(tx, holder)
        audit.write(tx, audit.Actor(kind="user", user_id=by), "auth.identifier_rejected", target="user",
                    detail={"user": holder, "idp": idp_id, "identifier": ident})
    _put(tx, REJECTED, json.dumps(current, sort_keys=True), by)
    return idents


def status(tx):
    return {"on": is_on(tx), "source": ("attribute " + attribute(tx)) if attribute(tx) else "NameID",
            "since": (since(tx).isoformat() if since(tx) else None), "preflight": recorded_preflight(tx),
            "rejected": _rejected(tx), "first_provider": first_provider(tx)}
