# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Switching the site's sign-in provider (plan line T2 of #152, R2 and R12), run only at go-live.

WHAT IT DOES, in one transaction (a failure leaves the site as it was):
  1. Records the BEFORE state: counts of accounts, teams and memberships, the list of account emails, every
     identifier of every provider (oap.user_identities), which providers are enabled and the first-provider setting.
     The record is kept in the site setting provider_switch_record, so a roll back needs nothing else.
  2. Enables the new provider, disables the others (a disabled provider vouches for nobody, so no account is refused as
     "bound at another provider"), and names the new provider for first sign-ins.
  3. Rebinds by VERIFIED EMAIL. The caller hands in the new provider's verified emails (with the stable identifier where
     the provider's export has one). An account whose email is in the list gets that identifier at the new provider, or,
     with no identifier, binds at its first sign-in by the same email. An account whose email is NOT in the list is only
     reported (never merged with another, never given someone else's identifier); a verified email with no account is
     reported too, and no account is made for it.
  4. Counts again and refuses (rolls back) unless accounts, teams and memberships are exactly as before.

The old provider's identifiers are never deleted or changed, so roll back (rollback) puts every provider's identifiers,
the enabled flags and the first-provider setting back exactly, and refuses if it cannot prove that.
Nothing here changes the database's structure; it is run by a site administrator through `oap provider-switch`.
"""
import json

from ..audit import writer as audit
from . import binding as B

RECORD = "provider_switch_record"


class SwitchError(Exception):
    """A switch or roll back that cannot be done, and why."""


def _counts(tx):
    return {"accounts": tx.val("SELECT count(*) FROM oap.users"), "teams": tx.val("SELECT count(*) FROM oap.teams"),
            "memberships": tx.val("SELECT count(*) FROM oap.memberships")}


def _identities(tx):
    return [[r["user_id"], r["idp_id"], r["name_id"], str(r["email_at_idp"]), str(r["first_seen_at"]),
             str(r["last_seen_at"])]
            for r in tx.all("SELECT user_id, idp_id, name_id, email_at_idp, first_seen_at, last_seen_at "
                            "FROM oap.user_identities ORDER BY idp_id, name_id")]


def snapshot(tx):
    """Everything a roll back needs, and the before-counts and email list a go-live report shows."""
    return {"counts": _counts(tx),
            "emails": sorted(str(r["email"]) for r in tx.all("SELECT email FROM oap.users")),
            "identities": _identities(tx),
            "providers": {str(r["id"]): bool(r["enabled"]) for r in tx.all("SELECT id, enabled FROM oap.idps ORDER BY id")},
            "first_provider": B.first_provider(tx),
            "first_provider_setting": B._get(tx, B.FIRST)}   # the stored text, None when there is no setting at all


def recorded(tx):
    raw = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=RECORD)
    return json.loads(raw) if raw else None


def plan(tx, new_idp, verified):
    """Who would bind and who would be reported. `verified` maps an email to its identifier at the new provider (or
    None). Matching ignores case. Changes nothing."""
    ver = {str(k).strip().lower(): (v.strip() if isinstance(v, str) and v.strip() else None) for k, v in verified.items()}
    matched, unmatched, conflicts, seen = [], [], [], set()
    for r in tx.all("SELECT id, email FROM oap.users WHERE deleted_at IS NULL AND archived_at IS NULL ORDER BY id"):
        email = str(r["email"]).lower()
        if email not in ver:
            unmatched.append({"user": r["id"], "email": str(r["email"])})
            continue
        seen.add(email)
        ident = ver[email]
        holder = B._holder(tx, new_idp, ident) if ident else None
        if holder is not None and holder != r["id"]:
            conflicts.append({"user": r["id"], "email": str(r["email"]), "identifier": ident, "held_by": holder})
        else:
            matched.append({"user": r["id"], "email": str(r["email"]), "identifier": ident})
    return {"matched": matched, "unmatched": unmatched, "conflicts": conflicts,
            "verified_without_account": sorted(e for e in ver if e not in seen)}


def refusals(tx, new_idp, user_ids):
    """The accounts the binding rules would refuse at the new provider now (bound at another ENABLED provider, or a
    first sign-in at a provider not named for it). Zero after a good switch."""
    out = []
    for u in user_ids:
        if B.bound_elsewhere(tx, u, new_idp):
            out.append({"user": u, "why": "bound at another enabled provider"})
        elif B._first_sign_in_refused(tx, u, new_idp):
            out.append({"user": u, "why": "first sign-in at a provider not named for it"})
    return out


def switch(tx, new_idp, verified, by):
    B._sysadmin(tx, by)
    if recorded(tx) is not None:
        raise SwitchError("A switch is already recorded. Roll it back first (oap provider-switch rollback).")
    if not tx.val("SELECT id FROM oap.idps WHERE id = :i", i=new_idp):
        raise SwitchError("There is no identity provider %s." % new_idp)
    before = snapshot(tx)
    found = plan(tx, new_idp, verified)
    rec = dict(before, new_idp=new_idp, at=B._now().isoformat(), by=by)
    tx.run("UPDATE oap.idps SET enabled = (id = :i), modified_at = now()", i=new_idp)
    B._put(tx, RECORD, json.dumps(rec, sort_keys=True), by)
    B.set_first_provider(tx, new_idp, by)
    bound = []
    for m in found["matched"]:
        if m["identifier"]:
            got = tx.val("INSERT INTO oap.user_identities (user_id, idp_id, name_id, email_at_idp) "
                         "VALUES (:u, :i, :n, :e) ON CONFLICT (idp_id, name_id) DO NOTHING RETURNING user_id",
                         u=m["user"], i=new_idp, n=m["identifier"], e=m["email"])
            if got is not None:
                bound.append(m["user"])
    after = snapshot(tx)
    if after["counts"] != before["counts"] or after["emails"] != before["emails"]:
        raise SwitchError("The counts after the switch differ from before (%s, then %s): nothing was changed."
                          % (before["counts"], after["counts"]))
    old = [i for i in after["identities"] if i[1] != new_idp]
    if old != [i for i in before["identities"] if i[1] != new_idp]:
        raise SwitchError("The old provider's identifiers changed: nothing was changed.")
    refused = refusals(tx, new_idp, [m["user"] for m in found["matched"]])
    if refused:
        raise SwitchError("The binding rules would refuse %d account(s): nothing was changed." % len(refused))
    audit.write(tx, audit.Actor(kind="user", user_id=by), "auth.provider_switch", target="idp", new=new_idp,
                detail={"counts": after["counts"], "bound": len(bound), "unmatched": len(found["unmatched"])})
    return {"before": {k: before[k] for k in ("counts", "emails")}, "after": {k: after[k] for k in ("counts", "emails")},
            "bound_now": bound, "binds_at_first_sign_in": [m["user"] for m in found["matched"] if m["user"] not in bound],
            "binding_refusals": refused, "unmatched_reported": found["unmatched"], "conflicts": found["conflicts"],
            "verified_without_account": found["verified_without_account"]}


def rollback(tx, by):
    B._sysadmin(tx, by)
    rec = recorded(tx)
    if rec is None:
        raise SwitchError("No switch is recorded, so there is nothing to roll back.")
    then = rec["identities"]
    keep = {(i[1], i[2]) for i in then}
    for r in tx.all("SELECT idp_id, name_id FROM oap.user_identities"):
        if (r["idp_id"], r["name_id"]) not in keep:       # bound after the record was made: the switch's own
            tx.run("DELETE FROM oap.user_identities WHERE idp_id = :i AND name_id = :n", i=r["idp_id"], n=r["name_id"])
    for i in then:                                         # a row that went missing or changed is put back as it was
        tx.run("INSERT INTO oap.user_identities (user_id, idp_id, name_id, email_at_idp, first_seen_at, last_seen_at) "
               "VALUES (:u, :i, :n, :e, CAST(:f AS timestamptz), CAST(:l AS timestamptz)) "
               "ON CONFLICT (idp_id, name_id) DO UPDATE SET user_id = EXCLUDED.user_id, "
               "email_at_idp = EXCLUDED.email_at_idp, first_seen_at = EXCLUDED.first_seen_at, "
               "last_seen_at = EXCLUDED.last_seen_at", u=i[0], i=i[1], n=i[2], e=i[3], f=i[4], l=i[5])
    for pid, on in rec["providers"].items():
        tx.run("UPDATE oap.idps SET enabled = :e, modified_at = now() WHERE id = :i", e=on, i=int(pid))
    first = rec["first_provider"]
    raw = rec.get("first_provider_setting", "" if first is None else str(int(first)))
    if raw is None:                                        # there was no setting: none is left behind
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=B.FIRST)
    else:
        B._put(tx, B.FIRST, raw, by)
    if _identities(tx) != then:
        raise SwitchError("The identifiers could not be restored exactly: nothing was changed.")
    now = snapshot(tx)
    if any(now["providers"].get(k) != bool(v) for k, v in rec["providers"].items()) or now["first_provider_setting"] != raw:
        raise SwitchError("The providers or the first-provider setting could not be restored exactly: nothing was changed.")
    tx.run("DELETE FROM oap.site_config WHERE name = :n", n=RECORD)
    audit.write(tx, audit.Actor(kind="user", user_id=by), "auth.provider_switch_rollback", target="idp",
                old=rec["new_idp"], detail={"identities": len(then)})
    return {"restored_identities": len(then), "providers": rec["providers"], "first_provider": first}


def read_verified(path):
    """The new provider's verified emails from a file: JSON {email: identifier-or-null}, or lines `email[,identifier]`."""
    text = open(path, encoding="utf-8").read()
    if text.lstrip().startswith("{"):
        return json.loads(text)
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            email, _, ident = line.partition(",")
            out[email.strip()] = ident.strip() or None
    return out
