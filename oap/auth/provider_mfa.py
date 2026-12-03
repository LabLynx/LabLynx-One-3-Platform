# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""`oap provider-mfa-values`: adding a sign-in provider's multi-factor values after setup (#103 R95 (6), R114 (1)).

One server command adds a checked entry beside the setup record (oap.provider_mfa_entries; people/setup_record.py reads
it). The entry names the provider's exact identifier, each value that proves multi-factor and what it means, and the
provider's own written confirmation. No route, application or Host adds or changes one: this module is called only by
the command (cli.py), and no route imports it.

THE GRANT. The command needs an approved access grant in force (R114) that names the command and every one of those
details. The grant is requested and approved as every grant is (auth/grants.py, R114 (8)); its access is

    {"scope": {"site": true}, "routes": [],
     "details": {"command": "oap provider-mfa-values",
                 "provider": "<the exact identifier>",
                 "values": [{"value": "<AuthnContextClassRef>", "meaning": "<what the provider says it means>"}],
                 "confirmation": "<the provider's own written confirmation, or where it is kept>",
                 "customer_confirmation": "<the customer's confirmation from its named contact (R93 (2))>",
                 "provider_entry": <the provider entry's number, oap.idps.id; needed while the write lock is on>}}

The approver, who can't be the requester (grants.py) or the operator (here), compares those details with the customer's
own confirmation before approving. The grant gives no key and no route: it names no routes, so `oap mint-key --grant`
makes none for it.

THE USE. The command refuses, and adds nothing, when: there is no setup record; the grant isn't approved and in force;
it doesn't name this command; the operator is the approver; the provider, a value, a meaning or the confirmation differs
from the grant in any way; a value is one that never means multi-factor (setup_record.NOT_MFA); the provider entry was
last added or changed with a grant's key (the command is never part of the recovery process, R115 (3a)); or, while the
write lock is on, the grant names no provider entry, names another one, or the audit log doesn't show that a signed-in
site administrator made that entry's latest change. Otherwise, in one transaction, it adds the entry and its audit
entries; if the entry can't be saved, nothing is added. A refusal is audited too, in its own transaction.

Entries are only added (a trigger refuses any change or removal). A later entry for the same provider replaces the
earlier one when the values are read. The command changes nothing else in the setup record, adds no exception and turns
on no provider. It isn't a route, so it works with read_only or the write lock on.
"""
from ..audit import writer as audit
from ..db import jsonb
from . import grants as G

COMMAND = "oap provider-mfa-values"
DETAIL_KEYS = ("command", "provider", "values", "confirmation", "customer_confirmation", "provider_entry")
SYSTEM = audit.Actor(kind="system")


class Refused(Exception):
    """The command refused: its words are shown to the operator, and nothing was added."""


def write_lock_on(pool, settings):
    """Whether the installation write lock (#103 R115) is on right now: the real lock state, read the way the routes
    read it (oap.writelock). An unknown state is locked, never open."""
    from .. import writelock
    return writelock.is_locked(pool, settings)


# --------------------------------------------------------------------------------------------- the grant's details
def _text(v, name, limit):
    if not isinstance(v, str) or not v.strip() or len(v) > limit:
        raise ValueError("%s: text of at most %d characters" % (name, limit))
    return v


def clean_values(values):
    """[{value, meaning}] checked: at least one, each value given once, none that never means multi-factor."""
    from ..people.setup_record import NOT_MFA
    if not isinstance(values, list) or not values or len(values) > 20:
        raise ValueError("values: a list of 1 to 20 {value, meaning}")
    out, seen = [], set()
    for v in values:
        if not isinstance(v, dict) or set(v) != {"value", "meaning"}:
            raise ValueError("values: each is {value, meaning} and nothing else")
        value = _text(v["value"], "values.value", 1024)
        meaning = _text(v["meaning"], "values.meaning", 1000)
        if value in seen:
            raise ValueError("values: %s is given twice" % value)
        if value in NOT_MFA:
            raise ValueError("values: %s never means a multi-factor sign-in (#103 R95 (1))" % value)
        seen.add(value)
        out.append({"value": value, "meaning": meaning})
    return out


def check_details(details, routes, account):
    """A grant for this command, checked when it is requested (R114 (1)): it names the command and every detail of
    R95 (6), and nothing else; it gives no route and no key. Returns the details as stored; raises ValueError."""
    extra = set(details) - set(DETAIL_KEYS)
    if extra:
        raise ValueError("details: %s isn't a detail of %s" % (", ".join(sorted(extra)), COMMAND))
    if routes or account is not None:
        raise ValueError("a grant for %s gives no route and no key: access.routes is empty and names no account"
                         % COMMAND)
    out = {"command": COMMAND,
           "provider": _text(details.get("provider"), "details.provider", 1024),
           "values": clean_values(details.get("values")),
           "confirmation": _text(details.get("confirmation"), "details.confirmation", 4000),
           "customer_confirmation": _text(details.get("customer_confirmation"), "details.customer_confirmation", 2000)}
    entry = details.get("provider_entry")
    if entry is not None:
        if not isinstance(entry, int) or isinstance(entry, bool) or entry <= 0:
            raise ValueError("details.provider_entry: the number of a sign-in provider entry")
        out["provider_entry"] = entry
    return out


def _pairs(values):
    return sorted((v.get("value"), v.get("meaning")) for v in values if isinstance(v, dict))


# --------------------------------------------------------------------------------------------- the provider entry
def latest_change(tx, idp_id):
    """The audit log's latest row that names this provider entry, or None."""
    return tx.one("SELECT id, at, actor_kind, actor_user_id, api_key_id, category FROM oap.audit_events "
                  "WHERE category IN ('config.update', 'idp.check') AND detail->>'idp_id' = :i "
                  "ORDER BY id DESC LIMIT 1", i=str(idp_id))


def _check_entry(tx, details, provider, lock_on):
    """The provider entry rules of R95 (6) and R115 (3a). Returns the entry's number, or None when there is none."""
    named = details.get("provider_entry")
    if lock_on and named is None:
        raise Refused("While the write lock is on, the grant must name the provider entry it's for (provider_entry).")
    if named is not None:
        row = tx.one("SELECT id, entityid, modified_at FROM oap.idps WHERE id = :i", i=named)
        if row is None:
            raise Refused("The grant names provider entry %d, and there is none." % named)
        if row["entityid"] != provider:
            raise Refused("The grant names provider entry %d, which is for another provider." % named)
    else:
        row = tx.one("SELECT id, entityid, modified_at FROM oap.idps WHERE entityid = :e", e=provider)
    if row is None:
        return None
    last = latest_change(tx, row["id"])
    if last is not None and last["api_key_id"] is not None and \
            tx.val("SELECT 1 FROM oap.access_grants WHERE api_key_id = :k", k=last["api_key_id"]):
        raise Refused("Provider entry %d was last added or changed with a grant's key: this command is never part of "
                      "the recovery process (#103 R95 (6), R115 (3a))." % row["id"])
    if lock_on:
        by_admin = (last is not None and last["actor_kind"] == "user" and last["api_key_id"] is None
                    and last["actor_user_id"] is not None
                    and tx.val("SELECT is_sysadmin FROM oap.users WHERE id = :u", u=last["actor_user_id"]))
        if not by_admin or row["modified_at"] > last["at"]:
            raise Refused("The audit log doesn't show that a signed-in site administrator made provider entry %d's "
                          "latest change, so this command can't be used for it while the write lock is on."
                          % row["id"])
    return row["id"]


# ------------------------------------------------------------------------------------------------------ the command
def add(tx, record, grant_id, operator, provider, values, confirmation, locked):
    """Add the checked entry under grant_id, in the caller's transaction. Returns the entry as the operator may see it.
    `locked` is whether the write lock is on (write_lock_on). Raises Refused; the caller rolls back, so nothing is added."""
    if record is None:
        raise Refused("This installation has no setup record, so no multi-factor values can be added beside it.")
    operator = str(operator or "").strip()
    if not operator:
        raise Refused("Name the operator running this command (--operator).")
    try:
        G._grant_number(grant_id)
    except Exception:  # noqa: BLE001 - errors.OAPError; the words are the same either way
        raise Refused("No access grant has that number.")
    g = tx.one("SELECT * FROM oap.access_grants WHERE id = :g FOR UPDATE", g=grant_id)
    if g is None:
        raise Refused("No access grant has that number.")
    now = tx.val("SELECT clock_timestamp()")
    if not G.in_force(g, now):
        raise Refused("Grant %d isn't approved and in force." % grant_id)
    details = (g["access"] or {}).get("details") or {}
    if details.get("command") != COMMAND:
        raise Refused("Grant %d doesn't name this command." % grant_id)
    approval = g["approval"] or {}
    if G._norm(operator) in {G._norm(g["approved_by"]), G._norm(approval.get("approver")),
                             G._norm(approval.get("approver_email"))} - {""}:
        raise Refused("The operator can't be the person who approved the grant.")
    try:
        values = clean_values(values)
    except ValueError as ex:
        raise Refused("Incorrect value for %s" % ex)
    differs = [name for name, ok in (("provider", provider == details.get("provider")),
                                     ("values", _pairs(values) == _pairs(details.get("values") or [])),
                                     ("confirmation", confirmation == details.get("confirmation"))) if not ok]
    if differs:
        raise Refused("The %s differ%s from grant %d: nothing was added." % (
            " and ".join(differs), "s" if len(differs) == 1 else "", grant_id))
    entry_idp = _check_entry(tx, details, provider, locked)
    eid = tx.val("INSERT INTO oap.provider_mfa_entries (provider, mfa_values, confirmation, customer_confirmation, "
                 "provider_entry, grant_id, operator, approved_by, requested_by) VALUES (:p, CAST(:v AS jsonb), :c, "
                 ":cc, :pe, :g, :op, :ab, :rb) RETURNING id",
                 p=provider, v=jsonb(values), c=confirmation, cc=details["customer_confirmation"], pe=entry_idp,
                 g=grant_id, op=operator, ab=g["approved_by"], rb=g["requested_by"])
    replaced = tx.val("SELECT max(id) FROM oap.provider_mfa_entries WHERE provider = :p AND id < :i", p=provider, i=eid)
    shown = {"entry": eid, "provider": provider, "values": values, "provider_entry": entry_idp, "grant": grant_id,
             "replaces_entry": replaced}
    audit.write(tx, SYSTEM, "provider_mfa.entry", target="provider_mfa_entry", new=eid,
                detail=dict(shown, operator=operator, approved_by=g["approved_by"], requested_by=g["requested_by"]))
    audit.write(tx, SYSTEM, "access_grant.use", target="access_grant", new=grant_id,
                detail={"grant": grant_id, "route": COMMAND, "entry": eid, "operator": operator})
    return shown


def run(pool, record, grant_id, operator, provider, values, confirmation, settings):
    """The command: add the entry in one transaction; a refusal adds nothing, and is audited in its own transaction.
    Returns the entry shown to the operator; raises Refused."""
    locked = write_lock_on(pool, settings)
    try:
        with pool.tx() as tx:
            return add(tx, record, grant_id, operator, provider, values, confirmation, locked)
    except Refused as ex:
        with pool.tx() as tx:
            known = _fits(grant_id) and bool(tx.val("SELECT 1 FROM oap.access_grants WHERE id = :g", g=grant_id))
            audit.write(tx, SYSTEM, "access_grant.refused", target="access_grant", new=grant_id if known else None,
                        detail={"grant": grant_id if known else None, "route": COMMAND, "refused": True, "why": str(ex)[:500],
                                "operator": str(operator or "")[:200], "provider": str(provider or "")[:1024]})
        raise


def _fits(grant_id):
    from .principal import fits_a_table
    return isinstance(grant_id, int) and not isinstance(grant_id, bool) and fits_a_table(grant_id)
