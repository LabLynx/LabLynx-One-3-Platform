# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The outside addresses an administrator of the installation approved, kept as rows.

Nothing here opens an address. LabLynx OAP Host reads these rows on the wanted row it already reads (approved_addresses),
checks each against the package it sealed itself, and writes the relay's list. So a row a stolen administrator key adds
opens nothing the sealed package did not ask for.

  A NAMED ADDRESS is one the wanted package's manifest names under outside. Approving a package for the first time (or the
  first time since the application was removed) opens
  the named addresses its approval screen showed: the rows are made with that approval. An address an update adds
  opens only with an approval of its own, here.
  AN INSTALLATION'S OWN ADDRESS is approved under a purpose the manifest declares (outside_purposes). It may be on a
  private network, because an instrument is, but never this machine or a link-local address.
  NEVER THIS SERVER. On either kind of row, an address that is this server's own name, or leads to an address this server
  holds or its own name leads to, is refused when it is approved (own_address.py), as the Host's relay refuses it at use.
  A CALLER is the application's own service ('') or one unit by name (units.py), which the application has asked for and
  not removed. A row is for one caller, and a unit's row is allowed only when the entry's for names the unit's kind
  (may_be_approved_for). Removing a unit withdraws its rows (removed_for_caller).
  AN APPROVAL ON RECORD (approve: true) is what an installation marked validated asks for; the Host leaves out a row
  without one there.

Every change writes the audit category application.outside_address, detail {app, address, purpose, change}, change approved
or withdrawn, or "left out" for a named address a first approval did not open because it leads to this server. Only a site administrator reaches these, and an application's key reaches none of them (limits.py opens no
route to it), so an application cannot read or change its own list.
"""
from .. import errors, timefmt
from ..audit import writer as audit
from . import manifest as M, own_address

CATEGORY = "application.outside_address"
APPLICATION = ""        # the caller that is the application's own service


def _by(tx, user_id):
    r = tx.one("SELECT firstname, lastname, email FROM oap.users WHERE id = :u", u=user_id)
    return (("%s %s" % (r["firstname"], r["lastname"])).strip() or str(r["email"])) if r else None


def _wanted_manifest(tx, app):
    row = tx.one("SELECT p.manifest FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id WHERE w.app = :a", a=app)
    return row["manifest"] if row else None


def _shape(tx, r, manifest):
    entry = M.outside_entry(manifest or {}, r["address"], r["purpose"]) if manifest else None
    approval = {"by": _by(tx, r["approved_by"]), "at": timefmt.out(r["approved_at"])} if r["approved_by"] is not None else None
    return {"app": r["app"], "unit": r["caller"] or None, "address": r["address"], "purpose": r["purpose"],
            "reason": entry["reason"] if entry else None, "approval": approval,
            "made_by": _by(tx, r["made_by"]), "made_at": timefmt.out(r["made_at"])}


def list_all(tx):
    manifests = {}
    out = []
    for r in tx.all("SELECT * FROM oap.outside_addresses ORDER BY app, caller, address"):
        if r["app"] not in manifests:
            manifests[r["app"]] = _wanted_manifest(tx, r["app"])
        out.append(_shape(tx, r, manifests[r["app"]]))
    return out


def for_app(tx, app):
    """The rows the Host reads on the application's wanted row: what the record says is approved, which the Host judges."""
    return [{"address": r["address"], "purpose": r["purpose"], "unit": r["caller"] or None,
             "approval": {"by": _by(tx, r["approved_by"]), "at": timefmt.out(r["approved_at"])} if r["approved_by"] is not None else None}
            for r in tx.all("SELECT * FROM oap.outside_addresses WHERE app = :a ORDER BY caller, address", a=app)]


def _note(tx, actor, app, address, purpose, change, caller, **more):
    detail = dict({"app": app, "address": address, "purpose": purpose, "change": change}, **more)
    if caller:
        detail["unit"] = caller
    audit.write(tx, actor, CATEGORY, target="application", new=app, detail=detail)


def _caller(tx, app, body, withdrawing=False):
    """(caller, its kind): the application's own service ('', None), unless the request names a unit. A unit is named only
    when the application has asked for it and has not removed it, so a row is never kept for a caller that does not exist.
    A withdrawal may name a unit that is gone."""
    unit = body.get("unit")
    if unit in (None, ""):
        return APPLICATION, None
    if not isinstance(unit, str) or not M.NAME.match(unit):
        raise errors.bad("Incorrect value for unit: a unit's name")
    row = tx.one("SELECT kind, state FROM oap.units WHERE app = :a AND name = :n", a=app, n=unit)
    if row is None or (row["state"] == "removed" and not withdrawing):
        raise M.refuse("%s is not a unit of %s: an address is approved for a unit the application has asked for." % (unit, app))
    return unit, row["kind"]


def approve(tx, actor, p, app, body, base_url=None):
    """An administrator approves one address for one caller. 422 when the wanted package's manifest neither names that address
    nor declares that purpose, the address may not be approved under it, or it leads to this server itself (own_address.py;
    base_url is the Platform's own address, OAP_BASE_URL)."""
    body = body if isinstance(body, dict) else {}
    address, purpose = body.get("address"), body.get("purpose")
    if not isinstance(address, str) or not address:
        raise errors.bad("Incorrect value for address: a host and a port, such as api.example.com:443")
    if purpose is not None and not (isinstance(purpose, str) and M.NAME.match(purpose)):
        raise errors.bad("Incorrect value for purpose: a purpose's name")
    if "approve" in body and not isinstance(body["approve"], bool):
        raise errors.bad("Incorrect value for approve: true or false")
    caller, kind = _caller(tx, app, body)
    manifest = _wanted_manifest(tx, app)
    if manifest is None:
        raise errors.not_found("%s is not on the record, so no address can be approved for it." % app)
    entry = M.outside_entry(manifest, address, purpose)
    if entry is None and purpose is None:
        raise M.refuse("The package for %s does not name %s, so it cannot be approved. An address the package does not name is approved "
                       "only under a purpose it declares." % (app, address))
    if entry is None:
        raise M.refuse("The package for %s declares no purpose %s, so no address can be approved for it." % (app, purpose))
    if purpose is not None and not M.installation_address_ok(address):
        raise M.refuse("%s cannot be approved: an address is a host and a port, and never this machine, a link-local address or a "
                       "multicast one." % address)
    here = own_address.why_here(address, base_url)
    if here:
        raise M.refuse("%s cannot be approved: %s. An outside address never leads to this server itself, so it would never "
                       "open; approve the outside system's own address instead." % (address, here))
    if not M.may_be_approved_for(entry, kind):
        raise M.refuse("That entry of the package may not be approved for the %s unit %s: its for names %s." % (
            kind, caller, ", ".join(entry.get("for") or []) or "no unit kind"))
    on_record = body.get("approve") is True
    tx.run("SELECT pg_advisory_xact_lock(7031003, hashtext(:a))", a=app)
    have = tx.one("SELECT * FROM oap.outside_addresses WHERE app = :a AND caller = :c AND address = :d", a=app, c=caller, d=address)
    if have is not None and have["purpose"] == purpose and (have["approved_by"] is not None or not on_record):
        return _shape(tx, have, manifest)       # already so: nothing changes, and nothing is written
    if have is None:
        tx.run("INSERT INTO oap.outside_addresses (app, caller, address, purpose, made_by, approved_by, approved_at) "
               "VALUES (:a, :c, :d, :pu, :u, :ab, CASE WHEN :yes THEN now() END)",
               a=app, c=caller, d=address, pu=purpose, u=p.user_id, ab=p.user_id if on_record else None, yes=on_record)
    else:
        keep = have["approved_by"] is not None and have["purpose"] == purpose
        tx.run("UPDATE oap.outside_addresses SET purpose = :pu, made_by = :u, made_at = now(), "
               "approved_by = CASE WHEN :keep THEN approved_by WHEN :yes THEN :u END, "
               "approved_at = CASE WHEN :keep THEN approved_at WHEN :yes THEN now() END "
               "WHERE app = :a AND caller = :c AND address = :d", pu=purpose, u=p.user_id, keep=keep, yes=on_record, a=app, c=caller, d=address)
    _note(tx, actor, app, address, purpose, "approved", caller, on_record=on_record)
    return _shape(tx, tx.one("SELECT * FROM oap.outside_addresses WHERE app = :a AND caller = :c AND address = :d", a=app, c=caller, d=address),
                  manifest)


def withdraw(tx, actor, p, app, body):
    body = body if isinstance(body, dict) else {}
    address = body.get("address")
    if not isinstance(address, str) or not address:
        raise errors.bad("Incorrect value for address: a host and a port, such as api.example.com:443")
    caller, _kind = _caller(tx, app, body, withdrawing=True)
    tx.run("SELECT pg_advisory_xact_lock(7031003, hashtext(:a))", a=app)
    gone = tx.one("DELETE FROM oap.outside_addresses WHERE app = :a AND caller = :c AND address = :d RETURNING *", a=app, c=caller, d=address)
    if gone is None:
        raise errors.not_found("%s is not approved for %s." % (address, app))
    _note(tx, actor, app, address, gone["purpose"], "withdrawn", caller)
    return {"app": app, "unit": caller or None, "address": address, "purpose": gone["purpose"], "withdrawn": True}


def opened_by_first_approval(tx, actor, p, pkg, base_url=None):
    """Approving an application's package for the first time (or the first time since it was last removed) approves the named addresses its approval screen showed.
    A later approval, of an update that adds an address or of the same package again, opens nothing: each such address is
    approved on its own. The rows carry the package's approval, which is an approval on record.

    An address that leads to this server itself (own_address.py, as approve() asks it; base_url is OAP_BASE_URL) is left
    out, because it would never open: no row is made, the audit log says why (change "left out"), and the answer lists it,
    [{address, why}], so the approval screen can say so. The relay still refuses it at use."""
    m = pkg["manifest"]
    if pkg["kind"] != "application" or M.outside_problems(m) or not m.get("outside"):
        return []
    # An application removed from the server and installed again is a first install: only an approval
    # made after its last successful removal counts as earlier.
    earlier = tx.val("SELECT count(*) FROM oap.package_approvals a JOIN oap.packages k ON k.id = a.package_id WHERE k.name = :n "
                     "AND a.approved_at > COALESCE((SELECT max(r.reported_at) FROM oap.host_reports r WHERE r.app = :n "
                     "AND r.unit = '' AND r.action = 'remove' AND r.result = 'ok'), '-infinity'::timestamptz)",
                     n=pkg["name"])
    if earlier:
        return []
    left_out = []
    for e in m["outside"]:
        here = own_address.why_here(e["address"], base_url)
        if here:
            left_out.append({"address": e["address"], "why": here})
            _note(tx, actor, pkg["name"], e["address"], None, "left out", APPLICATION, because=here,
                  by_package_approval=pkg["id"])
            continue
        made = tx.run("INSERT INTO oap.outside_addresses (app, caller, address, purpose, made_by, approved_by, approved_at) "
                      "VALUES (:a, '', :d, NULL, :u, :u, now()) ON CONFLICT DO NOTHING", a=pkg["name"], d=e["address"], u=p.user_id)
        if made:
            _note(tx, actor, pkg["name"], e["address"], None, "approved", APPLICATION, on_record=True, by_package_approval=pkg["id"])
    return left_out


def removed_for_caller(tx, actor, app, caller):
    """A unit removed takes its addresses with it, so asking for it again opens none by itself."""
    for r in tx.all("DELETE FROM oap.outside_addresses WHERE app = :a AND caller = :c RETURNING *", a=app, c=caller):
        _note(tx, actor, app, r["address"], r["purpose"], "withdrawn", caller, because="the unit was removed")


def removed(tx, actor, app):
    """An application removed from the server takes its addresses with it, so installing it again opens none by itself."""
    for r in tx.all("DELETE FROM oap.outside_addresses WHERE app = :a RETURNING *", a=app):
        _note(tx, actor, app, r["address"], r["purpose"], "withdrawn", r["caller"], because="removed")
