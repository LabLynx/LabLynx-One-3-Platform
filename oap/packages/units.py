# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Units: services an application asks LabLynx OAP Host to start and stop, one per team or per group of
teams a site administrator approved sharing one. Nothing here starts anything. These are rows on the record, which the
Host reads on the wanted row it already reads, checks against the package it sealed itself, and acts on (Charter 12.10).

  A KIND is declared by the package's manifest (units) and approved with it (manifest.units_asks). An update that adds a
  kind or raises a kind's limits asks for words nobody approved, so PUT /wanted stops it for a new approval.
  A CEILING is the most units of one kind an application may have. The first approval of a package that declares a kind
  approves the ceiling the manifest suggests, or the one the approval names (ceilings: {kind: n}); a site administrator
  changes it later (PUT /unit-ceilings/{app}). Every ceiling of the installation, times its kind's memory per unit, stays
  within units_memory_mb, so a ceiling past that total is refused. A change with approve: true is an approval on record,
  which an installation marked validated asks for: there the Host holds a unit to the last ceiling approved on record.
  A UNIT is asked for by the application's own key alone (GET, PUT, DELETE /api/v2/oap/units...), for its own units alone.
  The platform refuses a kind the approved package does not declare, a team that does not exist, more than one team
  without a sharing approval of exactly those teams, and a new unit past its kind's ceiling, each in words. These routes
  change no version, kind, ceiling or address.
  A UNIT'S KEY is its own, one per team, bound to that team (api_keys.team_id), with the application's approved
  permissions: never site-wide, act-for only in its own team and only where the kind declares it, and a job's reach only
  where the kind declares jobs (limits.py holds each on every call). It reaches the Host sealed on the wanted row, as the
  application's key does, and is cleared by the Host's report that names its sealing.
  REMOVING A UNIT stops it, revokes its keys and takes it off the relay's list; its folder stays on the server, and the
  Host reports it as left behind. Asking for it again by name brings it back on the same folder.

Every change writes the audit log: application.unit (start, stop, teams, removed), application.unit_ceiling and
application.unit_sharing.
"""
import hashlib
import json

from .. import errors, timefmt
from ..audit import writer as audit
from ..auth import apikeys
from . import manifest as M
from . import outside

CATEGORY_UNIT = "application.unit"
CATEGORY_CEILING = "application.unit_ceiling"
CATEGORY_SHARING = "application.unit_sharing"
STATES = ("running", "stopped")
MOST_UNIT_NAME = 32
MOST_TEAMS = 100
LOCK = 7031004


def _by(tx, user_id):
    r = tx.one("SELECT firstname, lastname, email FROM oap.users WHERE id = :u", u=user_id)
    return (("%s %s" % (r["firstname"], r["lastname"])).strip() or str(r["email"])) if r else None


def _approval(tx, r):
    return {"by": _by(tx, r["approved_by"]), "at": timefmt.out(r["approved_at"])} if r["approved_by"] is not None else None


def _wanted(tx, app):
    return tx.one("SELECT w.action, p.manifest FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id WHERE w.app = :a", a=app)


def _wanted_manifest(tx, app):
    row = _wanted(tx, app)
    return row["manifest"] if row else None


def unit_name_ok(name):
    return isinstance(name, str) and bool(M.NAME.match(name)) and len(name) <= MOST_UNIT_NAME


def _lock(tx, app):
    tx.run("SELECT pg_advisory_xact_lock(%d, hashtext(:a))" % LOCK, a=app)


# ------------------------------------------------------------------------------------------------ ceilings
def ceilings(tx, app):
    """{kind: {ceiling, approval, made_by, made_at}} for one application: the approval on record, and who made the last change."""
    return {r["kind"]: {"ceiling": r["ceiling"], "approval": _approval(tx, r), "made_by": _by(tx, r["made_by"]), "made_at": timefmt.out(r["made_at"])}
            for r in tx.all("SELECT * FROM oap.unit_ceilings WHERE app = :a ORDER BY kind", a=app)}


def _memory_after(tx, app, manifest, proposed):
    """The memory every ceiling of the installation would take, in MB, with this application's proposed ceilings in place."""
    used, manifests = 0, {}
    for r in tx.all("SELECT app, kind, ceiling FROM oap.unit_ceilings"):
        if r["app"] == app and r["kind"] in proposed:
            continue
        m = manifest if r["app"] == app else manifests.setdefault(r["app"], _wanted_manifest(tx, r["app"]))
        kind = M.unit_kinds(m or {}).get(r["kind"])
        if kind:
            used += r["ceiling"] * kind["runtime"]["memory_mb"]
    kinds = M.unit_kinds(manifest)
    return used + sum(n * kinds[k]["runtime"]["memory_mb"] for k, n in proposed.items())


def _hold_to_total(tx, total_mb, app, manifest, proposed):
    after = _memory_after(tx, app, manifest, proposed)
    if after > total_mb:
        named = ", ".join("%s %d" % kv for kv in sorted(proposed.items()))
        raise M.refuse("A ceiling of %s for %s would let units take %d MB of memory, and this installation allows %d MB for every "
                       "application's units together. Lower the ceiling, or raise the installation's total." % (named, app, after, total_mb))


def _ceiling_number(v):
    if not isinstance(v, int) or isinstance(v, bool) or v < 0 or v > M.MOST_CEILING:
        raise errors.bad("Incorrect value for ceiling: a whole number from 0 to %d" % M.MOST_CEILING)
    return v


def _put_ceiling(tx, actor, p, app, kind, n, on_record, **more):
    was = tx.one("SELECT ceiling, approved_by FROM oap.unit_ceilings WHERE app = :a AND kind = :k", a=app, k=kind)
    if was is not None and was["ceiling"] == n and (was["approved_by"] is not None or not on_record):
        return False
    tx.run("INSERT INTO oap.unit_ceilings (app, kind, ceiling, made_by, approved_by, approved_at) "
           "VALUES (:a, :k, :n, :u, :ab, CASE WHEN :yes THEN now() END) "
           "ON CONFLICT (app, kind) DO UPDATE SET ceiling = EXCLUDED.ceiling, made_by = EXCLUDED.made_by, made_at = now(), "
           "approved_by = EXCLUDED.approved_by, approved_at = EXCLUDED.approved_at",
           a=app, k=kind, n=n, u=p.user_id, ab=p.user_id if on_record else None, yes=on_record)
    audit.write(tx, actor, CATEGORY_CEILING, target="application", old=None if was is None else str(was["ceiling"]), new=app,
                detail=dict({"app": app, "kind": kind, "ceiling": n, "was": None if was is None else was["ceiling"], "on_record": on_record}, **more))
    return True


def from_approval(tx, actor, p, pkg, body, total_mb):
    """A package's approval approves its kinds' ceilings: what the approval names in ceilings, or, for a kind with no ceiling
    yet, what the manifest suggests. A kind that has one keeps it unless the approval names another. Each is an approval on
    record, as the package's approval is."""
    kinds = M.unit_kinds(pkg["manifest"]) if pkg["kind"] == "application" else {}
    named = (body or {}).get("ceilings", {}) if isinstance(body, dict) else {}
    if not isinstance(named, dict) or set(named) - set(kinds):
        raise M.refuse("An approval's ceilings name unit kinds the package declares: %s." % (", ".join(sorted(kinds)) or "it declares none"))
    if not kinds:
        return {}
    have = ceilings(tx, pkg["name"])
    proposed = {k: _ceiling_number(named[k]) for k in named}
    proposed.update({k: u["ceiling"] for k, u in kinds.items() if k not in have and k not in proposed})
    _lock(tx, pkg["name"])
    _hold_to_total(tx, total_mb, pkg["name"], pkg["manifest"], proposed)
    for kind, n in sorted(proposed.items()):
        _put_ceiling(tx, actor, p, pkg["name"], kind, n, True, by_package_approval=pkg["id"])
    return {k: (proposed.get(k) if k in proposed else have[k]["ceiling"]) for k in kinds}


def set_ceiling(tx, actor, p, app, body, total_mb):
    """A site administrator changes one kind's ceiling, on the Applications screen. approve: true records the approval an
    installation marked validated asks for; without it there, the Host keeps to the last ceiling approved on record."""
    body = body if isinstance(body, dict) else {}
    kind = body.get("kind")
    if not isinstance(kind, str) or not M.NAME.match(kind):
        raise errors.bad("Incorrect value for kind: a unit kind's name")
    n = _ceiling_number(body.get("ceiling"))
    if "approve" in body and not isinstance(body["approve"], bool):
        raise errors.bad("Incorrect value for approve: true or false")
    manifest = _wanted_manifest(tx, app)
    if manifest is None:
        raise errors.not_found("%s is not on the record, so it has no ceilings." % app)
    if kind not in M.unit_kinds(manifest):
        raise M.refuse("The package for %s declares no unit kind %s." % (app, kind))
    _lock(tx, app)
    _hold_to_total(tx, total_mb, app, manifest, {kind: n})
    _put_ceiling(tx, actor, p, app, kind, n, body.get("approve") is True)
    return dict(ceilings(tx, app)[kind], app=app, kind=kind)


def ceilings_all(tx, total_mb):
    """Every application's kinds, ceilings and the memory each ceiling takes at most, for the Applications screen."""
    out, used = [], 0
    for w in tx.all("SELECT w.app, p.manifest FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id ORDER BY w.app"):
        have = ceilings(tx, w["app"])
        for kind, u in sorted(M.unit_kinds(w["manifest"]).items()):
            c = have.get(kind) or {"ceiling": 0, "approval": None, "made_by": None, "made_at": None}
            memory = c["ceiling"] * u["runtime"]["memory_mb"]
            used += memory
            out.append({"app": w["app"], "kind": kind, "runtime": u["runtime"], "suggested": u["ceiling"], "ceiling": c["ceiling"],
                        "approval": c["approval"], "made_by": c["made_by"], "made_at": c["made_at"], "memory_mb_at_most": memory,
                        "act_for": (u.get("key") or {}).get("act_for"),
                        "units": tx.val("SELECT count(*) FROM oap.units WHERE app = :a AND kind = :k AND state <> 'removed'", a=w["app"], k=kind)})
    sharing = [{"app": r["app"], "unit": r["name"], "teams": list(r["teams"]), "approval": _approval(tx, r)}
               for r in tx.all("SELECT * FROM oap.unit_sharing ORDER BY app, name")]
    return {"units_memory_mb": total_mb, "memory_mb_at_most": used, "kinds": out, "sharing": sharing}


# ------------------------------------------------------------------------------------------------- sharing
def _teams(v):
    if not isinstance(v, list) or not v or len(v) > MOST_TEAMS or not all(isinstance(t, int) and not isinstance(t, bool) and t >= 1 for t in v) \
            or len(set(v)) != len(v):
        raise errors.bad("Incorrect value for teams: a list of team ids, each once")
    return sorted(v)


def approve_sharing(tx, actor, p, app, body):
    """A site administrator approves one unit serving exactly these teams."""
    body = body if isinstance(body, dict) else {}
    name, teams = body.get("unit"), _teams(body.get("teams"))
    if not unit_name_ok(name):
        raise errors.bad("Incorrect value for unit: a unit's name")
    if len(teams) < 2:
        raise errors.bad("Incorrect value for teams: sharing is for two teams or more")
    _missing_teams(tx, teams)
    tx.run("INSERT INTO oap.unit_sharing (app, name, teams, approved_by) VALUES (:a, :n, CAST(:t AS int[]), :u) "
           "ON CONFLICT (app, name) DO UPDATE SET teams = EXCLUDED.teams, approved_by = EXCLUDED.approved_by, approved_at = now()",
           a=app, n=name, t=teams, u=p.user_id)
    audit.write(tx, actor, CATEGORY_SHARING, target="application", new=app, detail={"app": app, "unit": name, "teams": teams, "change": "approved"})
    return {"app": app, "unit": name, "teams": teams}


def withdraw_sharing(tx, actor, p, app, body):
    body = body if isinstance(body, dict) else {}
    name = body.get("unit")
    if not unit_name_ok(name):
        raise errors.bad("Incorrect value for unit: a unit's name")
    gone = tx.one("DELETE FROM oap.unit_sharing WHERE app = :a AND name = :n RETURNING teams", a=app, n=name)
    if gone is None:
        raise errors.not_found("No sharing is approved for the unit %s of %s." % (name, app))
    audit.write(tx, actor, CATEGORY_SHARING, target="application", old=app, detail={"app": app, "unit": name, "teams": list(gone["teams"]), "change": "withdrawn"})
    return {"app": app, "unit": name, "withdrawn": True}


def _missing_teams(tx, teams):
    found = {r["id"] for r in tx.all("SELECT id FROM oap.teams WHERE id = ANY(CAST(:t AS int[]))", t=teams)}
    missing = [t for t in teams if t not in found]
    if missing:
        raise M.refuse("There is no team %s." % ", ".join(map(str, missing)))


# ---------------------------------------------------------------------------------------------- the units
def _shape(tx, r, with_app=False):
    reported = None
    if r["reported_at"] is not None:
        reported = {"state": r["reported_state"], "version": r["reported_version"], "address": r["reported_address"],
                    "reason": r["reported_reason"], "at": timefmt.out(r["reported_at"])}
    out = {"kind": r["kind"], "name": r["name"], "teams": list(r["teams"]), "state": r["state"], "requested_at": timefmt.out(r["requested_at"]),
           "reported": reported}
    if r["state"] == "removed":
        out["left_behind"] = True
    if with_app:
        out["app"] = r["app"]
    return out


def list_for_app(tx, app):
    return [_shape(tx, r) for r in tx.all("SELECT * FROM oap.units WHERE app = :a ORDER BY kind, name", a=app)]


def list_all(tx):
    return [_shape(tx, r, with_app=True) for r in tx.all("SELECT * FROM oap.units ORDER BY app, kind, name")]


def _key_cipher(pepper):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(hashlib.sha256(b"oap unit keys\0" + pepper).digest())


def _seal(pepper, caller, keys):
    import os
    nonce = os.urandom(12)
    return nonce + _key_cipher(pepper).encrypt(nonce, json.dumps(keys, sort_keys=True).encode(), caller.encode())


def unseal(pepper, caller, blob):
    blob = bytes(blob)
    return json.loads(_key_cipher(pepper).decrypt(blob[:12], blob[12:], caller.encode()).decode())


def sealing_ref(blob):
    return hashlib.sha256(bytes(blob)).hexdigest()


def _revoke_keys(tx, app, name):
    tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE revoked_at IS NULL AND id IN "
           "(SELECT api_key_id FROM oap.key_limits WHERE role = 'unit' AND app = :a AND unit = :n)", a=app, n=name)


def _make_keys(tx, actor, p, pepper, app, name, kind, teams):
    """One key for each of the unit's teams, bound to it. What it may do is the application's approved permissions, held to the
    unit's kind on every call (limits.py): its scope is team only where the kind declares act-for, and it is never site-wide."""
    from .record import _service_account
    _revoke_keys(tx, app, name)
    uid = _service_account(tx, actor, "app-%s@oap-service.invalid" % app, "Application", app)
    scope = "team" if (kind.get("key") or {}).get("act_for") == "team" else None
    keys = {}
    for team in teams:
        kid, key = apikeys.create(tx, pepper, uid, team, "unit %s--%s team %d" % (app, name, team), can_write=True)
        tx.run("INSERT INTO oap.key_limits (api_key_id, role, app, unit, act_for_scope) VALUES (:k, 'unit', :a, :n, :s)",
               k=kid, a=app, n=name, s=scope)
        audit.write(tx, actor, "apikey.create", team_id=team, target="api_key", new="unit %s--%s" % (app, name),
                    detail={"api_key_id": kid, "role": "unit", "app": app, "unit": name, "team": team, **({"act_for_scope": scope} if scope else {})})
        keys[str(team)] = key
    return _seal(pepper, "%s--%s" % (app, name), keys)


def _unit_row(tx, app, name):
    return tx.one("SELECT * FROM oap.units WHERE app = :a AND name = :n", a=app, n=name)


def _note(tx, actor, app, kind, name, change, **more):
    audit.write(tx, actor, CATEGORY_UNIT, target="application", new=app,
                detail=dict({"app": app, "kind": kind, "unit": name, "change": change}, **more))


def put(tx, actor, p, pepper, app, kind, name, body):
    """The application asks for a unit to exist, for these teams, running or stopped."""
    body = body if isinstance(body, dict) else {}
    if not unit_name_ok(name):
        raise errors.bad("Incorrect value for name: lowercase letters, digits and single hyphens, %d at most" % MOST_UNIT_NAME)
    teams = _teams(body.get("teams"))
    state = body.get("state")
    if state not in STATES:
        raise errors.bad("Incorrect value for state: running or stopped")
    if set(body) - {"teams", "state"}:
        raise errors.bad("A unit's request names its teams and its state, and nothing else: no version, kind, ceiling or address changes here")
    wanted = _wanted(tx, app)
    if wanted is None or wanted["action"] != "install":
        raise M.refuse("%s is not running on this installation, so it has no units." % app)
    kinds = M.unit_kinds(wanted["manifest"])
    if kind not in kinds:
        raise M.refuse("The approved package for %s declares no unit kind %s%s." % (
            app, kind, (": it declares " + ", ".join(sorted(kinds))) if kinds else ""))
    _missing_teams(tx, teams)
    _lock(tx, app)
    if len(teams) > 1:
        shared = tx.one("SELECT teams FROM oap.unit_sharing WHERE app = :a AND name = :n", a=app, n=name)
        if shared is None or sorted(shared["teams"]) != teams:
            raise M.refuse("A unit serves more than one team only when a site administrator has approved it sharing exactly those "
                           "teams, and nobody has approved %s for teams %s." % (name, ", ".join(map(str, teams))))
    have = _unit_row(tx, app, name)
    if have is not None and have["kind"] != kind:
        raise errors.conflict("%s is already a unit of kind %s: a unit's name is the application's, whatever its kind." % (name, have["kind"]))
    if have is None or have["state"] == "removed":
        ceiling = tx.val("SELECT ceiling FROM oap.unit_ceilings WHERE app = :a AND kind = :k", a=app, k=kind) or 0
        count = tx.val("SELECT count(*) FROM oap.units WHERE app = :a AND kind = :k AND state <> 'removed'", a=app, k=kind)
        if count >= ceiling:
            raise M.refuse("%s already has %d %s units, and the ceiling an administrator approved is %d, so no other can start." % (
                app, count, kind, ceiling))
    if have is not None and have["state"] == state and sorted(have["teams"]) == teams:
        return _shape(tx, have)            # already so: nothing changes, and nothing is written
    sealed = None
    if have is None or have["state"] == "removed" or sorted(have["teams"]) != teams:
        sealed = _make_keys(tx, actor, p, pepper, app, name, kinds[kind], teams)
    if have is None:
        tx.run("INSERT INTO oap.units (app, name, kind, teams, state, requested_by, keys_sealed) "
               "VALUES (:a, :n, :k, CAST(:t AS int[]), :s, :u, :ks)", a=app, n=name, k=kind, t=teams, s=state, u=p.user_id, ks=sealed)
    else:
        tx.run("UPDATE oap.units SET teams = CAST(:t AS int[]), state = :s, requested_by = :u, requested_at = clock_timestamp(), "
               "keys_sealed = COALESCE(:ks, keys_sealed) WHERE app = :a AND name = :n", t=teams, s=state, u=p.user_id, ks=sealed, a=app, n=name)
    if have is None or have["state"] == "removed" or have["state"] != state:
        _note(tx, actor, app, kind, name, "start" if state == "running" else "stop", teams=teams, **({"returned": True} if have is not None else {}))
    if have is not None and have["state"] != "removed" and sorted(have["teams"]) != teams:
        _note(tx, actor, app, kind, name, "teams", teams=teams, was=sorted(have["teams"]))
    return _shape(tx, _unit_row(tx, app, name))


def remove(tx, actor, p, app, kind, name):
    """The unit stops and goes off the relay's list, and its keys die. Its folder stays on the server, listed as left behind."""
    if not unit_name_ok(name):
        raise errors.bad("Incorrect value for name: a unit's name")
    _lock(tx, app)
    have = _unit_row(tx, app, name)
    if have is None or have["kind"] != kind or have["state"] == "removed":
        raise errors.not_found("%s has no %s unit %s." % (app, kind, name))
    tx.run("UPDATE oap.units SET state = 'removed', requested_by = :u, requested_at = clock_timestamp(), keys_sealed = NULL "
           "WHERE app = :a AND name = :n", u=p.user_id, a=app, n=name)
    _revoke_keys(tx, app, name)
    outside.removed_for_caller(tx, actor, app, name)
    _note(tx, actor, app, kind, name, "removed", teams=list(have["teams"]))
    return _shape(tx, _unit_row(tx, app, name))


def removed_with_application(tx, actor, app):
    """The application is gone from the server: every unit with it, each folder kept and listed as left behind."""
    for r in tx.all("UPDATE oap.units SET state = 'removed', keys_sealed = NULL, requested_at = clock_timestamp() "
                    "WHERE app = :a AND state <> 'removed' RETURNING kind, name, teams", a=app):
        _note(tx, actor, app, r["kind"], r["name"], "removed", teams=list(r["teams"]), because="the application was removed")
    tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE revoked_at IS NULL AND id IN "
           "(SELECT api_key_id FROM oap.key_limits WHERE role = 'unit' AND app = :a)", a=app)


def for_host(tx, app, pepper):
    """The units on the application's wanted row. Only the Host's read carries each unit's keys, until it reports it has them."""
    out = []
    for r in tx.all("SELECT * FROM oap.units WHERE app = :a ORDER BY name", a=app):
        row = {"name": r["name"], "kind": r["kind"], "teams": list(r["teams"]), "state": r["state"], "requested_at": timefmt.out(r["requested_at"])}
        if pepper is not None and r["keys_sealed"] is not None:
            row["unit_keys"] = unseal(pepper, "%s--%s" % (app, r["name"]), r["keys_sealed"])
            row["unit_keys_ref"] = sealing_ref(r["keys_sealed"])
        out.append(row)
    return out


def ceilings_for_host(tx, app):
    return {k: {"ceiling": v["ceiling"], "approved": v["approval"] is not None} for k, v in ceilings(tx, app).items()}


REPORTED_STATES = ("running", "stopped", "removed", "failed")


def reported(tx, app, body):
    """What the Host says of one unit, onto its row. The report itself is kept with the others (record.report)."""
    name = body.get("unit")
    state = body.get("unit_state")
    if state not in REPORTED_STATES:
        raise M.refuse("A report about a unit says its state: running, stopped, removed or failed.")
    address = body.get("address")
    address = str(address)[:200] if isinstance(address, str) else None
    tx.run("UPDATE oap.units SET reported_state = :s, reported_version = :v, reported_address = :ad, reported_reason = :r, "
           "reported_at = now() WHERE app = :a AND name = :n", s=state, v=None if body.get("version") is None else str(body["version"])[:200],
           ad=address, r=str(body.get("reason") or "")[:2000], a=app, n=name)
    if body.get("result") == "ok" and isinstance(body.get("unit_keys_ref"), str):
        tx.run("UPDATE oap.units SET keys_sealed = NULL WHERE app = :a AND name = :n AND encode(sha256(keys_sealed), 'hex') = :r",
               a=app, n=name, r=body["unit_keys_ref"])


def stamp(tx):
    """A short text that changes whenever anything the Host reads on the wanted record changes: what the long-held read waits on."""
    return tx.val(
        "SELECT md5(concat_ws('|', "
        "(SELECT string_agg(concat_ws(',', w.app, w.package_id, w.action, w.requested_at, w.approved_at, w.app_key_sealed IS NOT NULL), ';' ORDER BY w.app) FROM oap.wanted w), "
        "(SELECT string_agg(concat_ws(',', u.app, u.name, u.state, u.teams::text, u.requested_at, u.keys_sealed IS NOT NULL), ';' ORDER BY u.app, u.name) FROM oap.units u), "
        "(SELECT string_agg(concat_ws(',', o.app, o.caller, o.address, o.purpose, o.made_at, o.approved_at), ';' ORDER BY o.app, o.caller, o.address) FROM oap.outside_addresses o), "
        "(SELECT string_agg(concat_ws(',', c.app, c.kind, c.ceiling, c.made_at, c.approved_at), ';' ORDER BY c.app, c.kind) FROM oap.unit_ceilings c), "
        "(SELECT string_agg(concat_ws(',', a.app, a.permission), ';' ORDER BY a.app, a.permission) FROM oap.app_permissions a), "
        "(SELECT count(*) FROM oap.package_approvals), "
        "(SELECT string_agg(s.id::text, ',' ORDER BY s.id) FROM oap.store_requests s WHERE s.state = 'waiting')))")
