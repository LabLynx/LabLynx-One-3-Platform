# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: begin compatibility-api - the 2.x inventory (storage units, compounds), served for LabLynx.One through the Compatibility API's /storage_units and /compounds; the platform keeps no inventory of its own (Charter 7.4)
"""Read sides of site and team lists the administration screens open: identity providers, the
export queue, storage units, compounds and procurement requests; and the write policy switch
(read-only mode).

Writes to identity providers are in config.py, and to storage units and compounds in siteops.py.
"""
# oap-vocabulary: end
from .. import errors, timefmt
from ..audit import writer as audit
from .service import list_limit as _limit, list_offset as _offset


def _int(v, name):
    try:
        return int(v)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for %s" % name)


def _b(v):
    return 1 if v else 0


def _sysadmin(p):
    if not p.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can do that.")


# ------------------------------------------------------------------------- identity providers
def _idp_shape(r, first=None):
    """first: the provider named for first sign-ins (binding.first_provider), answered as first_sign_in 1 or 0."""
    return {"id": r["id"], "name": r["name"], "entityid": r["entityid"], "enabled": _b(r["enabled"]),
            "source": r["source_id"], "email_attr": r["email_attr"], "team_attr": r["team_attr"] or "",
            "fname_attr": r["fname_attr"], "lname_attr": r["lname_attr"], "orgid_attr": r["orgid_attr"],
            "orcid_attr": r["orcid_attr"], "created_at": timefmt.out(r["created_at"]),
            "modified_at": timefmt.out(r["modified_at"]), "first_sign_in": _b(first is not None and r["id"] == first)}


def _with_mfa(shape, record):
    """R95 (7): whether the provider's multi-factor values are listed, not listed or unknown; never the confirmation."""
    from . import setup_record as SR
    shape["mfa_values"] = SR.mfa_state(record, shape["entityid"])
    return shape


def list_idps(tx, p, record=None):
    _sysadmin(p)
    from ..auth.binding import first_provider
    from . import setup_record as SR
    first = first_provider(tx)
    record = SR.with_entries(tx, record)
    return [_with_mfa(_idp_shape(r, first), record) for r in tx.all("SELECT * FROM oap.idps ORDER BY id")]


def get_idp(tx, p, idp_id, record=None):
    _sysadmin(p)
    r = tx.one("SELECT * FROM oap.idps WHERE id = :id", id=idp_id)
    if r is None:
        raise errors.not_found()
    from ..auth.binding import first_provider
    from . import setup_record as SR
    return _with_mfa(_idp_shape(r, first_provider(tx)), SR.with_entries(tx, record))


def list_idp_sources(tx, p):
    _sysadmin(p)
    from .idp_refresh import fingerprint
    return [{"id": r["id"], "url": r["url"], "auto_refresh": _b(r["auto_refresh"]), "enabled": _b(r["enabled"]),
             "last_fetched_at": timefmt.out(r["last_fetched_at"]), "signing_cert_sha256": fingerprint(r.get("signing_cert"))}
            for r in tx.all("SELECT * FROM oap.idp_sources ORDER BY id")]


# ------------------------------------------------------------------------------------- exports
def list_exports(tx, p):
    sql = "SELECT * FROM oap.exports"
    params = {}
    if not p.is_sysadmin:
        sql += " WHERE requester_id = :u"
        params["u"] = p.user_id
    rows = tx.all(sql + " ORDER BY id DESC", **params)
    return [{"id": r["id"], "created_at": timefmt.out(r["created_at"]), "requester_userid": r["requester_id"],
             "state": r["state"], "format": r["format"], "real_name": r["real_name"], "filesize": r["filesize"],
             "hash": bytes(r["sha256"]).hex() if r["sha256"] is not None else None, "error": r["error"],
             "team": r["team_id"], "modified_at": timefmt.out(r["modified_at"])} for r in rows]


# oap-vocabulary: begin compatibility-api - the 2.x inventory (storage units, compounds), served for LabLynx.One through the Compatibility API's /storage_units and /compounds; the platform keeps no inventory of its own (Charter 7.4)
# ------------------------------------------------------------------------------ storage units
def list_storage_units(tx, p, hierarchy=None):
    rows = tx.all("""
        WITH RECURSIVE tree AS (
            SELECT id, name, parent_id, name::text AS full_path, 0 AS depth FROM oap.storage_units WHERE parent_id IS NULL
            UNION ALL
            SELECT s.id, s.name, s.parent_id, tree.full_path || ' > ' || s.name, tree.depth + 1
            FROM oap.storage_units s JOIN tree ON s.parent_id = tree.id WHERE tree.depth < 50)
        SELECT t.id, t.name, t.parent_id, t.full_path, t.depth,
               (SELECT count(*) FROM oap.storage_units c WHERE c.parent_id = t.id) AS children_count
        FROM tree t ORDER BY t.full_path, t.id""")
    shown = units_shown(tx, p, rows)
    out = []
    for r in rows:
        if shown is not None and r["id"] not in shown:
            continue
        kids = r["children_count"] if shown is None else sum(1 for x in rows if x["parent_id"] == r["id"] and x["id"] in shown)
        out.append({"id": r["id"], "name": r["name"], "parent_id": r["parent_id"], "full_path": r["full_path"],
                    "level_depth": r["depth"], "children_count": kids})
    return out


def unit_teams(tx):
    """{unit id: team id}: which team made each storage unit (D.5714), as data in site_config."""
    import json
    v = tx.val("SELECT value FROM oap.site_config WHERE name = 'storage_unit_teams' AND NOT is_secret")
    try:
        return {int(k): int(t) for k, t in (json.loads(v) if v else {}).items()}
    except (ValueError, TypeError, AttributeError):
        return {}


def _held_by(tx, teams, rows, kids, made_map, every=False):
    """The units the teams hold: made by them, with every unit under those, and every unit holding a container of one of
    their records. every=True: held by any team."""
    made = {u for u, t in made_map.items() if every or t in teams}
    if every:
        q, kw = "SELECT DISTINCT storage_unit_id FROM oap.record_containers", {}
    else:
        q = ("SELECT DISTINCT rc.storage_unit_id FROM oap.record_containers rc JOIN oap.records r ON r.rid = rc.rid "
             "WHERE r.team_id = ANY(CAST(:t AS int[]))")
        kw = {"t": sorted(teams)}
    owned = {r["storage_unit_id"] for r in tx.all(q, **kw)}
    seen, stack = set(), list(made)
    while stack:
        u = stack.pop()
        if u in seen:
            continue
        seen.add(u)
        owned.add(u)
        stack.extend(kids.get(u, ()))
    return owned


def units_owned(tx, p, rows=None):
    """The storage units a person kept apart may see and use (D.5714): those the team they are working in holds (made by it,
    with every unit under them, and every unit holding a container of one of its records), and those no team holds (made
    before teams kept their own, in a location tree nobody uses, shown to a site administrator alone); a tree one of whose
    units the team uses is the team's whole. None when the person is not kept apart."""
    from ..perms import engine
    if not engine.kept_apart(p):
        return None
    # the team being worked in alone, as compounds (John 12-23 11:59 AM): a person in two teams never sees the units of
    # the other while working in this one
    teams = {p.team_id} & set(p.member_teams)
    if rows is None:
        rows = tx.all("SELECT id, parent_id FROM oap.storage_units")
    kids, parent = {}, {}
    for r in rows:
        kids.setdefault(r["parent_id"], []).append(r["id"])
        parent[r["id"]] = r["parent_id"]
    made_map = unit_teams(tx)
    mine = _held_by(tx, teams, rows, kids, made_map)
    anyone = _held_by(tx, teams, rows, kids, made_map, every=True)
    # a location tree is held as a whole: a team using any unit of a tree made before teams kept their own holds that whole
    # tree (its empty shelves too), and only a tree nobody uses at all is the site's (coordinator 12-23 12:34 PM: a team
    # that uses none of a cabinet sees none of it)
    def root(u):
        seen = set()
        while parent.get(u) is not None and u not in seen:
            seen.add(u)
            u = parent[u]
        return u
    mine_roots = {root(u) for u in mine}
    any_roots = {root(u) for u in anyone}
    tree = {r["id"] for r in rows if root(r["id"]) in mine_roots and made_map.get(r["id"], next(iter(teams), None)) in teams}
    # a tree nobody made and nobody uses is no team's: a site administrator sees it, to give it out or remove it; a team
    # does not (coordinator 12-23 12:40 PM: true isolation)
    nobodys = {r["id"] for r in rows if root(r["id"]) not in any_roots} if p.is_sysadmin else set()
    return mine | tree | nobodys


def units_shown(tx, p, rows):
    """What a person kept apart is shown: the units their teams hold and the units above them (a location's path)."""
    owned = units_owned(tx, p, rows)
    if owned is None:
        return None
    parent = {r["id"]: r["parent_id"] for r in rows}
    shown = set()
    for u in owned:
        while u is not None and u not in shown:
            shown.add(u)
            u = parent.get(u)
    return shown


def get_storage_unit(tx, p, unit_id):
    """One storage unit, as 2.x answers GET /storage_units/{id} (its 404 when there is none): the same
    fields the list gives it."""
    found = next((u for u in list_storage_units(tx, p) if u["id"] == unit_id), None)
    if found is None:
        raise errors.not_found()
    return found


# ---------------------------------------------------------------------------------- compounds
# A compound's answer carries the same names whether or not they are set, as 2.x's does. These two lists are the
# names with no column of their own: unset, a registry identifier is null and a hazard is 0.
_IDENT = ("chebi_id", "chembl_id", "dea_number", "drugbank_id", "dsstox_id", "ec_number", "hmdb_id", "kegg_id",
          "metabolomics_wb_id", "nci_code", "nikkaji_number", "pharmgkb_id", "pharos_ligand_id", "rxcui", "unii",
          "wikidata", "wikipedia")
_HAZARDS = ("is_antibiotic", "is_antibiotic_precursor", "is_cmr", "is_controlled", "is_corrosive", "is_drug",
            "is_drug_precursor", "is_ed2env", "is_ed2health", "is_explosive", "is_explosive_precursor", "is_flammable",
            "is_gas_under_pressure", "is_hazardous2env", "is_hazardous2health", "is_nano", "is_oxidising", "is_pbt",
            "is_pmt", "is_radioactive", "is_serious_health_hazard", "is_toxic", "is_vpvb", "is_vpvm")
_COMPOUND_SELECT = ("SELECT c.*, t.name AS team_name, u.firstname, u.lastname FROM oap.compounds c "
                    "JOIN oap.teams t ON t.id = c.team_id JOIN oap.users u ON u.id = c.user_id")


def _compound_shape(r):
    out = {"id": r["id"], "created_at": timefmt.out(r["created_at"]), "created_by": r["created_by"],
           "modified_at": timefmt.out(r["modified_at"]), "modified_by": r["modified_by"], "userid": r["user_id"],
           "team": r["team_id"], "team_name": r["team_name"],
           "userid_human": ("%s %s" % (r["firstname"], r["lastname"])).strip(),
           "state": r["state"], "name": r["name"], "iupac_name": r["iupac_name"],
           "molecular_formula": r["molecular_formula"], "molecular_weight": "%.2f" % (r["molecular_weight"] or 0),
           "cas_number": r["cas_number"], "pubchem_cid": r["pubchem_cid"], "inchi": r["inchi"],
           "inchi_key": r["inchi_key"], "smiles": r["smiles"],
           "fp2_base64": None, "has_fingerprint": 0}      # the platform keeps no structure fingerprints
    ids = r["identifiers"] or {}
    for k in _IDENT:
        out[k] = ids.get(k)
    for k, v in ids.items():
        out.setdefault(k, v)
    out.update(dict.fromkeys(_HAZARDS, 0))
    for k, v in (r["hazards"] or {}).items():
        out[k] = _b(v) if isinstance(v, bool) else v
    return out


def _compound_teams(p):
    if not p.member_teams and not p.site_scope:
        raise errors.forbidden("You are not a member of any team.")
    from ..perms import engine
    if engine.kept_apart(p):
        # D.5714 (John 12-23 11:59 AM): compounds are the team's, so a person sees the compounds of the team they are
        # working in, as a record list shows that team's records, never those of their other teams
        return [p.team_id] if p.team_id in p.member_teams else []
    return sorted(p.member_teams)


def compound_in_reach(p, team_id):
    """Whether a compound of this team is one the person may see: kept apart, the current team's alone (D.5714)."""
    if p.site_scope:
        return True
    return team_id in _compound_teams(p)


def list_compounds(tx, p, q=None, limit=None, offset=None):
    params = {}
    sql = _COMPOUND_SELECT + " WHERE c.state <> 3"
    if not p.site_scope:
        sql += " AND c.team_id = ANY(CAST(:t AS int[]))"
        params["t"] = _compound_teams(p)
    if q:
        sql += " AND (c.name ILIKE :q OR c.cas_number ILIKE :q OR c.molecular_formula ILIKE :q OR c.iupac_name ILIKE :q)"
        params["q"] = "%" + str(q).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    sql += " ORDER BY c.name NULLS LAST, c.id"
    if limit not in (None, "") and _limit(limit):           # 0 asks for no limit, as on a record list
        sql += " LIMIT :lim"
        params["lim"] = _limit(limit)
    if offset not in (None, ""):
        sql += " OFFSET :off"
        params["off"] = _offset(offset)
    return [_compound_shape(r) for r in tx.all(sql, **params)]


def get_compound(tx, p, compound_id):
    r = tx.one(_COMPOUND_SELECT + " WHERE c.id = :id", id=compound_id)
    if r is None or (p.only_team is not None and r["team_id"] != p.only_team):
        raise errors.not_found()
    from ..perms import engine
    if engine.kept_apart(p) and not compound_in_reach(p, r["team_id"]):
        raise errors.not_allowed()      # D.5714: a compound outside the team the person works in: refused, as 2.x refuses
    if not p.site_scope and r["team_id"] not in p.member_teams:
        raise errors.not_allowed()      # it exists and the caller may not see it: 403, as 2.x refuses (task 858)
    return _compound_shape(r)
# oap-vocabulary: end


# ------------------------------------------------------------------------ procurement requests
# 2.x's procurement states, by value (the names its error message gives)
PROCUREMENT_STATES = {10: "Pending", 20: "Validated", 30: "Partially received", 40: "Received", 50: "Archived",
                      60: "Cancelled"}
PROCUREMENT_CANCELLED = 60
# what 2.x's PATCH accepts: anything else is "Incorrect target parameter."
PROCUREMENT_TARGETS = ("state", "qty_received", "body")
_PROCUREMENT_SELECT = ("SELECT pr.*, r.id AS entity_id, r.title AS entity_title, u.firstname, u.lastname "
                       "FROM oap.procurement_requests pr JOIN oap.records r ON r.rid = pr.rid "
                       "JOIN oap.users u ON u.id = pr.requester_id ")


def _procurement_shape(r):
    return {"id": r["id"], "team": r["team_id"], "requester_userid": r["requester_id"],
            "requester_fullname": ("%s %s" % (r["firstname"], r["lastname"])).strip(), "entity_id": r["entity_id"],
            "entity_title": r["entity_title"], "qty_ordered": r["qty_ordered"], "qty_received": r["qty_received"],
            "body": r["body"], "quote": r["quote"], "email_sent_at": timefmt.out(r["email_sent_at"]),
            "state": r["state"], "created_at": timefmt.out(r["created_at"])}


def _procurement_shown(tx, p, rows):
    """The requests, each naming its record (entity_id, entity_title) only to a caller who may read that record: a
    member reads every request of the team, and a request may be on a record a member keeps to its owner (security code review
    of the 0.3.0 test copy, round 2, F-012)."""
    from ..records import service as RS
    readable = RS.readable_rids(tx, p, [r["rid"] for r in rows])
    out = []
    for r in rows:
        sh = _procurement_shape(r)
        if r["rid"] not in readable:
            sh["entity_id"], sh["entity_title"] = None, None
        out.append(sh)
    return out


def list_procurement(tx, p, team):
    team_id = p.team_id if str(team) == "current" else _int(team, "team")
    if team_id not in p.member_teams and not p.is_sysadmin and not p.site_scope:
        raise errors.forbidden("You are not a member of that team.")
    rows = tx.all(_PROCUREMENT_SELECT + "WHERE pr.team_id = :t ORDER BY pr.id DESC", t=team_id)
    return _procurement_shown(tx, p, rows)


def _procurement_for_admin(tx, p, team, req_id):
    """The request, locked, for a change by a member of its team, as 2.x allows (decided 2026-11-10:
    any team member, as 2.x); anyone outside the team is refused 403, and every
    change is audited."""
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    team_id = p.team_id if str(team) == "current" else _int(team, "team")
    rid = _int(req_id, "id")
    if team_id not in p.member_teams and not p.is_sysadmin:
        raise errors.forbidden("You are not a member of that team.")
    if not 0 < rid < 2 ** 31 or not 0 < team_id < 2 ** 31:
        raise errors.not_found()
    row = tx.one(_PROCUREMENT_SELECT + "WHERE pr.id = :id AND pr.team_id = :t FOR UPDATE OF pr", id=rid, t=team_id)
    if row is None:
        raise errors.not_found()
    return row


def _procurement_value(target, value):
    if target == "state":
        try:
            v = int(value)
        except (TypeError, ValueError):
            v = None
        if v not in PROCUREMENT_STATES:
            raise errors.bad("Invalid value for the procurement state.")
        return v
    if target == "qty_received":
        v = _int(value, "qty_received")
        if v < 0:
            raise errors.bad("Incorrect value for qty_received")
        return v
    return "" if value is None else str(value)


def patch_procurement(tx, p, actor, team, req_id, body):
    """PATCH /api/v2/teams/{team}/procurement_requests/{id}, 2.x's request: any of state (10 Pending, 20 Validated,
    30 Partially received, 40 Received, 50 Archived, 60 Cancelled), qty_received and body; an action key is ignored, as
    2.x ignores it. Each changed value is one audit event procurement.update naming who, the field, the old value
    and the new. Answers the request as the list reads it."""
    row = _procurement_for_admin(tx, p, team, req_id)
    body = dict(body or {})
    body.pop("action", None)
    if not body:
        raise errors.bad("Nothing to change: send state, qty_received or body")
    for k in body:
        if k not in PROCUREMENT_TARGETS:
            raise errors.bad("Incorrect target parameter.")
    values = {k: _procurement_value(k, v) for k, v in body.items()}
    for target, new in values.items():
        _procurement_set(tx, actor, row, target, new)
    return _procurement_shown(tx, p, [tx.one(_PROCUREMENT_SELECT + "WHERE pr.id = :id", id=row["id"])])[0]


def cancel_procurement(tx, p, actor, team, req_id):
    """DELETE /api/v2/teams/{team}/procurement_requests/{id}: as 2.x, a cancel, never a delete, so the request's
    record can be trusted: its state becomes 60 Cancelled, audited as any other state change."""
    row = _procurement_for_admin(tx, p, team, req_id)
    _procurement_set(tx, actor, row, "state", PROCUREMENT_CANCELLED)


def _procurement_set(tx, actor, row, target, new):
    old = row[target]
    if old == new:
        return
    if target == "state":
        tx.run("UPDATE oap.procurement_requests SET state = :v WHERE id = :id", v=new, id=row["id"])
    elif target == "qty_received":
        tx.run("UPDATE oap.procurement_requests SET qty_received = :v WHERE id = :id", v=new, id=row["id"])
    else:
        tx.run("UPDATE oap.procurement_requests SET body = :v WHERE id = :id", v=new, id=row["id"])
    detail = {"procurement_request_id": row["id"], "entity_id": row["entity_id"]}
    if target == "state":
        detail.update(old_state=PROCUREMENT_STATES.get(old, str(old)), new_state=PROCUREMENT_STATES[new])
    audit.write(tx, actor, "procurement.update", team_id=row["team_id"], target=target, old=old, new=new,
                detail=detail)


# ------------------------------------------------------------------------------- write policy
def read_only_on(tx):
    return str(tx.val("SELECT value FROM oap.site_config WHERE name = 'read_only' AND NOT is_secret") or "0") \
        in ("1", "true", "yes")


def set_write_policy(tx, p, actor, body):
    """Set read-only mode (sysadmin): {read_only: 0|1, banner?}. The banner texts are fixed, so every
    site says the same thing; a banner sent here is kept as a note shown under them, '' removes it."""
    _sysadmin(p)
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    body = body or {}
    if "read_only" not in body and "banner" not in body:
        raise errors.bad("Nothing to change: send read_only and/or banner")
    for name, value in (("read_only", body.get("read_only")), ("write_policy_note", body.get("banner"))):
        if name == "read_only" and "read_only" in body:
            v = str(value).strip().lower()
            if v not in ("0", "1", "true", "false"):
                raise errors.bad("Incorrect value for read_only: 0 or 1")
            new = "1" if v in ("1", "true") else "0"
        elif name == "write_policy_note" and "banner" in body:
            new = str(value or "").strip()[:500]
        else:
            continue
        old = tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=name)
        if old == new:
            continue
        tx.run("INSERT INTO oap.site_config (name, value, updated_by) VALUES (:n, :v, :u) ON CONFLICT (name) DO "
               "UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by",
               n=name, v=new, u=p.user_id)
        audit.write(tx, actor, "config.update", target=name, old=old, new=new)


def write_policy(tx, p):
    ro = read_only_on(tx)
    can = bool(p.can_write and (not ro or p.write_exempt))
    # PLT-103-R44 (v48, John Jones 2026-12-16): a banner only where the person cannot write
    banner = "" if can else "LabLynx.One 3.x on the LabLynx.One Platform: read-only preview"
    note = tx.val("SELECT value FROM oap.site_config WHERE name = 'write_policy_note' AND NOT is_secret") or None
    return {"read_only": 1 if ro else 0, "banner": banner, "caller_can_write": 1 if can else 0, "note": note}
