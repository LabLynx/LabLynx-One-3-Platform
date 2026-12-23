# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Teams, users, the team's tags, extra-field names and instance information: listing, reading and
the first writes."""
import json

from .. import API_REVISION, MIRRORED_API_VERSION, MIRRORED_API_VERSION_INT, RUNNING_VERSION, errors, timefmt
from ..audit import writer as audit
from ..perms import engine
from . import config as C

# oap-vocabulary: begin compatibility-api - the Compatibility API's team fields, answered by the Compatibility API (Charter Article 8)
_TEAM_FIELDS = ("id", "name", "orgid", "visible", "user_create_tag", "force_exp_tpl", "force_res_tpl",
                "users_canwrite_experiments", "users_canwrite_experiments_categories",
                "users_canwrite_experiments_status", "users_canwrite_experiments_templates",
                "users_canwrite_resources", "users_canwrite_resources_categories", "users_canwrite_resources_status",
                "users_canwrite_resources_templates", "announcement", "onboarding_email_active",
                "onboarding_email_subject", "onboarding_email_body", "newcomer_threshold", "newcomer_banner",
                "newcomer_banner_active", "created_at")
# oap-vocabulary: end


def _team_shape(r):
    out = {}
    for k in _TEAM_FIELDS:
        v = r.get(k)
        out[k] = (1 if v else 0) if isinstance(v, bool) else (timefmt.out(v) if k == "created_at" else v)
    return out


def list_teams(tx, p):
    rows = tx.all("SELECT * FROM oap.teams ORDER BY id")
    if engine.kept_apart(p) and not p.reads_teams:
        # D.5714: a person on a site that keeps teams apart is told of their own teams only; a site administrator too, in
        # their own working view (their administration screens list every team through GET /api/v2/oap/teams)
        return [_team_shape(r) if p.is_sysadmin else {"id": r["id"], "name": r["name"], "visible": 1 if r["visible"] else 0}
                for r in rows if r["id"] in p.member_teams]
    if p.is_sysadmin or p.site_scope or p.reads_teams:
        return [_team_shape(r) for r in rows]
    return [{"id": r["id"], "name": r["name"], "visible": 1 if r["visible"] else 0} for r in rows
            if r["visible"] or r["id"] in p.member_teams]


def site_teams(tx, p):
    """Every team with what a site administrator's list needs: whether it is archived (an archive is open
    on it) and how many people it has. GET /teams cannot say so, because that route answers unchanged."""
    if not p.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can do that.")
    rows = tx.all("SELECT t.id, t.name, t.orgid, t.visible, t.created_at, "
                  "EXISTS (SELECT 1 FROM oap.team_archives a WHERE a.team_id = t.id AND a.restored_at IS NULL) "
                  "AS archived, (SELECT count(*) FROM oap.memberships m WHERE m.team_id = t.id AND NOT m.is_archived) "
                  "AS members FROM oap.teams t ORDER BY t.name, t.id")
    return [{"id": r["id"], "name": r["name"], "orgid": r["orgid"], "visible": 1 if r["visible"] else 0,
             "archived": 1 if r["archived"] else 0, "members": r["members"], "created_at": timefmt.out(r["created_at"])}
            for r in rows]


def get_team(tx, p, team):
    team_id = p.team_id if str(team) == "current" else _int(team, "team")
    if team_id not in p.member_teams and not p.is_sysadmin and not p.site_scope and not p.reads_teams:
        raise errors.forbidden("You are not a member of that team.")
    r = tx.one("SELECT * FROM oap.teams WHERE id = :t", t=team_id)
    if r is None:
        raise errors.not_found()
    return _team_shape(r)


def team_member_names(tx, p, team):
    """Each active member of one team, by user number, first name and last name, and nothing else.
    Only a team the caller is an active member of answers; any other answers as a team that does not exist, whoever is
    asking, a site administrator included. A request confined to one team (a team-scope key acting) reads that team alone.
    A member archived from the team or from the site is left out."""
    team_id = _int(team, "team")
    if team_id not in p.member_teams or (p.only_team is not None and team_id != p.only_team) \
            or tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=team_id) is None:
        raise errors.not_found()
    rows = tx.all("SELECT u.id, u.firstname, u.lastname FROM oap.users u JOIN oap.memberships m ON m.user_id = u.id "
                  "WHERE m.team_id = :t AND NOT m.is_archived AND u.archived_at IS NULL AND u.deleted_at IS NULL "
                  "ORDER BY u.id", t=team_id)
    return team_id, [{"userid": r["id"], "firstname": r["firstname"], "lastname": r["lastname"]} for r in rows]


def create_team(tx, p, actor, body):
    if not p.is_sysadmin and not p.stands_in_for("api:teams.write"):
        raise errors.forbidden("Only a sysadmin can create a team.")
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    name = str((body or {}).get("name") or "").strip()
    if not name:
        raise errors.bad("Incorrect value for name: it is empty")
    if tx.val("SELECT 1 FROM oap.teams WHERE lower(name) = lower(:n)", n=name):
        raise errors.bad("A team with that name exists already.")
    tid = tx.val("INSERT INTO oap.teams (name, orgid, visible) VALUES (:n, :o, :v) RETURNING id", n=name,
                 o=(body or {}).get("orgid"), v=str((body or {}).get("visible", 1)).lower() not in ("0", "false"))
    audit.write(tx, actor, "team.create", team_id=tid, target="name", new=name)
    from ..records import lookups
    lookups.add_new_team_statuses(tx, actor, tid)      # #103 R125: a new team starts with 2.x's four statuses
    return tid


def _int(v, name):
    try:
        return int(v)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for %s" % name)


MOST_ROWS = 10000      # the most one list answers, as on a record list


def list_limit(v):
    """A list's limit: -1 or a number from 0 to 10000, or 400. A limit out of range never reads as another list. Where a
    list reads it, 0 asks for no limit, as on a record list, and -1 asks for everything up to MOST_ROWS, the most one
    list answers: a larger list comes back cut there."""
    n = _int(v, "limit")
    if n == -1:
        return MOST_ROWS
    if n < 0 or n > MOST_ROWS:
        raise errors.bad("limit must be -1 or between 0 and %d" % MOST_ROWS)
    return n


def list_offset(v):
    n = _int(v, "offset")
    if n < 0:
        raise errors.bad("offset must not be negative")
    return n


# oap-vocabulary: begin compatibility-api - the preference names of the Compatibility API's GET /users/me, as 2.x names them (Charter Article 8)
_NOTICES = ("comment_created", "event_deleted", "step_deadline", "user_created", "user_need_validation")
PREFERENCES = ("allow_untrusted", "always_show_owned", "append_pdfs", "cjk_fonts", "disable_shortcuts", "display_mode", "entrypoint",
               "inc_files_pdf", "lang", "last_seen_version", "limit_nb", "orderby", "pdf_format", "pdf_sig", "sc_create", "sc_edit",
               "sc_favorite", "sc_search", "sc_todo", "scheduler_layout", "scope_events", "scope_experiments",
               "scope_experiments_templates", "scope_items", "scope_items_types", "scope_teamgroups", "show_weekends", "sort",
               "theme_variant", "uploads_layout", "use_isodate", "use_markdown") + tuple(
                   "notif_%s%s" % (name, tail) for name in _NOTICES for tail in ("", "_email"))
# oap-vocabulary: end


def _user_shape(tx, r, full=False):
    teams = tx.all("SELECT m.team_id AS id, t.name, m.is_admin, m.is_owner, m.is_archived FROM oap.memberships m "
                   "JOIN oap.teams t ON t.id = m.team_id WHERE m.user_id = :u ORDER BY m.team_id", u=r["id"])
    out = {"userid": r["id"], "firstname": r["firstname"], "lastname": r["lastname"],
           "fullname": ("%s %s" % (r["firstname"], r["lastname"])).strip(),
           "initials": ((r["firstname"] or " ")[0] + (r["lastname"] or " ")[0]).strip().upper(),
           "email": r["email"], "orcid": r["orcid"], "orgid": r["orgid"], "created_at": timefmt.out(r["created_at"]),
           "validated": 1 if r["validated"] else 0, "last_login": timefmt.out(r["last_login_at"]),
           "valid_until": timefmt.out(r["valid_until"]), "is_sysadmin": 1 if r["is_sysadmin"] else 0,
           "can_manage_users2teams": 1 if r["can_manage_users2teams"] else 0,
           "can_manage_compounds": 1 if r["can_manage_compounds"] else 0,  # Compatibility API field
           "can_manage_inventory_locations": 1 if r["can_manage_inventory_locations"] else 0,
           "auth_service": r["auth_service"], "has_mfa_enabled": 0, "sig_pubkey": None,
           "archived": 1 if r["archived_at"] else 0,
           "teams": [{"id": t["id"], "name": t["name"], "is_admin": 1 if t["is_admin"] else 0,
                      "is_owner": 1 if t["is_owner"] else 0, "is_archived": 1 if t["is_archived"] else 0}
                     for t in teams]}
    if full:
        prefs = r["prefs"] or {}
        out.update(dict.fromkeys(PREFERENCES))
        out.update(prefs)
        out["default_read"] = json.dumps(dict(r["default_read"] or {}, base=r["default_read_base"]))
        out["default_write"] = json.dumps(dict(r["default_write"] or {}, base=r["default_write_base"]))
        out["default_read_base"], out["default_write_base"] = r["default_read_base"], r["default_write_base"]
        out["default_read_base_human"] = engine.BASE_HUMAN.get(r["default_read_base"])
        out["default_write_base_human"] = engine.BASE_HUMAN.get(r["default_write_base"])
    return out


def get_user(tx, p, user):
    uid = p.user_id if str(user) == "me" else _int(user, "user")
    r = tx.one("SELECT * FROM oap.users WHERE id = :u AND deleted_at IS NULL", u=uid)
    if r is None:
        raise errors.not_found()
    if uid != p.user_id and not p.is_sysadmin and not p.site_scope and not p.stands_in_for("api:users.read"):
        shared = tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = ANY(CAST(:t AS int[]))",
                        u=uid, t=sorted(p.admin_teams))
        if not shared:
            raise errors.forbidden()
    out = _user_shape(tx, r, full=(uid == p.user_id))
    if uid == p.user_id:
        out["team"] = p.team_id
        out["is_admin"] = 1 if p.team_id in p.admin_teams else 0
    if p.only_team is not None:
        out["teams"] = [t for t in out["teams"] if t["id"] == p.only_team]
    return out


def list_users(tx, p, q=None, limit=None, offset=None, team=None):
    """Members of the caller's teams; everybody for a sysadmin. limit/offset honored (2.x ignores them)."""
    where = ["u.deleted_at IS NULL"]
    params = {}
    if not (p.is_sysadmin or p.site_scope or p.stands_in_for("api:users.read")):
        where.append("EXISTS (SELECT 1 FROM oap.memberships m WHERE m.user_id = u.id AND "
                     "m.team_id = ANY(CAST(:mt AS int[])))")
        params["mt"] = sorted(p.member_teams)
    if team not in (None, ""):
        where.append("EXISTS (SELECT 1 FROM oap.memberships m2 WHERE m2.user_id = u.id AND m2.team_id = :tt)")
        params["tt"] = _int(team, "team")
    if q:
        if p.is_sysadmin or p.site_scope or p.stands_in_for("api:users.read"):
            where.append("(u.firstname || ' ' || u.lastname || ' ' || u.email) ILIKE :q")
        else:   # F-010: an address matches only where the caller may read it (their own, a team they administer)
            where.append("((u.firstname || ' ' || u.lastname) ILIKE :q OR (u.email ILIKE :q AND (u.id = :me OR EXISTS "
                         "(SELECT 1 FROM oap.memberships ma WHERE ma.user_id = u.id AND "
                         "ma.team_id = ANY(CAST(:at AS int[]))))))")
            params["me"], params["at"] = p.user_id, sorted(p.admin_teams)
        params["q"] = "%" + str(q).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    sql = "SELECT u.* FROM oap.users u WHERE " + " AND ".join(where) + " ORDER BY u.lastname, u.firstname, u.id"
    if limit not in (None, "") and list_limit(limit):       # 0 asks for no limit, as on a record list
        sql += " LIMIT :lim"
        params["lim"] = list_limit(limit)
    if offset not in (None, ""):
        sql += " OFFSET :off"
        params["off"] = list_offset(offset)
    rows = tx.all(sql, **params)
    whole = addresses_readable(tx, p, [r["id"] for r in rows])
    out = []
    for r in rows:
        u = _user_shape(tx, r)
        if r["id"] not in whole:
            u = _co_member(u, p)
        if p.only_team is not None:
            u["teams"] = [t for t in u["teams"] if t["id"] == p.only_team]
        out.append(u)
    return out


def addresses_readable(tx, p, uids):
    """The ids among uids whose email address (and whole account row) p may read: the person's own, anyone in a team p
    administers, everyone for a sysadmin, a site key or an application holding api:users.read. Everyone else is a name
    only (F-010; decided 2026-11-26)."""
    uids = {int(u) for u in uids if u is not None}
    if p.is_sysadmin or p.site_scope or p.stands_in_for("api:users.read"):
        return uids
    out = {u for u in uids if p.user_id is not None and u == int(p.user_id)}
    rest = uids - out
    if rest and p.admin_teams:
        out |= {r["user_id"] for r in tx.all(
            "SELECT DISTINCT user_id FROM oap.memberships WHERE user_id = ANY(CAST(:u AS int[])) "
            "AND team_id = ANY(CAST(:t AS int[]))", u=sorted(rest), t=sorted(p.admin_teams))}
    return out


# What a member reads of a co-member they do not administer: who they are and the teams they share, as get_user's
# rule would let them read no more (security code review of the 0.3.0 test copy, F-010). No email address: only the
# person, an admin of a team they are in, a sysadmin and a site key read it (decided 2026-11-26). Nor
# sign-in history, account flags or other teams.
_CO_MEMBER = ("userid", "firstname", "lastname", "fullname", "initials", "orcid", "archived", "teams")


def _co_member(u, p):
    out = {k: u[k] for k in _CO_MEMBER}
    out["teams"] = [t for t in u["teams"] if t["id"] in p.member_teams]
    return out


def create_user(tx, p, actor, body):
    """Make a user (sysadmin, or a site-wide application key holding api:users.write): email, firstname, lastname,
    usergroup (2 admin, 4 user), team."""
    if not p.is_sysadmin and not p.stands_in_for("api:users.write"):
        raise errors.forbidden("Only a sysadmin can create a user.")
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    body = body or {}
    email = str(body.get("email") or "").strip()
    if "@" not in email[1:]:
        raise errors.bad("Incorrect value for email")
    team = _int(body.get("team") or p.team_id, "team")
    if not tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=team):
        raise errors.bad("Incorrect value for team: no such team")
    if tx.val("SELECT 1 FROM oap.users WHERE email = :e", e=email):
        raise errors.bad("A user with that email exists already.")
    group = _int(body.get("usergroup") or 4, "usergroup")
    if group not in (2, 4):
        raise errors.bad("Incorrect value for usergroup: 2 (admin) or 4 (user)")
    # #103 R113 (8): while admin_validate is on, every new account waits for a site administrator's approval, however
    # it is made; the one who made it approves it as a separate act (admin.py, action validate)
    from .standing import new_accounts_wait
    uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, valid_until) "
                 "VALUES (:e, :f, :l, :v, :vu) RETURNING id", e=email, f=str(body.get("firstname") or ""),
                 v=not new_accounts_wait(tx),
                 l=str(body.get("lastname") or ""),
                 vu=timefmt.parse_date(body["valid_until"]) if body.get("valid_until") else None)
    tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, :a)", u=uid, t=team, a=group == 2)
    audit.write(tx, actor, "user.create", team_id=team, target="email", new=email, detail={"userid": uid})
    return uid


def team_tags(tx, p, team, q=None):
    team_id = p.team_id if str(team) == "current" else _int(team, "team")
    if team_id not in p.member_teams and not p.is_sysadmin and not p.site_scope:
        raise errors.forbidden("You are not a member of that team.")
    params = {"t": team_id, "u": p.user_id}
    where = "tg.team_id = :t"
    if q:
        where += " AND tg.tag ILIKE :q"
        params["q"] = "%" + str(q).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    # item_count is every use of the tag, a deleted record's too, as 2.x counts it (COUNT over
    # tags2entity, which a soft delete leaves in place); a team's tag list read 30 where 2.x read 90
    rows = tx.all("SELECT tg.id, tg.tag, tg.team_id, (SELECT count(*) FROM oap.record_tags rt "
                  "WHERE rt.tag_id = tg.id) AS item_count, "
                  "EXISTS (SELECT 1 FROM oap.favorite_tags f WHERE f.tag_id = tg.id AND f.user_id = :u) AS fav "
                  "FROM oap.tags tg WHERE " + where + " ORDER BY tg.tag", **params)
    return [{"id": r["id"], "tag": r["tag"], "item_count": r["item_count"], "is_favorite": 1 if r["fav"] else 0,
             "team": r["team_id"]} for r in rows]


def extra_fields_keys(tx, p, q=None, limit=None):
    """Extra-field names used in records the caller can read in the current team, by frequency."""
    cond, params = engine.list_filter(p, engine.READ)
    params["t"] = p.team_id
    extra = ""
    if q:
        extra = " AND e.key ILIKE :q"
        params["q"] = "%" + str(q).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    params["lim"] = (list_limit(limit) if limit not in (None, "") else 0) or 1000     # 0 asks for no limit, as on a record list
    rows = tx.all("SELECT e.key AS k, count(*) AS n FROM oap.records r, "
                  "jsonb_each(CASE WHEN jsonb_typeof(r.metadata->'extra_fields') = 'object' "
                  "THEN r.metadata->'extra_fields' ELSE '{}'::jsonb END) e "
                  "WHERE r.team_id = :t AND r.state <> 3 AND " + cond + extra +
                  " GROUP BY e.key ORDER BY count(*) DESC, e.key LIMIT :lim", **params)
    return [{"extra_fields_key": r["k"], "frequency": r["n"]} for r in rows]


def info(tx, p, read_only, caller_can_write):
    # oap-vocabulary: begin compatibility-api - the Compatibility API's /info counts, in its own names (Charter Article 8)
    if engine.kept_apart(p):
        # D.5714: on a site that keeps teams apart a person's counts are of their own teams, never the site's
        c = tx.one("""SELECT
        (SELECT count(DISTINCT u.id) FROM oap.users u JOIN oap.memberships m ON m.user_id = u.id
           WHERE u.deleted_at IS NULL AND m.team_id = ANY(CAST(:mt AS int[]))) AS all_users,
        (SELECT count(DISTINCT u.id) FROM oap.users u JOIN oap.memberships m ON m.user_id = u.id
           WHERE u.deleted_at IS NULL AND u.archived_at IS NULL AND u.validated AND m.team_id = ANY(CAST(:mt AS int[]))) AS active_users,
        (SELECT count(*) FROM oap.records WHERE kind_id = 2 AND state <> 3 AND team_id = ANY(CAST(:mt AS int[]))) AS items,
        (SELECT count(*) FROM oap.teams WHERE id = ANY(CAST(:mt AS int[]))) AS teams,
        (SELECT count(*) FROM oap.compounds WHERE state <> 3 AND team_id = ANY(CAST(:mt AS int[]))) AS compounds,
        (SELECT count(*) FROM oap.records WHERE kind_id = 1 AND state <> 3 AND team_id = ANY(CAST(:mt AS int[]))) AS experiments,
        (SELECT count(*) FROM oap.records WHERE kind_id = 1 AND timestamped AND team_id = ANY(CAST(:mt AS int[]))) AS exp_ts,
        (SELECT count(*) FROM oap.records WHERE timestamped AND timestamped_at > now() - interval '30 days'
           AND team_id = ANY(CAST(:mt AS int[]))) AS ts30,
        (SELECT coalesce(sum(up.size), 0) FROM oap.uploads up JOIN oap.records r ON r.rid = up.rid
           WHERE up.state <> 3 AND r.team_id = ANY(CAST(:mt AS int[]))) AS upbytes""", mt=sorted(p.member_teams))
    else:
        c = tx.one("""SELECT
            (SELECT count(*) FROM oap.users WHERE deleted_at IS NULL) AS all_users,
            (SELECT count(*) FROM oap.users WHERE deleted_at IS NULL AND archived_at IS NULL AND validated) AS active_users,
            (SELECT count(*) FROM oap.records WHERE kind_id = 2 AND state <> 3) AS items,
            (SELECT count(*) FROM oap.teams) AS teams,
            (SELECT count(*) FROM oap.compounds WHERE state <> 3) AS compounds,
            (SELECT count(*) FROM oap.records WHERE kind_id = 1 AND state <> 3) AS experiments,
            (SELECT count(*) FROM oap.records WHERE kind_id = 1 AND timestamped) AS exp_ts,
            (SELECT count(*) FROM oap.records WHERE timestamped AND timestamped_at > now() - interval '30 days') AS ts30,
            (SELECT coalesce(sum(size), 0) FROM oap.uploads WHERE state <> 3) AS upbytes""")
    return {
        "compatibility_api_version": MIRRORED_API_VERSION, "compatibility_api_version_int": MIRRORED_API_VERSION_INT,
        "ts_balance": int(C.value(tx, "ts_balance", "0") or 0), "ts_limit": int(C.value(tx, "ts_limit", "0") or 0),
        "uploads_filesize_sum": int(c["upbytes"]), "uploads_filesize_sum_formatted": _human(int(c["upbytes"])),
        "all_users_count": c["all_users"], "active_users_count": c["active_users"], "items_count": c["items"],
        "teams_count": c["teams"], "compounds_count": c["compounds"], "experiments_count": c["experiments"],
        "experiments_timestamped_count": c["exp_ts"], "entities_timestamped_count_last_30_days": c["ts30"],
    # oap-vocabulary: end
        # The platform's own fields; the former names beside them are added by api/old_names.py, until its date.
        "oap_version": RUNNING_VERSION, "oap_api_revision": API_REVISION, "oap_source_url": None,
        "server_time": timefmt.out(tx.val("SELECT now()")), "timezone": timefmt.zone().key,
        "read_only": 1 if read_only else 0, "caller_can_write": 1 if caller_can_write else 0,
    }


def _human(n):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.2f %s" % (n, unit))
        n /= 1024.0
