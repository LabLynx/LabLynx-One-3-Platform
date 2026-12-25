# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Administering teams, team groups, a team's tags and users: changing and deleting teams, team
groups, renaming and deleting a team's tags, changing and deleting users.

Who may do what (catalog): a team admin changes their team's settings, groups, tags and the
membership of their team; a sysadmin does everything, and alone hides a team, deletes it and deletes
users. Renaming a team (#152 R3, plan line T6b): a sysadmin, or the team's owner or an administrator of it; never a plain
member. The name is trimmed, 1 to 120 characters (TEAM_NAME_MAX), and unique among all teams ignoring case; each rename
is one team.rename audit row with the old and new name. A person changes their own name, ORCID and preferences. Every change is
validated first and applied in one transaction, one audit row per field, so the audit log says exactly what changed.
"""
import json

from .. import errors, timefmt
from ..audit import writer as audit
from ..db import ident, jsonb
from ..records import service as S
from . import lastadmin as LA
from . import service as P
from . import standing

# Team fields and who may write them: a team admin changes settings (and the name, as the owner can); only a sysadmin changes
# visible and orgid.
# oap-vocabulary: begin compatibility-api - the Compatibility API's team fields, written through the Compatibility API (Charter Article 8)
TEAM_BOOL = frozenset(("visible", "user_create_tag", "force_exp_tpl", "force_res_tpl", "users_canwrite_experiments",
                       "users_canwrite_experiments_categories", "users_canwrite_experiments_status",
                       "users_canwrite_experiments_templates", "users_canwrite_resources",
                       "users_canwrite_resources_categories", "users_canwrite_resources_status",
                       "users_canwrite_resources_templates", "onboarding_email_active", "newcomer_banner_active"))
# oap-vocabulary: end
TEAM_TEXT = frozenset(("name", "orgid", "announcement", "onboarding_email_subject", "onboarding_email_body",
                       "newcomer_banner"))
TEAM_INT = frozenset(("newcomer_threshold",))
TEAM_SYSADMIN_ONLY = frozenset(("visible", "orgid"))
TEAM_NAME_MAX = 120
NAME_BLANK = "The team name is blank. Type a name of 1 to %d characters." % TEAM_NAME_MAX
NAME_LONG = "The team name is %%d characters long. A team name can be at most %d characters." % TEAM_NAME_MAX
# D.5776 (#152 R6): the refusal never says that another team has the name (a person must not learn which teams exist)
NAME_TAKEN = "Choose a different name."
NAME_NOT_YOURS = "Only the team's owner or an administrator of the team can rename it."
NAME_LOCK = "SELECT pg_advisory_xact_lock(hashtext('oap.team.name'))"     # held to COMMIT: two renames never both win
TEAM_COLUMNS = TEAM_BOOL | TEAM_TEXT | TEAM_INT
DEFAULT_PERM_COLUMNS = frozenset(("default_read", "default_write", "default_read_base", "default_write_base"))

USER_SELF = frozenset(("firstname", "lastname", "orcid"))
# oap-vocabulary: begin compatibility-api - the Compatibility API's user fields, written through the Compatibility API (Charter Article 8)
USER_SYSADMIN = frozenset(("email", "orgid", "valid_until", "is_sysadmin", "can_manage_users2teams",
                           "can_manage_compounds", "can_manage_inventory_locations", "write_exempt", "validated"))
USER_BOOL = frozenset(("is_sysadmin", "can_manage_users2teams", "can_manage_compounds",
                       "can_manage_inventory_locations", "write_exempt", "validated"))
# oap-vocabulary: end
USER_COLUMNS = USER_SELF | USER_SYSADMIN
# #103 R113 (1): approving an account and setting, changing or clearing its end date are a site administrator's acts, and
# nobody does them for their own account
OWN_ACCOUNT_REFUSED = frozenset(("validated", "valid_until"))
NOT_FOR_OWN_ACCOUNT = "Nobody can approve their own account or set its end date. Ask another site administrator."
# Fields #103 R119 and R120 lock: while read_only is on, a change to any of them is refused for everyone, write_exempt
# accounts included, even beside another change (R115 (9) marks them locked; the write lock itself is step 5.11's).
LOCKED_USER_FIELDS = frozenset(("can_manage_compounds", "can_manage_inventory_locations"))
LOCKED_TEAM_FIELDS = frozenset(("users_canwrite_experiments", "users_canwrite_resources"))


def _locked_refused(tx, body, locked):
    if locked & set(body or {}):
        from . import site as site_mod
        if site_mod.read_only_on(tx):
            raise errors.forbidden(errors.READ_ONLY_MESSAGE)
MEMBERSHIP_TARGETS = frozenset(("is_admin", "is_owner", "is_archived"))
# Personal preferences kept whole in users.prefs (limit_nb, orderby, sort, lang, scope_*, sc_*,
# notif_*, pdf_* ...). A name is accepted when it is one of these or of their
# family, or when the person's stored preferences already hold it (carried from 2.x by the
# migration); anything else answers 400, so a typo is not stored silently. The other names are those the 2.x answer
# to GET /users/me carries (observed at the API, 2026-10-28).
PREF_NAMES = frozenset(("limit_nb", "orderby", "sort", "lang", "always_show_owned", "append_pdfs", "cjk_fonts",
                        "disable_shortcuts", "display_mode", "entrypoint", "inc_files_pdf", "scheduler_layout",
                        "show_weekends", "theme_variant", "uploads_layout", "use_isodate", "use_markdown",
                        "time_zone"))       # D.5152: the person's own time zone, an IANA name; blank or null clears it
PREF_PREFIXES = ("scope_", "sc_", "notif_", "pdf_")
PREF_INT = frozenset(("limit_nb",))
# Task 713: a person's limit_nb stops where 2.x's does. 2.x keeps it in users.limit_nb, an unsigned
# tinyint, so it holds 0 to 255 and a larger number fails there; here it takes 1 to 255 and answers 400
# outside that, so a list limit set on 3.x is always one 2.x could hold.
LIMIT_NB_MAX = 255


def limit_nb(v):
    """A person's limit_nb, as stored: a whole number from 1 to LIMIT_NB_MAX, or 400."""
    n = _int(v, "limit_nb")
    if n < 1 or n > LIMIT_NB_MAX:
        raise errors.bad("Incorrect value for limit_nb: 1 to %d" % LIMIT_NB_MAX)
    return n


def _int(v, name):
    try:
        return int(v)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for %s" % name)


def _flag(v, name):
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off"):
        return False
    raise errors.bad("Incorrect value for %s" % name)


def _writer(p):
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")


def _team_id(p, team):
    return p.team_id if str(team) == "current" else _int(team, "team")


# ----------------------------------------------------------------------------------------- teams
def may_rename(tx, p, team_id):
    """A sysadmin, or an active owner or administrator of the team."""
    if p.is_sysadmin:
        return True
    return bool(tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t AND NOT is_archived "
                       "AND (is_admin OR is_owner)", u=p.user_id, t=int(team_id)))


def check_team_name(tx, name, team_id=None):
    """The trimmed name, or errors.bad with a plain message: blank, longer than TEAM_NAME_MAX, or another team's
    name ignoring case. Takes the team-name lock, so call it in the transaction that writes the name."""
    nv = ("" if name is None else str(name)).strip()
    if not nv:
        raise errors.bad(NAME_BLANK)
    if len(nv) > TEAM_NAME_MAX:
        raise errors.bad(NAME_LONG % len(nv))
    tx.val(NAME_LOCK)
    if tx.val("SELECT 1 FROM oap.teams WHERE lower(name) = lower(:n) AND id IS DISTINCT FROM :t", n=nv, t=team_id):
        raise errors.bad(NAME_TAKEN)
    return nv


def patch_team(tx, p, actor, team, body):
    _writer(p)
    team_id = _team_id(p, team)
    row = tx.one("SELECT * FROM oap.teams WHERE id = :t FOR UPDATE", t=team_id)
    if row is None:
        raise errors.not_found()
    body = body or {}
    if not p.is_sysadmin and team_id not in p.admin_teams:
        if "name" in body and set(body) <= {"name", "id"}:
            if not may_rename(tx, p, team_id):      # an owner who is not an administrator may still rename
                raise errors.forbidden(NAME_NOT_YOURS)
        else:
            raise errors.forbidden("Only an admin of that team can change its settings.")
    _locked_refused(tx, body, LOCKED_TEAM_FIELDS)
    changes = []
    for k, v in body.items():
        if k == "id":
            continue
        if k not in TEAM_COLUMNS:
            raise errors.bad("Incorrect value for %s: not a team setting" % k)
        if k in TEAM_SYSADMIN_ONLY and not p.is_sysadmin:
            raise errors.forbidden("Only a sysadmin can change a team's %s." % k)
        if k in TEAM_BOOL:
            nv = _flag(v, k)
        elif k in TEAM_INT:
            nv = _int(v, k)
            if nv < 0:
                raise errors.bad("Incorrect value for %s" % k)
        else:
            nv = None if v is None else str(v)
            if k == "name":
                nv = check_team_name(tx, nv, team_id)
        if nv != row[k]:
            changes.append((k, row[k], nv))
    for col, old, new in changes:
        tx.run("UPDATE oap.teams SET %s = :v WHERE id = :t" % ident(col, TEAM_COLUMNS), v=new, t=team_id)
        if col == "name":           # #152 R3: a rename is its own audit category, old and new name
            audit.write(tx, actor, "team.rename", team_id=team_id, target="name", old=old, new=new)
        else:
            audit.write(tx, actor, "team.update", team_id=team_id, target=col, old=old, new=new)
    return P._team_shape(tx.one("SELECT * FROM oap.teams WHERE id = :t", t=team_id))


def delete_team(tx, p, actor, team):
    """Delete a team. As in 2.x: refused with 400 while the team has members or records."""
    _writer(p)
    if not p.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can delete a team.")
    team_id = _int(team, "team")
    row = tx.one("SELECT id, name FROM oap.teams WHERE id = :t FOR UPDATE", t=team_id)
    if row is None:
        raise errors.not_found()
    busy = tx.val("SELECT EXISTS (SELECT 1 FROM oap.memberships WHERE team_id = :t) "
                  "OR EXISTS (SELECT 1 FROM oap.records WHERE team_id = :t)", t=team_id)
    if busy:
        raise errors.bad("The team is not empty! Aborting deletion!")
    # Keys and sessions bound to the team go with it (ON DELETE CASCADE); history keeps the id.
    tx.run("DELETE FROM oap.teams WHERE id = :t", t=team_id)
    audit.write(tx, actor, "team.delete", team_id=team_id, target="team", old=row["name"])


# ---------------------------------------------------------------------------------- team groups
def _group_shape(tx, g):
    users = tx.all("SELECT u.id, u.firstname, u.lastname FROM oap.team_group_members gm JOIN oap.users u "
                   "ON u.id = gm.user_id WHERE gm.group_id = :g ORDER BY u.lastname, u.firstname, u.id", g=g["id"])
    return {"id": g["id"], "name": g["name"], "team": g["team_id"],
            "users": [{"userid": u["id"], "fullname": ("%s %s" % (u["firstname"], u["lastname"])).strip()}
                      for u in users]}


def list_groups(tx, p, team):
    team_id = _team_id(p, team)
    if team_id not in p.member_teams and not p.is_sysadmin and not p.site_scope and not p.reads_teams:
        raise errors.forbidden("You are not a member of that team.")
    groups = [_group_shape(tx, g) for g in tx.all("SELECT * FROM oap.team_groups WHERE team_id = :t "
                                                  "ORDER BY name, id", t=team_id)]
    # Reproduced from 2.x: it answers an object keyed by group id, and [] when there is none.
    return {str(g["id"]): g for g in groups} if groups else []


def _admin_of(p, team_id):
    if team_id not in p.admin_teams and not p.is_sysadmin:
        raise errors.forbidden("Only an admin of that team can change its groups.")


def create_group(tx, p, actor, team, body):
    _writer(p)
    team_id = _team_id(p, team)
    if not tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=team_id):
        raise errors.not_found()
    _admin_of(p, team_id)
    name = str((body or {}).get("name") or "").strip()
    if not name:
        raise errors.bad("Incorrect value for name: it is empty")
    gid = tx.val("INSERT INTO oap.team_groups (team_id, name) VALUES (:t, :n) RETURNING id", t=team_id, n=name)
    audit.write(tx, actor, "group.create", team_id=team_id, target="name", new=name, detail={"group_id": gid})
    return gid


def _group(tx, p, team, group_id):
    team_id = _team_id(p, team)
    g = tx.one("SELECT * FROM oap.team_groups WHERE id = :g AND team_id = :t FOR UPDATE", g=group_id, t=team_id)
    if g is None:
        raise errors.not_found()
    _admin_of(p, team_id)
    return g


def patch_group(tx, p, actor, team, group_id, body):
    """Change a group. As in 2.x: {name} renames; {userid, how: add|rm} changes membership; 'action' is ignored."""
    _writer(p)
    g = _group(tx, p, team, group_id)
    body = body or {}
    did = False
    if "name" in body:
        name = str(body.get("name") or "").strip()
        if not name:
            raise errors.bad("Incorrect value for name: it is empty")
        if name != g["name"]:
            tx.run("UPDATE oap.team_groups SET name = :n WHERE id = :g", n=name, g=group_id)
            audit.write(tx, actor, "group.update", team_id=g["team_id"], target="name", old=g["name"], new=name,
                        detail={"group_id": group_id})
        did = True
    if "userid" in body or "how" in body:
        uid = _int(body.get("userid"), "userid")
        how = str(body.get("how") or "")
        if how not in ("add", "rm"):
            raise errors.bad("Incorrect value for how: add or rm")
        if how == "add":
            if not tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=uid, t=g["team_id"]):
                raise errors.bad("Incorrect value for userid: not a member of the group's team")
            n = tx.run("INSERT INTO oap.team_group_members (group_id, user_id) VALUES (:g, :u) ON CONFLICT DO NOTHING",
                       g=group_id, u=uid)
        else:
            n = tx.run("DELETE FROM oap.team_group_members WHERE group_id = :g AND user_id = :u", g=group_id, u=uid)
        if n:
            audit.write(tx, actor, "group.member_" + how, team_id=g["team_id"], target="userid", new=uid,
                        detail={"group_id": group_id})
        did = True
    if not did:
        raise errors.bad("Nothing to change: send name, or userid with how")
    return _group_shape(tx, tx.one("SELECT * FROM oap.team_groups WHERE id = :g", g=group_id))


def delete_group(tx, p, actor, team, group_id):
    _writer(p)
    g = _group(tx, p, team, group_id)
    tx.run("DELETE FROM oap.record_access WHERE principal = 'g' AND principal_id = :g", g=group_id)
    tx.run("DELETE FROM oap.team_groups WHERE id = :g", g=group_id)
    audit.write(tx, actor, "group.delete", team_id=g["team_id"], target="name", old=g["name"],
                detail={"group_id": group_id})


# ---------------------------------------------------------------------------------- team tags
def _team_tag(tx, p, team, tag_id):
    team_id = _team_id(p, team)
    t = tx.one("SELECT * FROM oap.tags WHERE id = :id AND team_id = :t FOR UPDATE", id=tag_id, t=team_id)
    if t is None:
        raise errors.not_found()
    if team_id not in p.admin_teams and not p.is_sysadmin:
        raise errors.forbidden("Only an admin of that team can change its tags.")
    return t


def patch_team_tag(tx, p, actor, team, tag_id, body):
    """Rename a team tag ({tag}). Renaming onto an existing tag is refused and changes nothing: a merge cannot be undone."""
    _writer(p)
    t = _team_tag(tx, p, team, tag_id)
    new = str((body or {}).get("tag") or "").strip()
    if not new:
        raise errors.bad("Incorrect value for tag: it is empty")
    if new == t["tag"]:
        return {"id": tag_id, "tag": new, "team": t["team_id"]}
    if tx.val("SELECT 1 FROM oap.tags WHERE team_id = :t AND tag = :g", t=t["team_id"], g=new):
        raise errors.bad("Incorrect value for tag: that tag already exists")
    rids = [r["rid"] for r in tx.all("SELECT rid FROM oap.record_tags WHERE tag_id = :id", id=tag_id)]
    tx.run("UPDATE oap.tags SET tag = :g WHERE id = :id", g=new, id=tag_id)
    audit.write(tx, actor, "tag.update", team_id=t["team_id"], target="tag", old=t["tag"], new=new,
                detail={"tag_id": tag_id, "records": len(rids)})
    for rid in rids:
        S.refresh_search(tx, rid)
    return {"id": tag_id, "tag": new, "team": t["team_id"]}


def delete_team_tag(tx, p, actor, team, tag_id):
    _writer(p)
    t = _team_tag(tx, p, team, tag_id)
    rids = [r["rid"] for r in tx.all("SELECT rid FROM oap.record_tags WHERE tag_id = :id", id=tag_id)]
    tx.run("DELETE FROM oap.tags WHERE id = :id", id=tag_id)
    audit.write(tx, actor, "tag.delete", team_id=t["team_id"], target="tag", old=t["tag"],
                detail={"tag_id": tag_id, "records": len(rids)})
    for rid in rids:
        S.refresh_search(tx, rid)


# ----------------------------------------------------------------------------------------- users
def _user(tx, uid, lock=False):
    r = tx.one("SELECT * FROM oap.users WHERE id = :u AND deleted_at IS NULL" + (" FOR UPDATE" if lock else ""), u=uid)
    if r is None:
        raise errors.not_found()
    return r


def _shared_admin_team(tx, p, uid):
    return tx.val("SELECT team_id FROM oap.memberships WHERE user_id = :u AND team_id = ANY(CAST(:t AS int[])) "
                  "ORDER BY team_id LIMIT 1", u=uid, t=sorted(p.admin_teams))


def _membership_team(tx, p, body, uid, link=False):
    """The team a membership action names. link: the action adds the person to the team or removes them from it, which
    also needs the right to manage team memberships (#103 R122)."""
    team = body.get("team")
    if team in (None, ""):
        raise errors.bad("Incorrect value for team")
    team_id = _team_id(p, team)
    if not tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=team_id):
        raise errors.bad("Incorrect value for team: no such team")
    if not p.is_sysadmin and team_id not in p.admin_teams:
        raise errors.forbidden(LINK_REFUSED if link else "Only an admin of that team can change its members.")
    if link and not p.is_sysadmin and not _holds_link_right(tx, p):
        raise errors.forbidden(LINK_REFUSED)
    return team_id


# #103 R122 (John Jones, Home 1380 q732, 2026-12-10): adding a person to a team or removing them from one is a site
# administrator's act, or that of an administrator of the team who holds the right to manage team memberships
# (can_manage_users2teams), as on 2.x. The right is read at each request, so one just removed is refused at once. It gives
# nothing else: a team administrator's role, archive and owner changes never needed it, and it never reaches a team the
# holder does not administer.
LINK_ACTIONS = frozenset(("add", "unreference"))
LINK_REFUSED = ("Only a site administrator, or an administrator of that team who holds the right to manage team "
                "memberships, can add people to it or remove them from it.")


def _holds_link_right(tx, p):
    return p.user_id is not None and bool(tx.val(
        "SELECT can_manage_users2teams FROM oap.users WHERE id = :u AND deleted_at IS NULL", u=p.user_id))


def _may_link(tx, p, action, body):
    """Whether a non-site-administrator may reach a person they share no administered team with, for one add or
    unreference: only as an administrator of the named team who holds the right (the action checks it again)."""
    if action not in LINK_ACTIONS or not _holds_link_right(tx, p):
        return False
    try:
        return _team_id(p, body.get("team")) in p.admin_teams
    except errors.OAPError:
        return False


# A person's own name and email address change only when the site allows it (allow_users_change_identity,
# 0 by default, as on 2.x). A sysadmin may still change anyone's, their own included. The email address
# is a sysadmin's change in any case, so the setting governs the two names.
IDENTITY = frozenset(("firstname", "lastname"))


def _may_change_identity(tx, p, is_self):
    from . import config as CFG
    if is_self and not p.is_sysadmin and not CFG.flag(tx, "allow_users_change_identity"):
        raise errors.forbidden("This site does not let people change their own name or email address.",
                               "Ask a site administrator to change it.")


REFUSE_REASON_MOST = 500


def refuse_account(tx, p, actor, user, body):
    """#103 R113 (1), (2), (5): a site administrator refuses an account; it can't sign in from then on, its sessions end at
    their next request, and the person is told only that they can't sign in. Nobody refuses their own account, and a team
    administrator can't. The refusal is one audit row: who refused it, whose account, the old and new approval and the
    reason, if one is given. Approving it again is the validate action."""
    _writer(p)
    if not p.is_sysadmin:
        raise errors.forbidden("Only a site administrator can refuse an account.")
    try:
        uid = int(user)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for user")
    if uid == p.user_id:
        raise errors.forbidden(NOT_FOR_OWN_ACCOUNT)
    body = body if isinstance(body, dict) else {}
    if set(body) - {"reason"}:
        raise errors.bad("Incorrect value: only reason can be given")
    reason = body.get("reason")
    if reason is not None and (not isinstance(reason, str) or len(reason) > REFUSE_REASON_MOST):
        raise errors.bad("Incorrect value for reason: text, at most %d characters" % REFUSE_REASON_MOST)
    row = _user(tx, uid, lock=True)
    tx.run("UPDATE oap.users SET validated = false WHERE id = :u", u=uid)
    tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE user_id = :u AND revoked_at IS NULL", u=uid)
    detail = {"userid": uid}
    if reason and reason.strip():
        detail["reason"] = reason.strip()
    audit.write(tx, actor, "user.refuse", target="validated", old=bool(row["validated"]), new=False, detail=detail)
    LA.check_after(tx, bool(row["is_sysadmin"]))   # #103 R113 (6): refusing the last administrator is refused, nothing changes
    return {"userid": uid, "validated": False}


def patch_user(tx, p, actor, user, body):
    """Change a user: fields, or one membership action (add, unreference, patchuser2team, validate,
    archive, unarchive). Answers the user as GET /users/{id} shows it to the caller."""
    _writer(p)
    uid = p.user_id if str(user) == "me" else _int(user, "user")
    row = _user(tx, uid, lock=True)
    body = dict(body or {})
    action = body.pop("action", None)
    is_self = uid == p.user_id
    admin_team = None if (p.is_sysadmin or is_self) else _shared_admin_team(tx, p, uid)
    if not (p.is_sysadmin or is_self or admin_team or _may_link(tx, p, str(action or ""), body)):
        raise errors.forbidden(LINK_REFUSED) if str(action or "") in LINK_ACTIONS else errors.forbidden()

    if action not in (None, ""):
        _user_action(tx, p, actor, uid, row, str(action), body)
        return _answer(tx, p, uid, is_self)
    _locked_refused(tx, body, LOCKED_USER_FIELDS)

    cols, prefs, reads, cleared = [], {}, {}, set()
    for k, v in body.items():
        if k in ("userid", "id"):
            continue
        if k in USER_SELF:
            if not (is_self or p.is_sysadmin):
                raise errors.forbidden("Only the person or a sysadmin can change %s." % k)
            nv = None if v in (None, "") and k == "orcid" else ("" if v is None else str(v).strip())
            if k == "orcid" and nv is not None and not _orcid_ok(nv):
                raise errors.bad("Incorrect value for orcid")
            if k in IDENTITY and nv != row[k]:
                _may_change_identity(tx, p, is_self)
            cols.append((k, nv))
        elif k in USER_SYSADMIN:
            if not p.is_sysadmin:
                raise errors.forbidden("Only a sysadmin can change %s." % k)
            if k in USER_BOOL:
                nv = _flag(v, k)
                if k == "is_sysadmin" and is_self and not nv:
                    raise errors.bad("A sysadmin cannot remove their own sysadmin right.")
            elif k == "valid_until":
                try:
                    nv = None if v in (None, "") else timefmt.parse_date(v)
                except ValueError:
                    raise errors.bad("Incorrect value for valid_until")
            elif k == "email":
                nv = str(v or "").strip()
                if "@" not in nv[1:]:
                    raise errors.bad("Incorrect value for email")
                if tx.val("SELECT 1 FROM oap.users WHERE email = :e AND id <> :u", e=nv, u=uid):
                    raise errors.bad("A user with that email exists already.")
            else:
                nv = None if v in (None, "") else str(v)
            if is_self and k in OWN_ACCOUNT_REFUSED and nv != row[k]:
                raise errors.forbidden(NOT_FOR_OWN_ACCOUNT)
            cols.append((k, nv))
        elif k in ("default_read", "default_write"):
            if not is_self:
                raise errors.forbidden("Only the person can change their default permissions.")
            reads[k] = _default_perm(k, v)
        elif k in PREF_NAMES or k.startswith(PREF_PREFIXES) or k in (row["prefs"] or {}):
            if not is_self:
                raise errors.forbidden("Only the person can change their preferences.")
            if k == "time_zone":
                try:
                    z = timefmt.valid_zone(v)
                except ValueError:
                    raise errors.bad("Incorrect value for time_zone: a time zone name such as America/Chicago")
                if z is None:
                    cleared.add(k)          # blank or null: back to the installation's time zone
                else:
                    prefs[k] = z
            elif k in PREF_INT and v is None:
                cleared.add(k)              # null removes the preference, so the list goes back to having no limit
            elif k in PREF_INT:
                prefs[k] = limit_nb(v)
            else:
                prefs[k] = v
        else:
            raise errors.bad("Incorrect value for %s: not a user field" % k)

    team_for_audit = p.team_id if is_self else (admin_team or None)
    touched_admin = bool(row["is_sysadmin"]) and any(c in ("is_sysadmin", "valid_until", "validated") for c, _v in cols)
    for col, nv in cols:
        old = row[col]
        if hasattr(old, "isoformat") and nv is not None and not isinstance(nv, str):
            same = old == nv
        else:
            same = (old == nv) or (str(old) if old is not None else None) == (str(nv) if nv is not None else None)
        if same:
            continue
        tx.run("UPDATE oap.users SET %s = :v WHERE id = :u" % ident(col, USER_COLUMNS), v=nv, u=uid)
        audit.write(tx, actor, "user.update", team_id=team_for_audit, target=col, old=old, new=nv,
                    detail={"userid": uid})
        if col == "valid_until":
            standing.warn_due(tx)          # #103 R113 (4): a new end date within 30 days is warned of at once
    LA.check_after(tx, touched_admin)          # R92 (2): one active administrator with no end date always remains
    if prefs or cleared & set(row["prefs"] or {}):
        cur = dict(row["prefs"] or {})
        for k, v in prefs.items():
            if cur.get(k) != v:
                audit.write(tx, actor, "user.update", team_id=team_for_audit, target="prefs." + k, old=cur.get(k),
                            new=v, detail={"userid": uid})
                cur[k] = v
        for k in sorted(cleared & set(cur)):
            audit.write(tx, actor, "user.update", team_id=team_for_audit, target="prefs." + k, old=cur.pop(k), detail={"userid": uid})
        tx.run("UPDATE oap.users SET prefs = CAST(:p AS jsonb) WHERE id = :u", p=jsonb(cur), u=uid)
    for k, (base, lists) in reads.items():
        old = json.dumps(dict(row[k] or {}, base=row[k + "_base"]), sort_keys=True)
        new = json.dumps(dict(lists, base=base), sort_keys=True)
        if old != new:
            tx.run("UPDATE oap.users SET %s = :b, %s = CAST(:l AS jsonb) WHERE id = :u"
                   % (ident(k + "_base", DEFAULT_PERM_COLUMNS), ident(k, DEFAULT_PERM_COLUMNS)),
                   b=base, l=jsonb(lists), u=uid)
            audit.write(tx, actor, "user.update", team_id=team_for_audit, target=k, old=old, new=new,
                        detail={"userid": uid})
    return _answer(tx, p, uid, is_self)


def _answer(tx, p, uid, is_self):
    """The user after the change. Not through get_user: a team admin who has just removed the
    person from their team would no longer be allowed to read them."""
    if is_self:
        return P.get_user(tx, p, "me")
    return P._user_shape(tx, _user(tx, uid))


def _orcid_ok(v):
    import re
    return bool(re.fullmatch(r"\d{4}-\d{4}-\d{4}-\d{3}[\dX]", v))


def _default_perm(name, v):
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except ValueError:
            raise errors.bad("Incorrect value for %s: JSON text" % name)
    if not isinstance(v, dict):
        raise errors.bad("Incorrect value for %s" % name)
    base = _int(v.get("base", 30), name + ".base")
    if base not in (10, 20, 30, 40, 50):
        raise errors.bad("Incorrect value for %s.base" % name)
    lists = {}
    for k in ("teams", "users", "teamgroups"):
        vals = v.get(k) or []
        if not isinstance(vals, list):
            raise errors.bad("Incorrect value for %s.%s" % (name, k))
        lists[k] = [_int(x, "%s.%s" % (name, k)) for x in vals]
    return base, lists


def _user_action(tx, p, actor, uid, row, action, body):
    if action == "add":
        team_id = _membership_team(tx, p, body, uid, link=True)
        if tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t) ON CONFLICT DO NOTHING",
                  u=uid, t=team_id):
            audit.write(tx, actor, "membership.add", team_id=team_id, target="team", new=team_id,
                        detail={"userid": uid})
    elif action == "unreference":
        team_id = _membership_team(tx, p, body, uid, link=True)
        was = LA.was_admin(tx, uid)
        if tx.val("SELECT count(*) FROM oap.memberships WHERE user_id = :u", u=uid) <= 1 and \
                tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=uid, t=team_id):
            raise errors.bad("A user must stay in at least one team.")
        if tx.run("DELETE FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=uid, t=team_id):
            tx.run("DELETE FROM oap.team_group_members gm USING oap.team_groups g WHERE g.id = gm.group_id "
                   "AND g.team_id = :t AND gm.user_id = :u", t=team_id, u=uid)
            audit.write(tx, actor, "membership.remove", team_id=team_id, target="team", old=team_id,
                        detail={"userid": uid})
            LA.check_after(tx, was)
        else:
            raise errors.bad("Incorrect value for team: the user is not a member")
    elif action == "patchuser2team":
        team_id = _membership_team(tx, p, body, uid)
        target = str(body.get("target") or "")
        if target not in MEMBERSHIP_TARGETS:
            raise errors.bad("Incorrect value for target: is_admin, is_owner or is_archived")
        content = _flag(body.get("content"), "content")
        was = LA.was_admin(tx, uid)
        m = tx.one("SELECT * FROM oap.memberships WHERE user_id = :u AND team_id = :t FOR UPDATE", u=uid, t=team_id)
        if m is None:
            raise errors.bad("Incorrect value for team: the user is not a member")
        if m[target] != content:
            tx.run("UPDATE oap.memberships SET %s = :c WHERE user_id = :u AND team_id = :t"
                   % ident(target, MEMBERSHIP_TARGETS),
                   c=content, u=uid, t=team_id)
            audit.write(tx, actor, "membership.update", team_id=team_id, target=target, old=m[target], new=content,
                        detail={"userid": uid})
            if target == "is_archived":
                _sync_archived(tx, uid)
                LA.check_after(tx, was)
    elif action == "validate":
        # #103 R113 (1): only a site administrator approves an account (a team administrator can't, by any route), and
        # nobody approves their own
        if not p.is_sysadmin:
            raise errors.forbidden("Only a site administrator can approve an account.")
        if uid == p.user_id:
            raise errors.forbidden(NOT_FOR_OWN_ACCOUNT)
        if not row["validated"]:
            tx.run("UPDATE oap.users SET validated = true WHERE id = :u", u=uid)
            audit.write(tx, actor, "user.update", target="validated", old=False, new=True, detail={"userid": uid})
    elif action in ("archive", "unarchive"):
        # Archiving is per membership; without team, every team the caller
        # administers (all of the user's teams for a sysadmin). users.archived_at follows.
        want = action == "archive"
        was = LA.was_admin(tx, uid)
        if uid == p.user_id and want:
            raise errors.forbidden("You cannot archive yourself.")
        if body.get("team") not in (None, ""):
            teams = [_membership_team(tx, p, body, uid)]
        else:
            teams = [r["team_id"] for r in tx.all("SELECT team_id FROM oap.memberships WHERE user_id = :u", u=uid)
                     if p.is_sysadmin or r["team_id"] in p.admin_teams]
        if not teams:
            raise errors.forbidden()
        for t in teams:
            if tx.run("UPDATE oap.memberships SET is_archived = :a WHERE user_id = :u AND team_id = :t "
                      "AND is_archived <> :a", a=want, u=uid, t=t):
                audit.write(tx, actor, "membership.update", team_id=t, target="is_archived", old=not want, new=want,
                            detail={"userid": uid})
        _sync_archived(tx, uid)
        LA.check_after(tx, was and want)
    else:
        raise errors.bad("Incorrect value for action")


def _sync_archived(tx, uid):
    """users.archived_at is set while every membership is archived, and cleared otherwise."""
    tx.run("UPDATE oap.users SET archived_at = CASE WHEN NOT EXISTS (SELECT 1 FROM oap.memberships m "
           "WHERE m.user_id = :u AND NOT m.is_archived) THEN coalesce(archived_at, now()) ELSE NULL END "
           "WHERE id = :u", u=uid)


def delete_user(tx, p, actor, user):
    """Delete a user (sysadmin). Soft: the account is marked deleted, its keys revoked, its
    sessions ended and its memberships removed, so history keeps naming who did what. Refused
    while the user owns records (400)."""
    _writer(p)
    if not p.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can delete a user.")
    uid = _int(user, "user")
    if uid == p.user_id:
        raise errors.bad("You cannot delete yourself.")
    row = _user(tx, uid, lock=True)
    was = bool(row["is_sysadmin"])
    if tx.val("SELECT 1 FROM oap.records WHERE owner_id = :u AND state <> 3 LIMIT 1", u=uid):
        raise errors.bad("This user owns records: move or delete them first.")
    tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE user_id = :u AND revoked_at IS NULL", u=uid)
    tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE user_id = :u AND revoked_at IS NULL", u=uid)
    tx.run("DELETE FROM oap.team_group_members WHERE user_id = :u", u=uid)
    tx.run("DELETE FROM oap.memberships WHERE user_id = :u", u=uid)
    tx.run("UPDATE oap.users SET deleted_at = now() WHERE id = :u", u=uid)
    audit.write(tx, actor, "user.delete", target="email", old=row["email"], detail={"userid": uid})
    LA.check_after(tx, was)
