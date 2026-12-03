# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Archiving or restoring a whole team in one action (POST /api/v2/oap/teams/{team_id}/archive).

Archive sets every record of the team that is neither archived nor deleted to archived (state 2),
archives every active membership in it and hides the team. Restore puts all three back exactly as
they were before: the archive remembers each record it changed with its earlier state, each
membership it changed, and the team's earlier visibility (oap.team_archives and its two item
tables). A record that was already archived or deleted before the archive is not touched by it, so
it is still archived or deleted after the restore; a team that was already hidden stays hidden. A
restore puts back only what is still as the archive left it: a record somebody has changed since is
left as it now is.

Sysadmin only, whatever the sysadmin's own role in the team; the team's exact name typed as
confirm. Nothing is ever deleted. One audit event for the action, plus one for each record and each
membership changed, all in the caller's transaction. A call that finds nothing to change (a second
archive, or a restore with no archive open) changes nothing and writes nothing.

A person whose memberships are all archived is archived as an account too (users.archived_at), as
when each membership is archived one at a time, and is unarchived by the restore. A sysadmin
account is never archived this way: archiving one team must not lock a site administrator out of
the site, and out of the restore."""
from .. import errors
from ..audit import writer as audit

ACTIONS = ("archive", "restore")
ARCHIVED, DELETED = 2, 3


def _sync_accounts(tx, user_ids):
    """users.archived_at is set while every membership is archived and cleared otherwise; never for
    a sysadmin."""
    if user_ids:
        tx.run("UPDATE oap.users u SET archived_at = CASE WHEN NOT EXISTS (SELECT 1 FROM oap.memberships m "
               "WHERE m.user_id = u.id AND NOT m.is_archived) THEN coalesce(u.archived_at, now()) ELSE NULL END "
               "WHERE u.id = ANY(CAST(:u AS integer[])) AND NOT u.is_sysadmin", u=sorted(user_ids))


def _archive(tx, actor, team):
    tid = team["id"]
    arch = tx.one("SELECT id FROM oap.team_archives WHERE team_id = :t AND restored_at IS NULL FOR UPDATE", t=tid)
    opened = arch is None
    if opened:
        aid = tx.val("INSERT INTO oap.team_archives (team_id, prior_visible, archived_by) VALUES (:t, :v, :u) "
                     "RETURNING id", t=tid, v=bool(team["visible"]), u=actor.user_id)
    else:
        aid = arch["id"]
    records = tx.all("SELECT rid, id, kind_id, state FROM oap.records WHERE team_id = :t AND state NOT IN (:a, :d) "
                     "ORDER BY rid FOR UPDATE", t=tid, a=ARCHIVED, d=DELETED)
    for r in records:
        tx.run("UPDATE oap.records SET state = :a WHERE rid = :rid", a=ARCHIVED, rid=r["rid"])
        tx.run("INSERT INTO oap.team_archive_records (archive_id, rid, prior_state) VALUES (:x, :rid, :s) "
               "ON CONFLICT (archive_id, rid) DO NOTHING", x=aid, rid=r["rid"], s=r["state"])
        audit.write(tx, actor, "record.update", kind_id=r["kind_id"], record_id=r["id"], rid=r["rid"], team_id=tid,
                    target="state", old=r["state"], new=ARCHIVED, detail={"team_archive": aid})
    members = [m["user_id"] for m in tx.all("SELECT user_id FROM oap.memberships WHERE team_id = :t AND NOT is_archived "
                                            "ORDER BY user_id FOR UPDATE", t=tid)]
    for uid in members:
        tx.run("UPDATE oap.memberships SET is_archived = true WHERE user_id = :u AND team_id = :t", u=uid, t=tid)
        tx.run("INSERT INTO oap.team_archive_memberships (archive_id, user_id) VALUES (:x, :u) "
               "ON CONFLICT (archive_id, user_id) DO NOTHING", x=aid, u=uid)
        audit.write(tx, actor, "membership.update", team_id=tid, target="is_archived", old=False, new=True,
                    detail={"userid": uid, "team_archive": aid})
    _sync_accounts(tx, members)
    hid = bool(team["visible"])
    if hid:
        tx.run("UPDATE oap.teams SET visible = false WHERE id = :t", t=tid)
    return aid, opened, len(records), len(members), hid


def _restore(tx, actor, team):
    tid = team["id"]
    arch = tx.one("SELECT id, prior_visible FROM oap.team_archives WHERE team_id = :t AND restored_at IS NULL "
                  "FOR UPDATE", t=tid)
    if arch is None:
        return None, False, 0, 0, False
    aid = arch["id"]
    records = tx.all("SELECT r.rid, r.id, r.kind_id, x.prior_state FROM oap.team_archive_records x "
                     "JOIN oap.records r ON r.rid = x.rid WHERE x.archive_id = :x AND r.team_id = :t AND r.state = :a "
                     "ORDER BY r.rid FOR UPDATE OF r", x=aid, t=tid, a=ARCHIVED)
    for r in records:
        tx.run("UPDATE oap.records SET state = :s WHERE rid = :rid", s=r["prior_state"], rid=r["rid"])
        audit.write(tx, actor, "record.update", kind_id=r["kind_id"], record_id=r["id"], rid=r["rid"], team_id=tid,
                    target="state", old=ARCHIVED, new=r["prior_state"], detail={"team_restore": aid})
    members = [m["user_id"] for m in tx.all(
        "SELECT m.user_id FROM oap.team_archive_memberships x JOIN oap.memberships m ON m.user_id = x.user_id "
        "AND m.team_id = :t WHERE x.archive_id = :x AND m.is_archived ORDER BY m.user_id FOR UPDATE OF m",
        x=aid, t=tid)]
    for uid in members:
        tx.run("UPDATE oap.memberships SET is_archived = false WHERE user_id = :u AND team_id = :t", u=uid, t=tid)
        audit.write(tx, actor, "membership.update", team_id=tid, target="is_archived", old=True, new=False,
                    detail={"userid": uid, "team_restore": aid})
    _sync_accounts(tx, members)
    shown = bool(arch["prior_visible"]) and not team["visible"]
    if shown:
        tx.run("UPDATE oap.teams SET visible = true WHERE id = :t", t=tid)
    tx.run("UPDATE oap.team_archives SET restored_at = now(), restored_by = :u WHERE id = :x",
           u=actor.user_id, x=aid)
    return aid, True, len(records), len(members), shown


def run(tx, p, actor, team_id, body):
    """Archive or restore team_id. Answers the counts changed."""
    if not p.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can archive or restore a whole team.")
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    body = body if isinstance(body, dict) else {}
    team = tx.one("SELECT id, name, visible FROM oap.teams WHERE id = :t FOR UPDATE", t=team_id)
    if team is None:
        raise errors.not_found()
    action = str(body.get("action") or "")
    if action not in ACTIONS:
        raise errors.bad("Incorrect value for action: archive or restore")
    if str(body.get("confirm") or "") != team["name"]:
        raise errors.bad("Type the team's name in confirm to %s it." % action)
    step = _archive if action == "archive" else _restore
    from ..people import lastadmin
    members_admin = action == "archive" and bool(tx.val(
        "SELECT 1 FROM oap.memberships m JOIN oap.users u ON u.id = m.user_id WHERE m.team_id = :t AND u.is_sysadmin LIMIT 1",
        t=team_id))
    aid, acted, records, memberships, visibility = step(tx, actor, team)
    lastadmin.check_after(tx, members_admin)         # R92 (2): archiving this team's memberships can't leave no administrator
    if acted or records or memberships or visibility:
        after = (action == "restore") if visibility else bool(team["visible"])
        audit.write(tx, actor, "team." + action, team_id=team_id, target="visible", old=team["visible"], new=after,
                    detail={"team_name": team["name"], "archive": aid, "records": records,
                            "memberships": memberships, "visibility": 1 if visibility else 0})
    return {"action": action, "team_id": team_id, "records": records, "memberships": memberships,
            "visibility": 1 if visibility else 0}
