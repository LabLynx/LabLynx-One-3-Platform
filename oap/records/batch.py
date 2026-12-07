# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: begin compatibility-api - describes the Compatibility API's /batch, whose lists are the Compatibility API's names (Charter Article 8)
"""Many records at once: batch actions (POST /batch), a team's counts and the demo purge.

Batch actions (team admin of the current team): the records chosen are the experiments and resources of
the caller's current team, not deleted, that match ANY of the lists sent (the lists combine with OR):
experiments_categories[] and experiments_status[] select experiments by category or status;
items_types[] and items_status[] select resources by category (the 2.x name for a resource's
category) or status; tags[] selects records of either kind carrying one of those tag ids; users[]
selects records of either kind those people own. 2.x's own lists are taken as well, each for one
kind: experiments_tags[] and items_tags[] (tag ids), users_experiments[] and users_resources[] (owners), and
items_categories[], the newer name of items_types[].
Its two template lists (users_experiments_templates[], users_resources_templates[]) are accepted empty and
refused with a reason when they name anyone: a batch here changes experiments and resources only. Besides the field
and state actions, updateowner (userid, team) gives every record chosen a new owner who is a member of that team;
destroy deletes them and restore brings deleted ones back (restore chooses among deleted records only); setcanread and
setcanwrite (can: the teams, teamgroups and users lists as JSON; can_base) replace who may read or write each one, a
base the site does not allow refused before anything changes (reproduced). The action is applied to each, each change is
audited on its own, and the whole batch is one transaction: one refusal undoes all of it. A locked
record among those chosen refuses every action but the four lock actions, before anything changes:
a team admin unlocks first, as on one record. The answer is 201 with the number of records changed in the id position of Location (reproduced).
"""
# oap-vocabulary: end
import json
import re

from .. import db, errors, timefmt
from ..perms import engine
from ..audit import writer as audit
from . import kinds as K
from . import service as S
from . import subs

BATCH_ACTIONS = frozenset(("forcelock", "forceunlock", "lock", "unlock", "archive", "unarchive", "updatecategory",
                           "updatestatus", "updatecanread", "updatecanwrite", "addtag", "delete", "destroy", "restore",
                           "updateowner", "setcanread", "setcanwrite"))
LOCK_ACTIONS = frozenset(("forcelock", "forceunlock", "lock", "unlock"))
_FIELD_OF = {"updatecategory": "category", "updatestatus": "status", "updatecanread": "canread",
             "updatecanwrite": "canwrite"}
# Who may read or write, set on every record chosen: the base and the lists (teams, user groups, people) replace what
# each record had. The base is checked against the site's settings once, before any record changes.
_SET_CAN = {"setcanread": "canread", "setcanwrite": "canwrite"}


def _ids(body, name):
    v = body.get(name, body.get(name + "[]"))
    if v in (None, ""):
        return []
    if not isinstance(v, list):
        v = [v]
    try:
        return sorted({int(x) for x in v})
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for %s: a list of ids" % name)


def _select(tx, team_id, body, states=(1, 2)):
    """[(kind_id, public id, locked)] of the records the lists choose, in a stable order. Restoring chooses among the
    deleted records (state 3); every other action among the records that are not deleted."""
    # oap-vocabulary: begin compatibility-api - the Compatibility API's /batch lists, in the Compatibility API's names (Charter Article 8)
    exp_cat, exp_st = _ids(body, "experiments_categories"), _ids(body, "experiments_status")
    it_cat, it_st = sorted(set(_ids(body, "items_types")) | set(_ids(body, "items_categories"))), _ids(body, "items_status")
    tags, users = _ids(body, "tags"), _ids(body, "users")
    exp_tags, it_tags = _ids(body, "experiments_tags"), _ids(body, "items_tags")
    exp_users, it_users = _ids(body, "users_experiments"), _ids(body, "users_resources")
    if _ids(body, "users_experiments_templates") or _ids(body, "users_resources_templates"):
        raise errors.bad("A batch action changes experiments and resources only: choose them, not templates")
    if not any((exp_cat, exp_st, it_cat, it_st, tags, users, exp_tags, it_tags, exp_users, it_users)):
        raise errors.bad("Choose the records: experiments_categories, experiments_status, items_types, "
                         "items_status, tags or users")
    # oap-vocabulary: end
    rows = tx.all("""
        SELECT r.kind_id, r.id, r.locked FROM oap.records r
         WHERE r.team_id = :t AND r.state = ANY(CAST(:states AS int[])) AND r.kind_id IN (1, 2)
           AND ((r.kind_id = 1 AND r.category_id = ANY(CAST(:ec AS int[])))
             OR (r.kind_id = 1 AND r.status_id = ANY(CAST(:es AS int[])))
             OR (r.kind_id = 2 AND r.category_id = ANY(CAST(:ic AS int[])))
             OR (r.kind_id = 2 AND r.status_id = ANY(CAST(:ist AS int[])))
             OR r.owner_id = ANY(CAST(:us AS int[]))
             OR (r.kind_id = 1 AND r.owner_id = ANY(CAST(:ue AS int[])))
             OR (r.kind_id = 2 AND r.owner_id = ANY(CAST(:ui AS int[])))
             OR EXISTS (SELECT 1 FROM oap.record_tags rt WHERE rt.rid = r.rid AND rt.tag_id = ANY(CAST(:tg AS int[])))
             OR (r.kind_id = 1 AND EXISTS (SELECT 1 FROM oap.record_tags rt WHERE rt.rid = r.rid
                                                                         AND rt.tag_id = ANY(CAST(:te AS int[]))))
             OR (r.kind_id = 2 AND EXISTS (SELECT 1 FROM oap.record_tags rt WHERE rt.rid = r.rid
                                                                         AND rt.tag_id = ANY(CAST(:ti AS int[])))))
         ORDER BY r.kind_id, r.id FOR UPDATE""", t=team_id, ec=exp_cat, es=exp_st, ic=it_cat, ist=it_st, us=users,
                  tg=tags, ue=exp_users, ui=it_users, te=exp_tags, ti=it_tags, states=list(states))
    return [(r["kind_id"], r["id"], r["locked"]) for r in rows]


def _set_lock(tx, p, actor, kind, row, locked):
    if bool(row["locked"]) == locked:
        return False
    if locked:
        tx.run("UPDATE oap.records SET locked = true, locked_by = :u, locked_at = now() WHERE rid = :rid",
               u=p.user_id, rid=row["rid"])
    else:
        tx.run("UPDATE oap.records SET locked = false, locked_by = NULL, locked_at = NULL WHERE rid = :rid",
               rid=row["rid"])
    audit.write(tx, actor, "record.lock", kind_id=kind.id, record_id=row["id"], rid=row["rid"],
                team_id=row["team_id"], target="locked", old="1" if row["locked"] else "0",
                new="1" if locked else "0", detail={"batch": True})
    return True


def _set_state(tx, actor, kind, row, state, category="record.update"):
    if row["state"] == state:
        return False
    tx.run("UPDATE oap.records SET state = :s WHERE rid = :rid", s=state, rid=row["rid"])
    audit.write(tx, actor, category, kind_id=kind.id, record_id=row["id"], rid=row["rid"], team_id=row["team_id"],
                target="state", old=row["state"], new=state, detail={"batch": True})
    return True


def _new_owner(tx, p, body):
    """(userid, team) for updateowner: the new owner must be a member of the team; the team is the caller's own unless
    another one they administer is named."""
    try:
        userid = int(body.get("userid"))
    except (TypeError, ValueError):
        raise errors.bad("updateowner needs userid")
    team = body.get("team")
    try:
        team = int(team) if team not in (None, "") else p.team_id
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for team")
    if team != p.team_id and team not in p.admin_teams:
        raise errors.forbidden("Moving records to another team needs admin rights there.")
    if not tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t AND NOT is_archived", u=userid, t=team):
        raise errors.bad("The new owner is not a member of that team.")
    return userid, team


def _can(tx, p, body, field):
    """{base, teams, teamgroups, users} for setcanread or setcanwrite, from can (JSON text or an object holding the
    three lists) and can_base. A base the site does not allow is refused here, before any record changes."""
    lists = body.get("can")
    if lists in (None, ""):
        lists = {}
    if isinstance(lists, str):
        try:
            lists = json.loads(lists)
        except ValueError:
            raise errors.bad("Incorrect value for can: a JSON object of teams, teamgroups and users")
    if not isinstance(lists, dict):
        raise errors.bad("Incorrect value for can: a JSON object of teams, teamgroups and users")
    v = {"base": body.get("can_base"), "teams": lists.get("teams") or [], "teamgroups": lists.get("teamgroups") or [],
         "users": lists.get("users") or []}
    base, _lists = S._perm(p, None, field, v)
    S._base_allowed(tx, field, base)
    return v


def run(tx, p, actor, body):
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    body = body or {}
    if p.team_id not in p.admin_teams:
        raise errors.forbidden("Sorry, you are not allowed to perform that action.")
    action = body.get("action")
    if action not in BATCH_ACTIONS:
        raise errors.bad("Incorrect value for action: %s" % ", ".join(sorted(BATCH_ACTIONS)))
    target = body.get("target")
    if action in _FIELD_OF or action == "addtag":
        if target in (None, ""):
            raise errors.bad("This action needs a target")
    owner = _new_owner(tx, p, body) if action == "updateowner" else None
    can = _can(tx, p, body, _SET_CAN[action]) if action in _SET_CAN else None
    chosen = _select(tx, p.team_id, body, states=(3,) if action == "restore" else (1, 2))
    if action not in LOCK_ACTIONS:
        held = sum(1 for _kind, _id, locked in chosen if locked)
        if held:
            raise errors.locked(description="Locked records among those chosen: %d. Unlock them first." % held)
    changed = 0
    for kind_id, rec_id, _locked in chosen:
        kind = K.BY_ID[kind_id]
        row = S.fetch(tx, p, kind, rec_id, full=True)
        did = False
        # being a team admin chooses the records; each one is still changed only where its own write permission lets
        # this person write it (an owner-only record of a member is left alone). destroy, restore and updateowner are
        # checked by S.delete and S.patch themselves (security code review of the 0.3.0 test copy, F-002)
        if action not in ("destroy", "restore", "updateowner") and not engine.check(p, row, engine.WRITE):
            continue
        if action in ("forcelock", "lock"):
            did = _set_lock(tx, p, actor, kind, row, True)
        elif action in ("forceunlock", "unlock"):
            did = _set_lock(tx, p, actor, kind, row, False)
        elif action == "archive":
            did = _set_state(tx, actor, kind, row, 2)
        elif action == "unarchive":
            did = _set_state(tx, actor, kind, row, 1)
        elif action == "delete":
            did = _set_state(tx, actor, kind, row, 3, "record.delete")
        elif action == "destroy":
            did = row["state"] != 3
            S.delete(tx, p, actor, kind, rec_id)
        elif action == "restore":
            did = row["state"] == 3
            S.patch(tx, p, actor, kind, rec_id, {"action": "restore"}, "")
        elif action == "updateowner":
            did = row["owner_id"] != owner[0] or row["team_id"] != owner[1]
            if did:
                S.patch(tx, p, actor, kind, rec_id, {"action": "updateowner", "userid": owner[0], "team": owner[1]}, "")
        elif action in _SET_CAN:
            fields = S.validate_fields(tx, p, kind, row, {_SET_CAN[action]: can})
            did = bool(S.apply_fields(tx, p, actor, kind, row, fields))
        elif action == "addtag":
            before = tx.val("SELECT count(*) FROM oap.record_tags WHERE rid = :rid", rid=row["rid"])
            subs.attach_tag(tx, p, actor, kind, row, str(target))
            did = tx.val("SELECT count(*) FROM oap.record_tags WHERE rid = :rid", rid=row["rid"]) != before
        else:
            fields = S.validate_fields(tx, p, kind, row, {_FIELD_OF[action]: target})
            did = bool(S.apply_fields(tx, p, actor, kind, row, fields))
        if did:
            changed += 1
            S.touch(tx, p, row["rid"])
    return changed


# ----------------------------------------------------------------------------- a team's counts
def team_stats(tx, p, team_id):
    if not (p.is_sysadmin or p.site_scope or team_id in p.admin_teams):
        raise errors.forbidden("Only an admin of that team can read its counts.")
    if not tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=team_id):
        raise errors.not_found()
    counts = {r["kind_id"]: r["n"] for r in tx.all(
        "SELECT kind_id, count(*) AS n FROM oap.records WHERE team_id = :t AND state <> 3 GROUP BY kind_id",
        t=team_id)}
    mem = tx.one("SELECT count(*) FILTER (WHERE NOT is_archived) AS members, "
                 "count(*) FILTER (WHERE is_admin AND NOT is_archived) AS admins FROM oap.memberships "
                 "WHERE team_id = :t", t=team_id)
    size = tx.val("SELECT coalesce(sum(u.size), 0) FROM oap.uploads u JOIN oap.records r ON r.rid = u.rid "
                  "WHERE r.team_id = :t AND u.state <> 3", t=team_id)
    by_cat, by_st = {}, {}
    for r in tx.all("""SELECT r.kind_id, c.title AS cat, s.title AS st, count(*) AS n FROM oap.records r
                        LEFT JOIN oap.categories c ON c.lookup_group = r.lookup_group AND c.id = r.category_id
                        LEFT JOIN oap.statuses s ON s.lookup_group = r.lookup_group AND s.id = r.status_id
                       WHERE r.team_id = :t AND r.state <> 3 AND r.kind_id IN (1, 2)
                       GROUP BY r.kind_id, c.title, s.title""", t=team_id):
        k = K.own_name(K.BY_ID[r["kind_id"]])
        by_cat.setdefault(k, {})
        by_st.setdefault(k, {})
        ck, sk = r["cat"] or "(none)", r["st"] or "(none)"
        by_cat[k][ck] = by_cat[k].get(ck, 0) + r["n"]
        by_st[k][sk] = by_st[k].get(sk, 0) + r["n"]
    # The platform's own kind names (Charter 7.1, 7.2); the old keys are added by api/old_names.py for 90 days.
    return {"team": team_id, **{K.own_name(k): counts.get(k.id, 0) for k in K.KINDS.values()},
            "members": mem["members"], "admins": mem["admins"], "uploads_bytes": int(size),
            "by_category": by_cat, "by_status": by_st}


# ------------------------------------------------------------------- purging a team's records
PURGE_KINDS = frozenset(K.BY_OWN_NAME)       # the platform's own kind names (Charter 7.1, 7.2)


def _record_purge(tx, actor, team_id, kind_name):
    """One purge.record row per record of this kind, while it still exists. The counts are of every row that
    goes with it, a part already marked deleted included. Returns the records' rids."""
    kind = K.own(kind_name)
    rows = tx.all("""
        SELECT r.rid, r.id, r.title, r.owner_id,
               (SELECT count(*) FROM oap.comments x WHERE x.rid = r.rid) AS comments,
               (SELECT count(*) FROM oap.steps x WHERE x.rid = r.rid) AS steps,
               (SELECT count(*) FROM oap.uploads x WHERE x.rid = r.rid) AS uploads,
               (SELECT count(*) FROM oap.record_links x WHERE x.from_rid = r.rid) AS links
          FROM oap.records r WHERE r.team_id = :t AND r.kind_id = :k ORDER BY r.id""", t=team_id, k=kind.id)
    for r in rows:
        audit.write(tx, actor, "purge.record", kind_id=kind.id, record_id=r["id"], rid=r["rid"], team_id=team_id,
                    target="record", detail={"kind": kind_name, "id": r["id"], "title": r["title"], "owner": r["owner_id"],
                                             "comments": r["comments"], "steps": r["steps"], "uploads": r["uploads"],
                                             "links": r["links"]})
    return [r["rid"] for r in rows]


def _record_purged_events(tx, actor, team_id, rids):
    """One purge.event row per scheduled event that goes with its record. A scheduled event that only points at
    a removed record through a link stays, unlinked, so it is not one of these."""
    # oap-vocabulary: begin elab-facing - the 2.x column resource_rid, which mirrors the Compatibility API
    for e in tx.all("""
            SELECT e.id, e.start_at, e.end_at, e.title, e.user_id, r.rid, r.id AS record_id, r.title AS record_title,
                   r.kind_id
              FROM oap.events e JOIN oap.records r ON r.rid = e.resource_rid
             WHERE e.resource_rid = ANY(CAST(:r AS bigint[])) ORDER BY e.id""", r=rids):
    # oap-vocabulary: end
        audit.write(tx, actor, "purge.event", kind_id=e["kind_id"], record_id=e["record_id"], rid=e["rid"], team_id=team_id,
                    target="event", detail={"id": e["id"], "record_id": e["record_id"], "record_title": e["record_title"],
                                            "start": timefmt.out(e["start_at"]), "end": timefmt.out(e["end_at"]),
                                            "title": e["title"], "user_id": e["user_id"]})


def _release_blobs(tx, shas, orphans):
    """After a purge: every file the removed records held that nothing else points at loses its oap.file_blobs row (H-15:
    a purge left the file contents stored for good). The row goes here, in the purge's own transaction; the bytes are
    named in `orphans` so the caller removes them once the purge has committed (a purge that rolls back loses no file).
    A blob an export, a site asset, a package or another record's upload still names stays."""
    for sha in shas:
        if any(tx.val("SELECT 1 FROM oap.%s WHERE sha256 = :s LIMIT 1" % db.ident(t, _BLOB_TABLES), s=sha) for t in _BLOB_TABLES):
            continue
        tx.run("DELETE FROM oap.file_blobs WHERE sha256 = :s", s=sha)
        orphans.append(sha)


_BLOB_TABLES = ("uploads", "exports", "site_assets", "packages")     # the tables whose sha256 names a blob (files/store.py)


# ------------------------------------------------------------------- end of service: hand over, then remove (H-16)
_HEX64 = re.compile(r"[0-9a-f]{64}")
_PROTECTED_TABLES = ("signatures", "timestamps")


def _archive_of_team(tx, team_id, archive_hex):
    """The finished .eln export of this team whose file hash is archive_hex, or a refusal. It must name every record the
    team holds, and nothing in the team may have been signed, timestamped, corrected or edited after it was made: an
    archive that is not the whole team as it stands now is not what the client was handed (H-16)."""
    exp = tx.one("SELECT id, params, modified_at FROM oap.exports WHERE team_id = :t AND format = 'eln' AND state = 3 "
                 "AND sha256 = decode(:h, 'hex') ORDER BY id DESC LIMIT 1", t=team_id, h=archive_hex)
    if exp is None:
        raise errors.bad("No finished .eln export of this team has that SHA-256: the archive handed to the client must be "
                         "an export of this team made on this site.")
    named = {(code, str(i)) for code, ids in ((exp["params"] or {}).get("ids") or {}).items() for i in ids}
    have = {(K.BY_ID[r["kind_id"]].code, str(r["id"])) for r in
            tx.all("SELECT kind_id, id FROM oap.records WHERE team_id = :t", t=team_id)}
    if have - named:
        raise errors.bad("The archive does not hold %d of this team's records: it is not a complete archive." % len(have - named))
    after = tx.val("SELECT (SELECT count(*) FROM oap.records WHERE team_id = :t AND modified_at > :m) "
                   "+ (SELECT count(*) FROM oap.signatures s JOIN oap.records r ON r.rid = s.rid WHERE r.team_id = :t AND s.signed_at > :m) "
                   "+ (SELECT count(*) FROM oap.timestamps s JOIN oap.records r ON r.rid = s.rid WHERE r.team_id = :t AND s.requested_at > :m) "
                   "+ (SELECT count(*) FROM oap.corrections WHERE team_id = :t AND (requested_at > :m OR decided_at > :m))",
                   t=team_id, m=exp["modified_at"])
    if after:
        raise errors.bad("%d changes (edits, signatures, timestamps or corrections) were made after this archive was made: "
                         "make a new archive and hand it over." % after)
    return exp["id"]


def _handover(tx, actor, team_id, name, body):
    """Records that the client was handed archive_sha256 and that their site administrator's written receipt (named by
    receipt_ref, its file hash receipt_sha256) is held. Removes nothing. The audit entry is what an end-of-service purge reads."""
    archive, ref, rsha = str(body.get("archive_sha256") or ""), " ".join(str(body.get("receipt_ref") or "").split()), str(body.get("receipt_sha256") or "")
    if not _HEX64.fullmatch(archive) or not _HEX64.fullmatch(rsha) or not (3 <= len(ref) <= 200):
        raise errors.bad("A handover needs archive_sha256 and receipt_sha256 (64 hexadecimal characters) and a receipt_ref (3 to 200 characters).")
    export_id = _archive_of_team(tx, team_id, archive)
    audit.write(tx, actor, "handover", team_id=team_id, target="team",
                detail={"team_name": name, "archive_sha256": archive, "export_id": export_id, "receipt_ref": ref,
                        "receipt_sha256": rsha})
    return {"handover": {"team_id": team_id, "archive_sha256": archive, "receipt_ref": ref}}


def _recorded_handover(tx, team_id, archive, ref):
    for d in tx.all("SELECT detail FROM oap.audit_events WHERE category = 'handover' AND team_id = :t ORDER BY id DESC", t=team_id):
        d = d["detail"] or {}
        if d.get("archive_sha256") == archive and d.get("receipt_ref") == ref:
            return d
    return None


def purge(tx, p, actor, team_id, body, allowed, orphans=None):
    """Permanently removes a team's records of the kinds named (demo reset). Sysadmin only, only
    while site setting allow_purge is 1, the team's name typed as confirm; refuses when any chosen
    record is signed or timestamped. Every purge is audited (the audit log keeps the records'
    history; its rows are never removed): before anything goes, one purge.record row per record and
    one purge.event row per scheduled event removed with a record, then the summary row of counts. An application's key
    alone holding api:team_purge.write stands in for the sysadmin here and nowhere else. The files of the removed
    records go with them: a file nothing else names loses its registration and, when `orphans` is a list, its sha256
    is appended so the caller removes the stored bytes after the commit (H-15).

    End of service (H-16): body mode "handover" (archive_sha256, receipt_ref, receipt_sha256) removes nothing and records,
    in one audit entry, that the client was handed this team's complete .eln archive and their site administrator's written
    receipt is held. Body mode "end_of_service" (with the same archive_sha256 and receipt_ref) is the only purge that also
    removes signed, timestamped and corrected records: it is refused unless that entry exists for this team and the archive
    is still the whole team as it stands, and its purge entry names the archive hash and the receipt. Without the mode a
    purge never removes a protected record."""
    if not p.is_sysadmin and not p.stands_in_for("api:team_purge.write"):
        raise errors.forbidden("Only a sysadmin can do that.")
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    if not allowed:
        raise errors.forbidden("Purging is switched off on this site (allow_purge).")
    body = body or {}
    name = tx.val("SELECT name FROM oap.teams WHERE id = :t FOR UPDATE", t=team_id)
    if name is None:
        raise errors.not_found()
    if str(body.get("confirm") or "") != name:
        raise errors.bad("Type the team's name in confirm to purge it.")
    mode = body.get("mode")
    if mode not in (None, "handover", "end_of_service"):
        raise errors.bad("Incorrect value for mode: end_of_service or handover.")
    if mode == "handover":
        return _handover(tx, actor, team_id, name, body)
    kinds = body.get("kinds") or []
    if not isinstance(kinds, list) or not kinds or any(k not in PURGE_KINDS for k in kinds):
        raise errors.bad("Incorrect value for kinds: a list of %s" % ", ".join(sorted(PURGE_KINDS)))
    kind_ids = sorted(K.own(k).id for k in kinds)
    held = tx.val("SELECT count(*) FROM oap.records WHERE team_id = :t AND kind_id = ANY(CAST(:k AS smallint[])) "
                  "AND (signature_count > 0 OR timestamped "
                  "OR EXISTS (SELECT 1 FROM oap.corrections c WHERE c.rid = oap.records.rid OR c.replacement_rid = oap.records.rid))",
                  t=team_id, k=kind_ids)
    handover = None
    if mode == "end_of_service":
        archive = str(body.get("archive_sha256") or "")
        ref = " ".join(str(body.get("receipt_ref") or "").split())
        handover = _recorded_handover(tx, team_id, archive, ref) if _HEX64.fullmatch(archive) and ref else None
        if handover is None:
            raise errors.bad("An end-of-service removal needs the archive hash and the receipt reference recorded for this team "
                             "(mode handover) and given here unchanged.")
        _archive_of_team(tx, team_id, archive)
    elif held:     # #103 R104 (1), (3): a corrected record, and the record that replaces it, are never removed in 1.0.0
        raise errors.bad("%d of these records are signed, timestamped or part of a correction: they are never purged." % held)
    chosen = {k: _record_purge(tx, actor, team_id, k) for k in sorted(kinds)}
    _record_purged_events(tx, actor, team_id, [rid for rids in chosen.values() for rid in rids])
    removed = {}
    shas = set()
    for rids in chosen.values():
        if rids:
            shas.update(bytes(r["sha256"]) for r in tx.all(
                "SELECT DISTINCT sha256 FROM oap.uploads WHERE rid = ANY(CAST(:r AS bigint[]))", r=rids))
    protected = {}
    if handover is not None:      # H-16: the client holds the signed archive; the protected rows go before their records
        every = sorted(r for rids in chosen.values() for r in rids)
        for t in _PROTECTED_TABLES:
            protected[t] = len(tx.all("DELETE FROM oap.%s WHERE rid = ANY(CAST(:r AS bigint[])) RETURNING 1" % db.ident(t, _PROTECTED_TABLES), r=every))
        protected["corrections"] = len(tx.all("DELETE FROM oap.corrections WHERE rid = ANY(CAST(:r AS bigint[])) "
                                              "OR replacement_rid = ANY(CAST(:r AS bigint[])) RETURNING 1", r=every))
    for k, rids in chosen.items():
        if rids:
            # A record's parts, links, scheduled events and uploads go by ON DELETE CASCADE (or SET NULL);
            # signatures and timestamps restrict, and were refused above.
            tx.run("DELETE FROM oap.records WHERE rid = ANY(CAST(:r AS bigint[]))", r=rids)
        removed[k] = len(rids)
    gone = []
    _release_blobs(tx, sorted(shas), gone)
    if orphans is not None:
        orphans.extend(gone)
    detail = {"removed": removed, "team_name": name, "files_removed": len(gone)}
    if handover is not None:
        detail.update(mode="end_of_service", archive_sha256=handover["archive_sha256"], receipt_ref=handover["receipt_ref"],
                      receipt_sha256=handover["receipt_sha256"], protected_removed=protected)
    audit.write(tx, actor, "purge", team_id=team_id, target="team", detail=detail)
    return {"removed": removed}
