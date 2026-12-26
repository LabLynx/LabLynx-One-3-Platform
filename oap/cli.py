# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The oap command (python -m oap.cli).

    oap migrate                    apply every pending migration to the configured database
    oap status                     where the database stands against the migration files
    oap fresh-compare              build a scratch database from the migrations and compare it
    oap init-pepper                create the API key pepper file if it is missing (0600)
    oap accept-pepper              record the current pepper's check value after a deliberate change (health reads ok)
    oap init-secret-key            create the secret-sealing key file (OAP_SECRET_KEY_FILE) if it is
                                   missing (32 random bytes, 0600); without it, secrets cannot be set or read
    oap bootstrap --email E --firstname F --lastname L --team T --key-file PATH
                                   first sysadmin, first team and an API key, on an empty database (refused on a
                                   release installation, #103 R92 (1), R93 (1))
    oap mint-key --user N --team N --name NAME --key-file PATH [--read-only] [--site-scope] [--expect-email ADDRESS] [--operator NAME]
                                   (refused on a release installation, one with a setup record: there only
                                   --grant makes a key, #103 R92 (1))
                                   --expect-email refuses unless user N has that address, so a wrong id
                                   cannot give a person's name to a service's key. --operator names who ran it in
                                   the audit entry (default: the server account that ran it)
    oap audit-verify [--checkpoint]
                                   walk the whole audit chain and compare it with its outside copy;
                                   --checkpoint records the result in oap.audit_checkpoints (the nightly
                                   job's work), with the timestamp authority's RFC 3161 token over the
                                   head hash when ts_url is set, and queues the copy for the worker;
                                   exit 0 PASS, 1 FAIL, 2 INCOMPLETE
    oap audit-verify --backup      on a restored copy that isn't in use: every check up to its newest checkpoint;
                                   answers BACKUP, never PASS, lists newer copies, writes nothing
    oap audit-restore-record --reason R --approved-by A --done-by D [--restore-key-file F | --prepare-only]
                                   after an approved restore of an older database: the record that sets aside
                                   the copies of the checkpoints it lost, added with the restore key given
                                   for this one use, and put in the audit log
    oap access-index [--rebuild]   the index of record access (#103 R107 (2)) checked against the access entries of
                                   the audit chain, which are the proof: exit 0 when they agree, 1 naming what differs;
                                   --rebuild makes the index again from the entries alone
    oap refused-tries [--since ISO]
                                   the refused tries (#103 R108), grouped, with the counts of one group in different
                                   batches added together
    oap refused-remove             the protected account's job: removes refused tries older than the time the client
                                   chose (OAP_REFUSED_HOLD_DAYS; none by default), connecting as OAP_REFUSED_REMOVER_URL
    oap app-records-export --team N --out FILE
                                   a team's app records with their audit history, counts and fingerprint, as JSON
                                   (3.0.3, D.5805 R10: the team export, and the app-records part of a Teams-to-Enterprise move)
    oap app-records-import --team N --in FILE
                                   that file's records into team N of this installation (a team with no app records;
                                   people matched by email); counted and fingerprinted equal, or nothing is imported
    oap audit-copy-check           the outside audit copy's setup test: both keys do what they should, the
                                   storage refuses everything they are barred from, and the test object is
                                   locked for ten years; recorded in the audit log; exit 0 only on a pass
    oap sweep-files [--dry-run] [--grace-hours N]
                                   remove stored blobs no file_blobs row names, older than the grace
                                   period (the weekly worker job does the same)
    oap handover-check             reads the setup record and the database and names each check that failed; changes nothing
    oap audit-protection-check     tries, as the platform's own account, each way to turn off the audit log's protections; exit 0 only when all are refused
    oap secure-audit --runtime-role R [--owner-role O]
                                   the install's role setup, run as the account that owns the database objects: the audit
                                   log belongs to O, and R (the platform's account) may only read and add to it
    oap worker [--once] [--seconds N]
                                   the background worker: schedules and jobs, one at a time;
                                   stops cleanly on SIGTERM; --once runs what is due and stops
    oap platform-step STEP --dir DIR [--keep KEEP] [--source FOLDER]
                                   what an update needs from the platform itself, with the API down:
                                   read-only-on, read-only-off, counts, backup:NAME, restore:NAME;
                                   for an update's one backup set (#111 R68): folder-backup:NAME,
                                   folder-restore:NAME and folder-tree (--source FOLDER), part-check:NAME,
                                   restore-clean:NAME, db-sums, read-only-state, update-end:on|off;
                                   backups live in KEEP, the platform account's own folder, and a
                                   restore takes only a backup this step made, unchanged since
    oap provider-switch ACT [--by EMAIL] [--idp N] [--verified FILE] [--report FILE]   (go-live only: status | plan | switch | rollback)
    oap sign-in-binding ACT --by EMAIL [--attribute NAME] [--user EMAIL] [--identifier ID] [--idp N]
                                   binding sign-in to the identity provider's stable identifier,
                                   done by the site administrator named in --by and audited:
                                   status | preflight (reads only) | record-preflight |
                                   attribute (where the identifier is read; '' for the NameID) |
                                   on (refused without a recorded preflight that holds, or while a
                                   site administrator has no identifier seen) | off |
                                   clear --user (ends the sessions; the account may bind again) |
                                   reject --user or --identifier (it binds no account again) |
                                   first-provider --idp N (with two or more enabled providers, an
                                   account never seen at one signs in first only there; no --idp
                                   clears it, and such a first sign-in is refused)

    oap emergency-signin --email ADDRESS [--minutes N] [--next PATH]
                                   the way back in when the sign-in provider cannot be used: prints one address that
                                   signs that active site administrator in once, without the provider, for N minutes
                                   (default 10, at most 30); the making and the use are in the audit log
    oap mint-key --grant N --expect-email ADDRESS --key-file PATH
                                   the one key of an approved access grant in force (#103 R92 (5), R114): for the
                                   account the grant names, ending at the grant's end time, working only on its routes
    oap grant-request --requester EMAIL --operator NAME --identity-check HOW --reason R --access JSON --ends-at TIME
                                   in a lockout (#103 R114 (8) (a)): record a named requester's request, after checking
                                   their identity through a contact on file; a one-time code goes to each named
                                   approver's contact on file, and only whether it was delivered is shown
    oap grant-resend --grant N --approver EMAIL
                                   a new code to that approver's contact on file; the earlier one stops working
    oap grant-approve --grant N --approver EMAIL --operator NAME
                                   (b): the approval, with the code the approver received, read from standard input
    oap grant-end --grant N --operator NAME
                                   (d): end a grant now; also ends its key
    oap grant-list [--grant N]     (e): the grants, or one with its uses; read-only, never a key
    oap provider-mfa-values --grant N --operator NAME --provider ENTITYID --value VALUE --meaning TEXT
                            [--value VALUE --meaning TEXT ...] --confirmation TEXT
                                   (#103 R95 (6)) add a checked entry of a sign-in provider's multi-factor values beside
                                   the setup record, under an approved access grant in force that names this command
                                   and every one of these details; any detail that differs, or an operator who
                                   approved the grant, is refused and adds nothing. Entries are only added; a later
                                   one for the same provider replaces the earlier one. Turns on no provider.
    oap grant-test-code --approver EMAIL [--enter]
                                   the setup test: send a test code to a named approver, or (--enter) check the code they
                                   received, read from standard input; it makes no grant

--database NAME points any command at another database on the same socket (a scratch one in
tests). A key is written to --key-file with mode 0600 and never printed.
"""
import argparse
import json
import os
import sys

from . import db, logs, settings as settings_mod
from .auth import apikeys
from .db import migrate, scratch, wait


def _cfg(args):
    cfg = settings_mod.load()
    if getattr(args, "database", None):
        cfg.database_url = "postgresql:///%s" % args.database
    return cfg


def _write_key(path, key):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(key + "\n")


def _operator_name(operator):
    """Who ran the command, as the audit row names them: the name given, else the server account that ran it."""
    if operator and operator.strip():
        return operator.strip()[:200]
    import getpass
    try:
        return getpass.getuser()
    except Exception:       # noqa: BLE001 - no account name to read: say so, never leave it out
        return "unknown"


def _key_detail(command, operator, user=None, team=None, site_scope=False, can_write=None, **more):
    """The one shape of a server command's key entry (apikey.create and apikey.refused): which command, who ran it,
    for which account and team, whether site-wide and whether it may write. Never key text or a key file's path."""
    d = {"command": command, "by": "command", "operator": operator, "userid": user, "team_id": team,
         "site_scope": bool(site_scope), "can_write": can_write}
    d.update(more)
    return d


class NoKeyOnRelease(SystemExit):
    """#103 R92 (1), R93 (11): on a release installation only `oap mint-key --grant` (and the write-lock setup command,
    which makes only Core's credential) makes a key. A key made any other way would be a standing site key, or a first
    administrator made on the server, outside any grant: the hidden way in that R92 (1) and R93 (1) forbid."""


def _is_release_for_keys(cfg):
    """True where the setup record OR the release image's flag file says release (step 5.12)."""
    from .people import handover
    return bool(settings_mod.is_release(cfg) or handover.is_release(cfg))


def _refuse_on_release(cfg, command, detail):
    """On a release installation (it has a setup record, settings.is_release): record the refused try in the audit log
    (no key, no account is made, so none is named) and stop with a plain refusal. Elsewhere (a demonstration server or a
    test) the command keeps its present rules. A refusal that can't be recorded still refuses. Release means either test
    says so (the stricter of the two): a setup record named in the settings (settings.is_release), or a release image's
    flag file (handover.is_release), so a release image whose setup record isn't written yet makes no key either."""
    if not _is_release_for_keys(cfg):
        return
    why = ("%s makes no key on a release installation (#103 R92 (1)): a key is made only under an approved access grant "
           "in force, with `oap mint-key --grant <number> --expect-email <address> --key-file <file>`" % command)
    try:
        pool = db.Pool(cfg.db_params(), size=1)
        try:
            with pool.tx() as tx:
                tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))", p=db.jsonb({
                    "actor_kind": "system", "category": "apikey.refused", "target": "api_key",
                    "detail": dict(detail, command=command, refused=True, why="no grant on a release installation")}))
        finally:
            pool.close()
    except Exception:  # noqa: BLE001  (the refusal stands whether or not it could be recorded)
        why += " (the refusal could not be recorded in the audit log)"
    raise NoKeyOnRelease(why)


SITE_DEFAULTS = {"read_only": "0", "min_delta_revisions": "100", "max_revisions": "10", "min_days_revisions": "23",
                 "allow_purge": "0"}


def bootstrap(cfg, email, firstname, lastname, team_name, key_file):
    _refuse_on_release(cfg, "oap bootstrap", _key_detail("oap bootstrap", _operator_name(None), email=email))
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        with pool.tx() as tx:
            if tx.val("SELECT count(*) FROM oap.users"):
                raise SystemExit("bootstrap runs only on an empty LabLynx OAP database (users exist already)")
            uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, is_sysadmin, validated, write_exempt) "
                         "VALUES (:e, :f, :l, true, true, true) RETURNING id", e=email, f=firstname, l=lastname)
            tid = tx.val("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n=team_name)
            tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, true, true)",
                   u=uid, t=tid)
            from .audit import writer as audit_writer
            from .records import lookups
            lookups.add_new_team_statuses(tx, audit_writer.Actor(kind="system"), tid)      # #103 R125
            for k, v in SITE_DEFAULTS.items():
                tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v) ON CONFLICT (name) DO NOTHING", n=k, v=v)
            kid, key = apikeys.create(tx, pepper, uid, tid, "bootstrap", can_write=True, site_scope=False)
            tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))", p=db.jsonb({
                "actor_kind": "system", "category": "user.create", "team_id": tid, "target": "bootstrap",
                "new_value": email, "detail": {"userid": uid, "team": tid, "api_key_id": kid}}))
        _write_key(key_file, key)
        return {"user": uid, "team": tid, "api_key_id": kid, "key_file": key_file}
    finally:
        pool.close()


def mint_key(cfg, user, team, name, key_file, read_only=False, site_scope=False, expect_email=None, operator=None):
    """A key made on the server (#103 R92 (1), R97 (1), R121). On a release installation (one with a setup record) this
    command makes no key at all, site-wide or not: only `oap mint-key --grant` does, so the try is refused and recorded
    (_refuse_on_release). On an installation with no setup record (a demonstration server or a test) the command works
    as before, and its audit entry names the operator and the scope. Both entries have the one shape of _key_detail."""
    who = _operator_name(operator)
    _refuse_on_release(cfg, "oap mint-key without --grant",
                       _key_detail("oap mint-key without --grant", who, user, team, site_scope, not read_only))
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        with pool.tx() as tx:
            if expect_email is not None:
                email = tx.val("SELECT email FROM oap.users WHERE id = :u", u=user)
                if (email or "").lower() != expect_email.lower():
                    raise SystemExit("user %d is not %s" % (user, expect_email))
            if not tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t", u=user, t=team):
                raise SystemExit("that user is not a member of that team")
            kid, key = apikeys.create(tx, pepper, user, team, name, can_write=not read_only, site_scope=site_scope)
            tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))", p=db.jsonb({
                "actor_kind": "system", "category": "apikey.create", "team_id": team, "target": "api_key",
                "new_value": name, "detail": dict(_key_detail("oap mint-key", who, user, team, site_scope, not read_only),
                                                  api_key_id=kid, valid_until=None)}))
        _write_key(key_file, key)
        return {"api_key_id": kid, "key_file": key_file}
    finally:
        pool.close()


def _read_code():
    """The code, typed or piped in; never taken from the command line, where other users of the server could read it."""
    if sys.stdin.isatty():
        import getpass
        return getpass.getpass("Code: ")
    return sys.stdin.readline().strip()


def grant_command(cfg, args):
    """The access-grant commands (#103 R114 (8)). A refusal prints its reason and exits 1."""
    from . import errors
    from .auth import grants as G
    from .main import create_app
    from .people import setup_record as SR
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        record = SR.load(cfg)
        with pool.tx(readonly=args.cmd == "grant-list") as tx:
            if args.cmd == "grant-request":
                try:
                    access = json.loads(args.access)
                except ValueError:
                    raise G.GrantError("--access is JSON: {\"routes\": [...], \"scope\": ..., \"account\": N}")
                gid = G.request(tx, record, G.served_routes(create_app(cfg)), requester=args.requester, via="command",
                                reason=args.reason, access=access, ends_at=args.ends_at, starts_at=args.starts_at,
                                operator=args.operator, identity_check=args.identity_check)
                out = {"grant": gid, "codes": G.send_codes(tx, cfg, record, gid)}
            elif args.cmd == "grant-resend":
                out = {"grant": args.grant, "codes": G.send_codes(tx, cfg, record, args.grant, args.approver)}
            elif args.cmd == "grant-approve":
                gid = G.approve_with_code(tx, record, args.grant, args.approver, _read_code(), args.operator)
                if gid is None:
                    out = None
                else:
                    out = G.read_one(tx, gid)
            elif args.cmd == "grant-end":
                if not (args.operator or "").strip():
                    raise G.GrantError("Name the operator running this command (--operator).")
                G.end(tx, args.grant, "operator: %s" % args.operator.strip())
                out = G.read_one(tx, args.grant)
            elif args.cmd == "grant-test-code":
                out = G.test_code(tx, cfg, record, args.approver, _read_code() if args.enter else None)
            else:
                out = G.read_one(tx, args.grant) if args.grant else G.read_all(tx, 1000)
        if out is None:
            # Outside the transaction above, so the try it counted stays counted.
            print("The code is wrong, used, expired or not for this grant and approver. Nothing was approved.")
            return 1
        print(json.dumps(out, indent=1, default=str))
        return 0
    except (G.GrantError, errors.OAPError) as ex:
        print(getattr(ex, "message", None) or str(ex))
        return 1
    finally:
        pool.close()


from .auth.grants import SETUP_WRITE_LOCK_COMMAND as SETUP_COMMAND


def setup_write_lock_credential(cfg, args):
    """`oap setup-write-lock-credential` (#103 R93 (11), R115 (4)): make Core's write-lock credential, or replace it. It
    ends every earlier credential at once and clears the value, so the installation is locked until Core sets a new time
    with the new credential. The credential is written only to --to (the protected place setup made, mode 600), never to
    the screen, a log or a message; this prints only its number.

    FIRST USE, on a new installation with no credential and no customer record: --approved-by names the person who checks
    the setup record, who can't be the operator. EVERY LATER USE: --grant N, an approved access grant in force that
    names this command (access.details.command), approved by someone other than the operator. With --reset-issue-time,
    the grant must also name that reset (details.reset = "issue time") and record John Jones's approval (details.
    approved_by_john); it then also resets the last accepted issue time and the latest time seen (R115 (6))."""
    from . import writelock
    from .audit import writer as audit
    operator = (args.operator or "").strip()
    if not operator:
        print("Name the operator running this command (--operator).")
        return 1
    from . import errors
    from .people import handover, setup_record as SR
    try:
        record = SR.load(cfg)
    except errors.OAPError as ex:
        print(ex.message)
        return 1
    if record is None and handover.is_release(cfg):
        print("This is a release installation and it has no setup record (OAP_SETUP_RECORD_FILE): every use of this "
              "command is checked against it (#103 R93 (11)).")
        return 1
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        with pool.tx() as tx:
            made = tx.val("SELECT count(*) FROM oap.write_lock_credentials")
            detail = {"operator": operator, "command": SETUP_COMMAND}
            if args.grant is None:
                if made or tx.val("SELECT 1 FROM oap.records LIMIT 1"):
                    print("A credential was made before, or customer records exist: a later use needs --grant N, an "
                          "approved access grant in force that names this command.")
                    return 1
                if args.reset_issue_time:
                    print("Resetting the issue time needs a grant that names the reset.")
                    return 1
                approver = (args.approved_by or "").strip()
                if not approver or approver.lower() == operator.lower():
                    print("The first use needs --approved-by, the person who checks the setup record, who can't be the "
                          "operator.")
                    return 1
                if record is not None:
                    # R93 (11): the first use has the approval of the person who checks the setup record under R93 (2)
                    checker = str(record.get("checked_by") or "").strip().lower()
                    if not checker or approver.lower() != checker:
                        print("The first use needs the approval of the person the setup record names as its checker "
                              "(checked_by). %s isn't that person." % ("That name" if approver else "No one"))
                        return 1
                    if str(record.get("setup_by") or "").strip().lower() == approver.lower():
                        print("The person who did the setup can't approve the first use.")
                        return 1
                    detail["checked_against_record"] = True
                detail.update(use="first", approved_by=approver)
                why = "first use"
            else:
                g = tx.one("SELECT id, approved_by, approved_at, ended_at, starts_at, ends_at, access, "
                           "clock_timestamp() AS now FROM oap.access_grants WHERE id = :g", g=args.grant)
                details = ((g or {}).get("access") or {}).get("details") or {} if g else {}
                if g is None or g["approved_at"] is None or g["ended_at"] is not None or \
                        not g["starts_at"] <= g["now"] < g["ends_at"]:
                    print("Grant %d isn't approved and in force." % args.grant)
                    return 1
                if details.get("command") != SETUP_COMMAND:
                    print("Grant %d doesn't name this command (access.details.command)." % args.grant)
                    return 1
                if str(g["approved_by"] or "").strip().lower() == operator.lower():
                    print("The grant was approved by the operator; someone else must approve it.")
                    return 1
                if args.reset_issue_time and (details.get("reset") != "issue time" or not details.get("approved_by_john")):
                    print("Grant %d doesn't name the issue-time reset with John Jones's approval on record." % args.grant)
                    return 1
                if record is not None:
                    from .auth import grants as _G
                    try:
                        _req, _apps = _G.people(record)
                    except errors.OAPError as ex:
                        print(ex.message)
                        return 1
                    if str(g["approved_by"] or "").strip().lower() not in {str(a.get("email") or "").strip().lower()
                                                                          for a in _apps}:
                        print("The grant wasn't approved by an approver the setup record names (#103 R93 (11)).")
                        return 1
                    detail["checked_against_record"] = True
                detail.update(use="later", grant=g["id"], approved_by=g["approved_by"],
                              reason=details.get("reason"))
                why = "reset of the issue time" if args.reset_issue_time else "replacement"
            if os.path.islink(args.to) or os.path.isdir(args.to):
                print("--to must name the protected file itself, not a link or a folder (#103 R115 (4)).")
                return 1
            num, token = writelock.make_credential(tx, cfg, audit.Actor(kind="system"), why, detail)
            if args.reset_issue_time:
                tx.run("UPDATE oap.write_lock SET last_issue_at = NULL, latest_seen = NULL, count_boot = NULL, "
                       "count_mono = NULL, waiting = false WHERE id = 1")
                audit.write(tx, audit.Actor(kind="system"), "write_lock.issue_time_reset", target="write_lock",
                            detail=dict(detail, credential=num))
            fd = os.open(args.to, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            os.fchmod(fd, 0o600)        # an existing file keeps its mode on open: only its owner reads it (#103 R115 (4))
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(token + "\n")
        print(json.dumps({"credential": num, "written_to": args.to, "locked": True}))
        return 0
    finally:
        pool.close()


def provider_mfa_values(cfg, args):
    """`oap provider-mfa-values` (#103 R95 (6)). A refusal prints its reason, adds nothing and exits 1."""
    from . import errors
    from .auth import provider_mfa as PM
    from .people import setup_record as SR
    values, meanings = args.value or [], args.meaning or []
    if not values or len(values) != len(meanings):
        print("Give each value with its meaning: --value VALUE --meaning TEXT, once for each value.")
        return 1
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        record = SR.load(cfg)
        out = PM.run(pool, record, args.grant, args.operator, args.provider,
                     [{"value": v, "meaning": m} for v, m in zip(values, meanings)], args.confirmation, cfg)
        print(json.dumps(out, indent=1, default=str))
        return 0
    except (PM.Refused, errors.OAPError) as ex:
        print(getattr(ex, "message", None) or str(ex))
        return 1
    finally:
        pool.close()


def handover_check_command(cfg):
    """`oap handover-check` (#103 R93 (2)): reads the record and the database, changes nothing, and names each check that
    failed without showing a value. Exit 0 only when the installation can be handed over."""
    from .people import handover
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        problems = handover.handover_check(pool, cfg)
    finally:
        pool.close()
    print(json.dumps({"ready": not problems, "failed": [{"check": c, "why": w} for c, w in problems]}, indent=1))
    return 0 if not problems else 1


def restore_update_check_command(cfg, update, from_version=None):
    """`oap restore-check` and `oap update-check [--from VERSION]` (#103 R93 (7)): the checks of (5) against the settings,
    the record, every provider and account, and whether each account has signed in, run before a restore or an update
    changes anything. Reads only; names each failed check, never a value; exit 0 only when nothing failed."""
    from .people import handover
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        problems = handover.restore_or_update_problems(pool, cfg, update=update, from_version=from_version)
    finally:
        pool.close()
    print(json.dumps({"ok": not problems, "failed": [{"check": c, "why": w} for c, w in problems]}, indent=1))
    return 0 if not problems else 1


def audit_account_command(cfg, args):
    """`oap audit-protection-check` and `oap secure-audit` (#103 R103): see oap/db/audit_account.py."""
    from .db import audit_account as AA
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        if args.cmd == "secure-audit":
            try:
                done = AA.secure(pool, args.runtime_role, args.owner_role)
            except (AA.Gaps, ValueError) as ex:
                print(str(ex))
                return 1
            print(json.dumps({"done": done}, indent=1))
            return 0
        found = AA.problems(pool)
    finally:
        pool.close()
    print(json.dumps({"protected": not found, "failed": [{"check": c, "why": w} for c, w in found]}, indent=1))
    return 0 if not found else 1


def write_lock_before_restore(cfg):
    """The first step of a manual restore (#103 R115 (6), #111 R72): before it changes anything, the running
    installation is locked (its time cleared, audited) and then every write-lock credential made until now is marked
    ended in the protected credential record, which no restore changes. The lock comes first, so a record that can't be
    changed still leaves the installation locked; a database that can't be reached still has every credential ended.
    Exit 0 only when both were done."""
    from . import writelock
    locked = False
    try:
        pool = db.Pool(cfg.db_params(), size=1)
        try:
            writelock.lock_before_restore(pool)
            locked = True
        finally:
            pool.close()
    except Exception as ex:  # noqa: BLE001 - said below; the credentials are still ended
        print("The write lock could not be applied to the running installation (%s)." % type(ex).__name__)
    try:
        ended = writelock.end_every_credential(cfg.write_lock_record_file)
    except Exception as ex:  # noqa: BLE001
        print(json.dumps({"ended": None, "locked": locked, "locked_in_database": locked,
                          "why": "the protected credential record could not be changed (%s)" % type(ex).__name__}))
        return 1
    print(json.dumps({"ended": ended, "locked": True, "locked_in_database": locked}))
    return 0 if locked else 1


def mint_grant_key(cfg, grant, expect_email, key_file):
    from .auth import grants as G
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        with pool.tx() as tx:
            try:
                kid, key = G.mint_for(tx, pepper, grant, expect_email)
            except G.GrantError as ex:
                print(str(ex))
                return 1
        _write_key(key_file, key)
        print(json.dumps({"api_key_id": kid, "grant": grant, "key_file": key_file}))
        return 0
    finally:
        pool.close()


def owner_params(params):
    """An update's platform steps as the database's owner (release item 5.6; #111 R68 (3), (7)): a clean restore drops and
    remakes the whole oap schema, audit tables included, which the platform's runtime account cannot. The update
    procedure hands the step only the owner's password file (OAP_STEP_OWNER_PASSWORD_FILE); the address and its TLS
    rules stay the platform's own settings, and the owner's name is OAP_STEP_OWNER_USER (the stack's: oap)."""
    path = os.environ["OAP_STEP_OWNER_PASSWORD_FILE"]
    if not params.get("host"):
        raise SystemExit("an owner's password is only for a database reached over the network")
    with open(path, encoding="utf-8") as fh:
        password = fh.read().strip()
    if not password:
        raise SystemExit("OAP_STEP_OWNER_PASSWORD_FILE is empty")
    return dict(params, user=os.environ.get("OAP_STEP_OWNER_USER", "oap"), password=password)


def audit_verify(cfg, write_checkpoint=False):
    """The whole chain with its outside copy (#103 R89). Exit 0 PASS, 1 FAIL, 2 INCOMPLETE. --checkpoint saves the
    checkpoint row and leaves copying it to the worker (R88 (1)), by queueing the audit-copy job."""
    from .audit import compare
    from .worker import jobs
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        res = compare.run_and_checkpoint(pool, cfg, write_checkpoint=write_checkpoint, copy_now=False)
        if write_checkpoint:
            with pool.tx() as tx:
                res["copy_job_id"] = jobs.enqueue(tx, "audit-copy", {}, dedupe_key="audit-copy")
        print(json.dumps(res))
        return compare.exit_code(res)
    finally:
        pool.close()


def audit_verify_backup(cfg):
    """`oap audit-verify --backup` (#103 R90 (c)): every check up to the newest checkpoint in a restored copy that isn't
    in use, with the verification key. Answers BACKUP, never PASS; lists newer copies without failing on them; writes
    nothing and anchors nothing. Exit 0 when the backup matches, 1 FAIL, 2 INCOMPLETE."""
    from .audit import compare
    place, _why = compare.open_place_safely(cfg)
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        res = compare.whole(pool, place, backup=True)
    finally:
        pool.close()
    print(json.dumps(res))
    return compare.exit_code(res)


def audit_restore_record(cfg, args):
    """`oap audit-restore-record` (#103 R90 (d)): prepare the record for the database as it is now and, with the
    restore key given for this one use, add it and put the act in the audit log. --prepare-only prints it and adds
    nothing."""
    from .audit import compare, outside, restore
    place, why = compare.open_place_safely(cfg)
    if place is None:
        print(json.dumps({"added": False, "reason": why}))
        return 1
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        try:
            name, data, record = restore.prepare(pool, place, args.reason, args.approved_by, args.done_by)
        except (ValueError, outside.CopyError) as ex:
            print(json.dumps({"added": False, "reason": str(ex)}))
            return 1
        if args.prepare_only:
            print(json.dumps(dict(record, added=False, prepared=True)))
            return 0
        if not args.restore_key_file:
            print(json.dumps({"added": False, "reason": "--restore-key-file names the restore key, given for this one use"}))
            return 1
        try:
            adder = restore.adder_from_key_file(cfg, args.restore_key_file)
            outcome = restore.add(pool, adder, name, data, record)
        except (ValueError, outside.CopyError) as ex:
            print(json.dumps({"added": False, "reason": str(ex)}))
            return 1
        print(json.dumps(dict(record, added=outcome == "added", outcome=outcome)))
        return 0 if outcome == "added" else 1
    finally:
        pool.close()


def app_records_command(cfg, args):
    """A team's app records out of this installation, or into it (D.5805 R10). Prints the counts and fingerprint."""
    from . import errors
    from .appstore import teamcopy
    from .audit import writer as audit
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        if args.cmd == "app-records-export":
            with pool.tx(readonly=True) as tx:
                bundle = teamcopy.team_bundle(tx, args.team)
            fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(bundle, fh, ensure_ascii=False, sort_keys=True)
            out = {k: bundle[k] for k in ("team", "count", "counts", "history_rows", "fingerprint")}
        else:
            with open(args.infile, encoding="utf-8") as fh:
                bundle = json.load(fh)
            with pool.tx() as tx:
                out = teamcopy.import_bundle(tx, audit.Actor(kind="system"), bundle, args.team)
    except errors.OAPError as ex:
        print(json.dumps({"refused": ex.message}))
        return 1
    finally:
        pool.close()
    print(json.dumps(out, sort_keys=True))
    return 0


def audit_copy_check(cfg):
    """The outside copy's setup test (#103 R87 (9)): prints the result (the place, the time, each check, never a key),
    records it in the audit log, and exits 0 only when every check passed."""
    from .audit import compare, copycheck
    place, why = compare.open_place_safely(cfg)
    res = copycheck.run(place)
    if place is None:
        res["reason"] = why
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        copycheck.record(pool, res)
    finally:
        pool.close()
    print(json.dumps(res))
    return 0 if res["passed"] else 1


def sign_in_binding(cfg, args):
    from .auth import binding as B
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        with pool.tx(readonly=args.act in ("status", "preflight")) as tx:
            if args.act == "status":
                out = B.status(tx)
            elif args.act == "preflight":
                out = B.preflight(tx)
            else:
                by = tx.val("SELECT id FROM oap.users WHERE email = :e", e=args.by or "")
                if by is None:
                    print("Name the site administrator doing this with --by EMAIL.")
                    return 1
                user = None
                if args.user:
                    user = tx.val("SELECT id FROM oap.users WHERE email = :e", e=args.user)
                    if user is None:
                        print("No account has the address %s." % args.user)
                        return 1
                try:
                    if args.act == "record-preflight":
                        out = B.record_preflight(tx, by)
                    elif args.act == "attribute":
                        B.set_attribute(tx, args.attribute or "", by)
                        out = B.status(tx)
                    elif args.act == "on":
                        B.turn_on(tx, by)
                        out = B.status(tx)
                    elif args.act == "off":
                        B.turn_off(tx, by)
                        out = B.status(tx)
                    elif args.act == "first-provider":
                        B.set_first_provider(tx, args.idp or None, by)
                        out = B.status(tx)
                    elif args.act == "clear":
                        if user is None:
                            print("Name the account with --user EMAIL.")
                            return 1
                        out = {"cleared": B.clear(tx, user, by)}
                    else:
                        idp = args.idp or tx.val("SELECT min(id) FROM oap.idps")
                        out = {"rejected": B.reject(tx, by, idp, args.identifier, user)}
                except B.BindingError as e:
                    print(str(e))
                    return 1
        print(json.dumps(out, indent=1, default=str))
        return 0
    finally:
        pool.close()


def emergency_signin(cfg, args):
    """`oap emergency-signin`: see oap/auth/emergency.py. Prints the address alone on standard output."""
    import getpass
    from .auth import emergency as E, saml
    try:
        nxt = saml.safe_next(args.next, cfg.base_url)
    except saml.SamlError as ex:
        print(ex.message)
        return 1
    operator = getpass.getuser()
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        with pool.tx() as tx:
            token, claims = E.issue(tx, apikeys.read_pepper(cfg.api_key_pepper_file), args.email, operator, args.minutes, nxt)
    except E.Refused as ex:
        print(str(ex))
        return 1
    finally:
        pool.close()
    print("%s%s%s?t=%s" % (cfg.base_url.rstrip("/"), cfg.root_path or "", E.PATH, token))
    print("Works once, for %d minutes, for the site administrator %s. Made by %s." % (args.minutes, args.email, operator),
          file=sys.stderr)
    return 0


def refused_remove(cfg, pool=None, now=None):
    """`oap refused-remove` (#103 R108 (5)): remove refused tries saved before the client's chosen time. With no time
    chosen (refused_hold_days 0, the default) nothing is removed. It connects as the protected account named in
    refused_remover_url; the platform's own account is refused by the table, so a pool of its own never removes."""
    import dataclasses
    import datetime as dt
    from .audit import refused
    days = int(cfg.refused_hold_days or 0)
    if days <= 0:
        return {"removed": 0, "kept_why": "no end chosen"}
    now = now or dt.datetime.now(dt.timezone.utc)
    own = pool is None
    if own:
        if not cfg.refused_remover_url:
            raise SystemExit("refused-remove needs OAP_REFUSED_REMOVER_URL, the protected account's connection")
        pool = db.Pool(dataclasses.replace(cfg, database_url=cfg.refused_remover_url).db_params(), size=1)
    try:
        with pool.tx() as tx:
            return {"removed": int(refused.remove_before(tx, now - dt.timedelta(days=days)))}
    finally:
        if own:
            pool.close()
def provider_switch(cfg, args):
    """Go-live only: switch the site's sign-in provider (auth/provider_switch.py). Writes the before and after counts
    and email lists to FILE.before.json and FILE.after.json (--report), and the whole answer to standard output."""
    from .auth import binding as B, provider_switch as PS
    pool = db.Pool(cfg.db_params(), size=1)
    try:
        with pool.tx(readonly=args.act in ("status", "plan")) as tx:
            by = tx.val("SELECT id FROM oap.users WHERE email = :e", e=args.by or "")
            if by is None and args.act not in ("status", "plan"):
                print("Name the site administrator doing this with --by EMAIL.")
                return 1
            try:
                if args.act == "status":
                    out = {"recorded": PS.recorded(tx) is not None}
                elif args.act == "plan":
                    out = PS.plan(tx, args.idp, PS.read_verified(args.verified))
                elif args.act == "switch":
                    if not args.verified or not args.idp:
                        print("Give --idp N (the new provider) and --verified FILE (its verified emails).")
                        return 1
                    verified = PS.read_verified(args.verified)
                    if args.report:
                        before = PS.snapshot(tx)
                        with open(args.report + ".before.json", "w", encoding="utf-8") as fh:
                            json.dump({k: before[k] for k in ("counts", "emails")}, fh, indent=1)
                    out = PS.switch(tx, args.idp, verified, by)
                    if args.report:
                        with open(args.report + ".after.json", "w", encoding="utf-8") as fh:
                            json.dump(out["after"], fh, indent=1)
                else:
                    out = PS.rollback(tx, by)
            except (PS.SwitchError, B.BindingError) as e:
                print(str(e))
                return 1
        print(json.dumps(out, indent=1, default=str))
        return 0
    finally:
        pool.close()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="oap")
    ap.add_argument("--database")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate")
    sub.add_parser("status")
    sub.add_parser("fresh-compare")
    sub.add_parser("init-pepper")
    sub.add_parser("init-secret-key")
    sub.add_parser("accept-pepper")
    cs = sub.add_parser("files-copy-to-s3")
    cs.add_argument("--dry-run", action="store_true")
    sw = sub.add_parser("sweep-files")
    sw.add_argument("--dry-run", action="store_true")
    sw.add_argument("--grace-hours", type=float, default=24.0)
    b = sub.add_parser("bootstrap")
    for a in ("--email", "--firstname", "--lastname", "--team", "--key-file"):
        b.add_argument(a, required=True)
    m = sub.add_parser("mint-key")
    m.add_argument("--user", type=int)
    m.add_argument("--team", type=int)
    m.add_argument("--grant", type=int)
    m.add_argument("--name")
    m.add_argument("--key-file", required=True)
    m.add_argument("--read-only", action="store_true")
    m.add_argument("--site-scope", action="store_true")
    m.add_argument("--expect-email")
    m.add_argument("--operator", help="the operator's name, written into the audit entry (default: the server account that ran it)")
    v = sub.add_parser("audit-verify")
    v.add_argument("--checkpoint", action="store_true")
    v.add_argument("--backup", action="store_true")
    sub.add_parser("audit-copy-check")
    ax = sub.add_parser("app-records-export")
    ax.add_argument("--team", type=int, required=True)
    ax.add_argument("--out", required=True)
    am = sub.add_parser("app-records-import")
    am.add_argument("--team", type=int, required=True)
    am.add_argument("--in", dest="infile", required=True)
    rt = sub.add_parser("refused-tries")
    rt.add_argument("--since")
    sub.add_parser("refused-remove")
    ai = sub.add_parser("access-index")
    ai.add_argument("--rebuild", action="store_true")
    rr = sub.add_parser("audit-restore-record")
    for a in ("--reason", "--approved-by", "--done-by"):
        rr.add_argument(a, required=True)
    rr.add_argument("--restore-key-file")
    rr.add_argument("--prepare-only", action="store_true")
    t = sub.add_parser("platform-step")
    t.add_argument("step")
    t.add_argument("--dir", required=True)
    t.add_argument("--keep")
    t.add_argument("--source")
    w = sub.add_parser("worker")
    w.add_argument("--once", action="store_true")
    w.add_argument("--seconds", type=float)
    sb = sub.add_parser("sign-in-binding")
    sb.add_argument("act", choices=("status", "preflight", "record-preflight", "attribute", "on", "off", "clear",
                                    "reject", "first-provider"))
    sb.add_argument("--by")
    sb.add_argument("--attribute")
    sb.add_argument("--user")
    sb.add_argument("--identifier")
    sb.add_argument("--idp", type=int)
    gr = sub.add_parser("grant-request")
    for a in ("--requester", "--operator", "--identity-check", "--reason", "--access", "--ends-at"):
        gr.add_argument(a, required=True)
    gr.add_argument("--starts-at")
    gs = sub.add_parser("grant-resend")
    gs.add_argument("--grant", type=int, required=True)
    gs.add_argument("--approver", required=True)
    ga = sub.add_parser("grant-approve")
    ga.add_argument("--grant", type=int, required=True)
    ga.add_argument("--approver", required=True)
    ga.add_argument("--operator", required=True)
    ge = sub.add_parser("grant-end")
    ge.add_argument("--grant", type=int, required=True)
    ge.add_argument("--operator", required=True)
    gl = sub.add_parser("grant-list")
    gl.add_argument("--grant", type=int)
    pm = sub.add_parser("provider-mfa-values")
    pm.add_argument("--grant", type=int, required=True)
    pm.add_argument("--operator", required=True)
    pm.add_argument("--provider", required=True)
    pm.add_argument("--value", action="append")
    pm.add_argument("--meaning", action="append")
    pm.add_argument("--confirmation", required=True)
    wl = sub.add_parser("setup-write-lock-credential")
    wl.add_argument("--to", required=True)
    wl.add_argument("--operator", required=True)
    wl.add_argument("--approved-by")
    wl.add_argument("--grant", type=int)
    wl.add_argument("--reset-issue-time", action="store_true")
    es = sub.add_parser("emergency-signin")
    es.add_argument("--email", required=True)
    es.add_argument("--minutes", type=int, default=10)
    es.add_argument("--next", default="/")
    sub.add_parser("write-lock-before-restore")
    sub.add_parser("handover-check")
    sub.add_parser("restore-check")
    uc = sub.add_parser("update-check")
    uc.add_argument("--from", dest="from_version")
    sub.add_parser("audit-protection-check")
    sa = sub.add_parser("secure-audit")
    sa.add_argument("--runtime-role", required=True)
    sa.add_argument("--owner-role")
    gt = sub.add_parser("grant-test-code")
    gt.add_argument("--approver", required=True)
    gt.add_argument("--enter", action="store_true")
    ps = sub.add_parser("provider-switch")
    ps.add_argument("act", choices=("status", "plan", "switch", "rollback"))
    ps.add_argument("--by")
    ps.add_argument("--idp", type=int)
    ps.add_argument("--verified")
    ps.add_argument("--report")
    args = ap.parse_args(argv)
    cfg = _cfg(args)
    from . import connections
    connections.configure(cfg)          # #103 R110: the worker and every command follow the same rule as the API
    params = cfg.db_params()

    if args.cmd in ("migrate", "worker"):
        from .people import handover      # #103 R93 (5): checked before the database is touched
        try:
            handover.start_check(cfg)
        except handover.HandoverRefused as ex:
            print(str(ex))
            return 1
        # The container starts (the api's entry runs migrate; the worker's command is worker): the database may be
        # restarting in the same stack update, so wait for it instead of exiting. The wait's one line per try goes to
        # the JSON log on standard error (without this the CLI had no handler and the lines were dropped).
        logs.setup(cfg.log_level)
        try:
            wait.wait_for_db(params, timeout=cfg.db_wait_seconds)
        except wait.DatabaseUnreachable as e:
            print(str(e), file=sys.stderr)
            return 1

    if args.cmd == "migrate":
        from .people import handover as _h
        if _h.is_release(cfg):
            # #103 R93 (7): 1.0.0 is installed new only, so an update of an installation from 0.2.0 or 0.3.x is refused
            # before anything is changed (an installation that is already new to this line is not stopped)
            _pool = db.Pool(params, size=1)
            try:
                with _pool.tx(readonly=True) as _tx:
                    _old = _h.old_line_problems(_tx)
            finally:
                _pool.close()
            if _old:
                print(_old[0][1])
                return 1
        done = migrate.migrate(params, first_admin_email=cfg.first_admin_email)
        print("nothing to apply" if not done else "applied %d migration(s)" % len(done))
    elif args.cmd == "status":
        print(json.dumps(migrate.status(params), indent=1))
    elif args.cmd == "fresh-compare":
        same, rep = scratch.compare_fresh(params, params["database"])
        print(json.dumps({"same": same, **{k: v for k, v in rep.items() if k != "diff"}}, indent=1, default=str))
        if not same:
            print("\n".join(rep["diff"]))
        return 0 if same else 1
    elif args.cmd == "init-pepper":
        made = apikeys.make_pepper_file(cfg.api_key_pepper_file)
        print("created" if made else "exists already")
    elif args.cmd == "accept-pepper":
        # After a deliberate change of the API key pepper: the health answer reads ok again. Keys made under the earlier
        # pepper stay refused; they are made again.
        pool = db.Pool(params, size=1)
        try:
            changed = apikeys.accept_pepper(pool, apikeys.read_pepper(cfg.api_key_pepper_file))
        finally:
            pool.close()
        print("recorded the current pepper" if changed else "the current pepper was recorded already")
    elif args.cmd == "init-secret-key":
        from .people import config as C
        made = C.make_secret_key(cfg.secret_key_file)
        print("created" if made else "exists already")
    elif args.cmd == "files-copy-to-s3":
        from .files import copys3
        pool = db.Pool(params, size=1)
        try:
            out = copys3.copy(pool, cfg, dry_run=args.dry_run)
            print(json.dumps(out))
            if out["problems"]:
                return 1
        finally:
            pool.close()
    elif args.cmd == "sweep-files":
        from .files import sweep
        pool = db.Pool(params, size=1)
        try:
            print(json.dumps(sweep.sweep(pool, cfg, grace_hours=args.grace_hours, dry_run=args.dry_run)))
        finally:
            pool.close()
    elif args.cmd == "bootstrap":
        print(json.dumps(bootstrap(cfg, args.email, args.firstname, args.lastname, args.team, args.key_file)))
    elif args.cmd == "audit-verify":
        if args.backup and args.checkpoint:
            print("--backup writes nothing: it can't save a checkpoint")
            return 1
        return audit_verify_backup(cfg) if args.backup else audit_verify(cfg, args.checkpoint)
    elif args.cmd == "audit-restore-record":
        return audit_restore_record(cfg, args)
    elif args.cmd == "access-index":
        from .audit import access
        pool = db.Pool(params, size=1)
        try:
            with pool.tx(readonly=not args.rebuild) as tx:
                out = {"rebuilt": access.rebuild_index(tx)} if args.rebuild else access.check_index(tx)
        finally:
            pool.close()
        print(json.dumps(out, default=str))
        return 0 if args.rebuild or out["ok"] else 1
    elif args.cmd in ("app-records-export", "app-records-import"):
        return app_records_command(cfg, args)
    elif args.cmd == "audit-copy-check":
        return audit_copy_check(cfg)
    elif args.cmd == "refused-tries":
        from .audit import refused
        pool = db.Pool(params, size=1)
        try:
            with pool.tx(readonly=True) as tx:
                print(json.dumps(refused.groups(tx, since=args.since), default=str, indent=1))
        finally:
            pool.close()
    elif args.cmd == "refused-remove":
        print(json.dumps(refused_remove(cfg)))
    elif args.cmd == "worker":
        from .db import audit_account as AA
        from .people import handover
        pool = db.Pool(params, size=1)
        try:
            AA.start_check(pool, cfg)       # #103 R103: an account that can turn the audit protections off doesn't start
            handover.later_start_check(pool, cfg)       # #103 R93 (6): a built-in value is refused at every start
        except handover.HandoverRefused as ex:
            print(str(ex))
            return 1
        finally:
            pool.close()
        from .worker import runner
        return runner.run(cfg, once=args.once, seconds=args.seconds)
    elif args.cmd == "platform-step":
        from . import platform_step
        try:
            platform_step.run(owner_params(params) if os.environ.get("OAP_STEP_OWNER_PASSWORD_FILE") else params,
                              args.step, args.dir, args.keep, args.source)
        except platform_step.StepError as e:
            print(str(e))
            return 1
    elif args.cmd == "sign-in-binding":
        if args.act not in ("status", "preflight"):
            from . import writelock
            pool = db.Pool(params, size=1)
            try:
                locked = writelock.is_locked(pool, cfg)
            finally:
                pool.close()
            if locked:
                # #103 R115 (3): not on C42's list, so refused while the lock is on, and nothing changes.
                print(writelock.LOCKED_MESSAGE + " oap sign-in-binding changes nothing while it is on.")
                return 1
        return sign_in_binding(cfg, args)
    elif args.cmd == "emergency-signin":
        return emergency_signin(cfg, args)       # not a route and not under the write lock: it is the way back in
    elif args.cmd == "provider-mfa-values":
        return provider_mfa_values(cfg, args)       # not a route: works with the write lock on, as R95 (6) says
    elif args.cmd == SETUP_COMMAND:
        return setup_write_lock_credential(cfg, args)
    elif args.cmd == "restore-check":
        return restore_update_check_command(cfg, False)
    elif args.cmd == "update-check":
        return restore_update_check_command(cfg, True, args.from_version)
    elif args.cmd == "handover-check":
        return handover_check_command(cfg)
    elif args.cmd in ("audit-protection-check", "secure-audit"):
        return audit_account_command(cfg, args)
    elif args.cmd == "write-lock-before-restore":
        return write_lock_before_restore(cfg)
    elif args.cmd.startswith("grant-"):
        return grant_command(cfg, args)
    elif args.cmd == "mint-key" and args.grant is not None:
        if args.user is not None or args.team is not None or args.site_scope or args.read_only or args.name:
            print("--grant takes its account, team, scope and routes from the approved grant: give only --expect-email "
                  "and --key-file")
            return 1
        if not args.expect_email:
            print("--grant needs --expect-email, the address of the account the grant names")
            return 1
        return mint_grant_key(cfg, args.grant, args.expect_email, args.key_file)
    elif args.cmd == "provider-switch":
        return provider_switch(cfg, args)
    elif args.cmd == "mint-key":
        if args.user is None or args.team is None or not args.name:
            print("mint-key needs --user, --team and --name (or --grant)")
            return 1
        print(json.dumps(mint_key(cfg, args.user, args.team, args.name, args.key_file, args.read_only,
                                  args.site_scope, args.expect_email, args.operator)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
