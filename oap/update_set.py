# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The parts of an update's one backup set that are folders, and the database sums an update checks with
(#111 R68 (3), (6), (7); #103 R52, R90 (e)).

An update backs up the database, the file store and every application's data folder together, from one moment with
nothing writing. The database part is platform_step.backup (a custom-format dump of the oap schema, its digest recorded
beside it). This module adds the rest:

  * FOLDER PARTS. A folder is archived into KEEP (the platform's own backup folder) as one uncompressed tar, written under
    a temporary name and renamed into place. Its record, beside the dump records, holds the archive's SHA-256 and size and
    the folder's TREE: every entry's path, kind, mode, size and, for a file, the SHA-256 of its bytes. The archive is then
    read back in full, and its tree must equal the one taken from the folder, or the part is not complete.
  * A RESTORE INTO A CLEAN PLACE. A folder part is restored only from an archive this step made, unchanged since (its
    digest). It is unpacked into a staging folder inside the destination (the destination may be a volume's mount point,
    which cannot be renamed), the staging tree must equal the recorded tree, and only then is everything else in the
    destination set aside and the staging folder's contents moved up. So no old file, and no file the update added, is
    mixed in with the restored ones. A restore interrupted half way is finished, or started again, by running it again.
  * DATABASE SUMS. One SHA-256 per table of the oap schema, over its rows in a fixed order, and one over the schema's
    definition. Two sums that agree mean the same rows and the same tables, columns, indexes and functions.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time

from . import db
from . import platform_step as P

STAGE, ASIDE = ".oap-restore-staging", ".oap-restore-aside"
CHUNK = 1 << 20
TABLE = re.compile(r"[a-z_][a-z0-9_]{0,62}")


class SetError(P.StepError):
    pass


# --------------------------------------------------------------------------------------------------------- the tree
def _file_sum(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def tree(folder, skip=(STAGE, ASIDE)):
    """Every entry under FOLDER, in a fixed order: [path, kind, mode, size, sha256 or link target]. The folder itself
    is not an entry, so a mount point's own owner and mode never count."""
    out = []
    for here, dirs, files in os.walk(folder, followlinks=False):
        rel_here = os.path.relpath(here, folder)
        if rel_here == ".":
            dirs[:] = [d for d in dirs if d not in skip]
        dirs.sort()
        for name in sorted(dirs + files):
            path = os.path.join(here, name)
            rel = os.path.normpath(os.path.join(rel_here, name))
            st = os.lstat(path)
            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISLNK(st.st_mode):
                out.append([rel, "l", mode, 0, os.readlink(path)])
            elif stat.S_ISDIR(st.st_mode):
                out.append([rel, "d", mode, 0, ""])
            elif stat.S_ISREG(st.st_mode):
                out.append([rel, "f", mode, st.st_size, _file_sum(path)])
            else:
                raise SetError("%s is neither a file, a folder nor a link, so the folder is not backed up" % rel)
    out.sort(key=lambda e: e[0])
    return out


def tree_sum(entries):
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode("utf-8")).hexdigest()


def _tree_of_archive(path):
    """The tree an archive holds, read back in full (every file's bytes hashed)."""
    out = []
    with tarfile.open(path, "r:") as tf:
        for m in tf:
            rel = os.path.normpath(m.name)
            if m.isdir():
                out.append([rel, "d", m.mode, 0, ""])
            elif m.issym():
                out.append([rel, "l", m.mode, 0, m.linkname])
            elif m.isreg():
                h = hashlib.sha256()
                fh = tf.extractfile(m)
                for block in iter(lambda: fh.read(CHUNK), b""):
                    h.update(block)
                out.append([rel, "f", m.mode, m.size, h.hexdigest()])
            else:
                raise SetError("the archive holds an entry that is neither a file, a folder nor a link")
    out.sort(key=lambda e: e[0])
    return out


# -------------------------------------------------------------------------------------------------- folder parts
def backup_folder(keep, name, source, shared=None):
    """Archive SOURCE into KEEP under NAME, read it back, and record it. Returns the record."""
    dumps, digests = P._keep(keep, shared)
    P._name(name)
    if not os.path.isdir(source):
        raise SetError("the folder to back up is missing")
    before = tree(source)
    fd, tmp = tempfile.mkstemp(dir=dumps, prefix=".step-")
    os.close(fd)
    try:
        with tarfile.open(tmp, "w:", format=tarfile.PAX_FORMAT) as tf:
            for rel, kind, mode, _size, _x in before:
                ti = tf.gettarinfo(os.path.join(source, rel), arcname=rel)
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = ""
                ti.mtime = 0          # the archive depends on the contents only, so the same folder gives the same digest
                if kind == "f":
                    with open(os.path.join(source, rel), "rb") as fh:
                        tf.addfile(ti, fh)
                else:
                    tf.addfile(ti)
        with open(tmp, "rb") as fh:
            digest, size = P._digest_of(fh), os.fstat(fh.fileno()).st_size
        read_back = _tree_of_archive(tmp)
        if read_back != before or tree(source) != before:
            raise SetError("the folder changed while it was backed up, or the archive does not read back the same, "
                           "so the part is not complete")
        os.replace(tmp, os.path.join(dumps, name))
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    record = {"name": name, "kind": "folder", "sha256": digest, "size": size, "entries": len(before),
              "tree_sha256": tree_sum(before), "made": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    P._write_new(digests, name + ".json", json.dumps(record, sort_keys=True).encode("utf-8"))
    return record


def _safe_member(m):
    rel = os.path.normpath(m.name)
    if rel.startswith("/") or rel == ".." or rel.startswith("../") or rel in (STAGE, ASIDE):
        raise SetError("the archive names a place outside the folder, so it is not restored")
    if m.issym() and (m.linkname.startswith("/") or ".." in m.linkname.split("/")):
        raise SetError("the archive holds a link that leaves the folder, so it is not restored")
    if not (m.isreg() or m.isdir() or m.issym()):
        raise SetError("the archive holds an entry that is neither a file, a folder nor a link")
    return rel


def _opened_part(keep, name, shared):
    dumps, digests = P._keep(keep, shared)
    record = P._recorded(digests, P._name(name))
    if record.get("kind") != "folder":
        raise SetError("that backup is not a folder part")
    try:
        fd = os.open(os.path.join(dumps, name), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise SetError("the backup of that name is missing")
    fh = os.fdopen(fd, "rb")
    st = os.fstat(fh.fileno())
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        fh.close()
        raise SetError("the backup of that name is not the platform's own file, so it is not restored")
    if st.st_size != record.get("size") or P._digest_of(fh) != record["sha256"]:
        fh.close()
        raise SetError("the backup of that name has changed since it was made, so it is not restored")
    return fh, record


def check_part(keep, name, shared=None):
    """A part is usable only when its file still has the recorded digest (and, for a folder, still reads back to the
    recorded tree)."""
    dumps, digests = P._keep(keep, shared)
    record = P._recorded(digests, P._name(name))
    if record.get("kind") == "folder":
        fh, record = _opened_part(keep, name, shared)
        with fh:
            with tarfile.open(fileobj=fh, mode="r:") as tf:
                del tf
        if tree_sum(_tree_of_archive(os.path.join(dumps, name))) != record["tree_sha256"]:
            raise SetError("the archive no longer reads back to the recorded folder")
        return record
    try:
        fd = os.open(os.path.join(dumps, name), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise SetError("the backup of that name is missing")
    with os.fdopen(fd, "rb") as fh:
        if os.fstat(fh.fileno()).st_size != record.get("size") or P._digest_of(fh) != record["sha256"]:
            raise SetError("the backup of that name has changed since it was made")
    return record


def _clear_leftovers(dest):
    for d in (STAGE, ASIDE):
        p = os.path.join(dest, d)
        if os.path.lexists(p):
            shutil.rmtree(p)


def restore_folder(keep, name, dest, shared=None):
    """Put DEST back exactly as the part recorded it: nothing old, nothing added, mixed in."""
    if not os.path.isdir(dest):
        raise SetError("the folder to restore into is missing")
    fh, record = _opened_part(keep, name, shared)
    _clear_leftovers(dest)
    stage = os.path.join(dest, STAGE)
    os.mkdir(stage, 0o700)
    with fh:
        with tarfile.open(fileobj=fh, mode="r:") as tf:
            members = tf.getmembers()
            for m in members:
                _safe_member(m)
            # 'data' refuses anything absolute, outside, or special a second time; the checks above say why in words.
            tf.extractall(stage, members=members, filter="data")
            for m in members:                       # the filter may drop modes; the record keeps them
                p = os.path.join(stage, os.path.normpath(m.name))
                if not m.issym():
                    os.chmod(p, m.mode)
    if tree_sum(tree(stage, skip=())) != record["tree_sha256"]:
        shutil.rmtree(stage)
        raise SetError("the restored folder does not match the backup's record, so the old one is kept")
    aside = os.path.join(dest, ASIDE)
    os.mkdir(aside, 0o700)
    for n in sorted(os.listdir(dest)):
        if n not in (STAGE, ASIDE):
            os.rename(os.path.join(dest, n), os.path.join(aside, n))
    for n in sorted(os.listdir(stage)):
        os.rename(os.path.join(stage, n), os.path.join(dest, n))
    os.rmdir(stage)
    shutil.rmtree(aside)
    if tree_sum(tree(dest)) != record["tree_sha256"]:
        raise SetError("the folder does not match the backup's record after the restore")
    return record


# ------------------------------------------------------------------------------------------------ the database
def restore_clean(params, keep, name, shared=None):
    """The update's database restore: the oap schema is dropped and the dump put back in one transaction, so tables,
    columns and rows a newer version added are gone with the rest (a pg_restore --clean drops only what the dump
    names). The write-lock time follows #103 R115 (6), as platform_step.restore keeps it."""
    dumps, digests = P._keep(keep, shared)
    record = P._recorded(digests, P._name(name))
    try:
        fd = os.open(os.path.join(dumps, name), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise SetError("the backup of that name is missing")
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise SetError("the backup of that name is not the platform's own file, so it is not restored")
        if st.st_size != record.get("size") or P._digest_of(fh) != record["sha256"]:
            raise SetError("the backup of that name has changed since it was made, so it is not restored")
        before = P._write_lock_before(params)
        reach, env = db.pg_tool(params)
        # --file=- only writes the script; the reach arguments are given so the tool is never pointed at a default server
        script = subprocess.run(["pg_restore", "--file=-", "--exit-on-error"] + reach, stdin=fh, env=env, check=True,
                                capture_output=True).stdout
    body = b"DROP SCHEMA IF EXISTS oap CASCADE;\nDROP SCHEMA IF EXISTS occ CASCADE;\n" + script
    r = subprocess.run(["psql", "--no-psqlrc", "--quiet", "--single-transaction", "--set=ON_ERROR_STOP=1",
                        "--file=-"] + reach + ["--dbname=" + params["database"]], input=body, env=env,
                       capture_output=True)
    if r.returncode != 0:
        raise SetError("the database could not be put back, and it is as it was before the restore: %s"
                       % r.stderr.decode("utf-8", "replace").strip()[-300:])
    try:
        P._write_lock_after(params, before)
    except BaseException:
        P._write_lock_clear(params)
        raise
    return record


def db_sums(params):
    """{"tables": {table: sha256 of its rows in order}, "schema": sha256 of the oap schema's definition}."""
    con = db.connect(params)
    try:
        names = [r[0] for r in con.run("SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                                       "WHERE n.nspname = 'oap' AND c.relkind IN ('r', 'p') ORDER BY c.relname")]
        tables = {}
        for t in names:
            rows = con.run("SELECT coalesce(string_agg(md5(x::text), ',' ORDER BY md5(x::text)), '') "
                           "FROM oap.%s x" % db.ident(t, TABLE))[0][0]
            tables[t] = hashlib.sha256(rows.encode("utf-8")).hexdigest()
    finally:
        con.close()
    return {"tables": tables, "schema": schema_sum(params)}


# The schema's definition, from the catalog: each table's columns (name, type, not null, default), each index's
# definition, each constraint's and trigger's name and kind, each function's signature and body, each sequence. A
# constraint's text is left out on purpose: PostgreSQL prints a CHECK read back from a dump with fewer parentheses
# than the migration wrote, so its text differs while it is the same constraint.
SCHEMA_PARTS = (
    "SELECT 'col', c.relname || '.' || a.attname || ':' || format_type(a.atttypid, a.atttypmod) || ':' || a.attnotnull "
    "|| ':' || coalesce(pg_get_expr(d.adbin, d.adrelid), '') FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
    "JOIN pg_namespace n ON n.oid = c.relnamespace LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum "
    "WHERE n.nspname = 'oap' AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped",
    "SELECT 'idx', indexdef FROM pg_indexes WHERE schemaname = 'oap'",
    "SELECT 'con', c.relname || '.' || k.conname || ':' || k.contype::text FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid "
    "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'oap'",
    "SELECT 'trg', c.relname || '.' || t.tgname || ':' || t.tgenabled::text FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
    "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'oap' AND NOT t.tgisinternal",
    "SELECT 'fn', p.proname || '(' || pg_get_function_identity_arguments(p.oid) || '):' || md5(p.prosrc) FROM pg_proc p "
    "JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'oap'",
    "SELECT 'seq', c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'oap' "
    "AND c.relkind = 'S'",
)


def schema_sum(params):
    con = db.connect(params)
    try:
        found = con.run(SCHEMA_PARTS[0]) + con.run(SCHEMA_PARTS[1]) + con.run(SCHEMA_PARTS[2]) + \
            con.run(SCHEMA_PARTS[3]) + con.run(SCHEMA_PARTS[4]) + con.run(SCHEMA_PARTS[5])
        rows = sorted("%s %s" % (k, v) for k, v in found)
    finally:
        con.close()
    return hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest()


def read_only_state(params):
    con = db.connect(params)
    try:
        r = con.run("SELECT value FROM oap.site_config WHERE name = 'read_only'")
        return bool(r) and r[0][0] == "1"
    finally:
        con.close()


def end_update(params, read_only_was):
    """The update finished or was undone: read_only goes back to what it was before it, the audit hold ends and a
    whole-chain verification is queued (#103 R90 (e)). An installation that was read-only before stays read-only."""
    con = db.connect(params)
    try:
        con.run("BEGIN")
        con.run("INSERT INTO oap.site_config (name, value) VALUES ('read_only', :v) "
                "ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, updated_at = now()", v="1" if read_only_was else "0")
        held = con.run("DELETE FROM oap.site_config WHERE name = :n RETURNING 1", n=P.UPDATE_HOLD)
        if held:
            con.run("INSERT INTO oap.jobs (kind, payload, dedupe_key) VALUES ('audit-verify', '{}'::jsonb, "
                    "'update:audit-verify') ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL AND "
                    "state IN ('queued','running') DO NOTHING")
        con.run("COMMIT")
    except BaseException:
        con.run("ROLLBACK")
        raise
    finally:
        con.close()


# ------------------------------------------------------------------------------------- what an update checks first
def db_version(params):
    """The running database server's PostgreSQL version: an update that would change its major version is refused
    before anything changes, because that needs its own approved procedure (#111 R67 (4))."""
    con = db.connect(params)
    try:
        num = int(con.run("SHOW server_version_num")[0][0])
    finally:
        con.close()
    return {"server_version_num": num, "major": num // 10000}


def folder_compare(keep, name, source, shared=None):
    """What going back to a kept folder part would lose (#111 R68 (10)): every entry the folder holds now that the part
    does not hold as it is (added or changed since), and every entry the part holds that is gone now (it comes back).
    Read from the part's own archive, after its digest is checked; nothing is changed."""
    fh, record = _opened_part(keep, name, shared)
    fh.close()
    dumps, _ = P._keep(keep, shared)
    then = {e[0]: e for e in _tree_of_archive(os.path.join(dumps, name))}
    now = {e[0]: e for e in tree(source)}
    lost = sorted(p for p, e in now.items() if then.get(p) != e)
    back = sorted(p for p in then if p not in now)
    return {"name": name, "entries_now": len(now), "entries_then": len(then), "lost": len(lost), "lost_paths": lost[:50],
            "lost_sha256": hashlib.sha256("\n".join(lost).encode("utf-8")).hexdigest(), "comes_back": len(back),
            "tree_now_sha256": tree_sum(sorted(now.values(), key=lambda e: e[0]))}


# ----------------------------------------------------------------------------------- the update's lasting record
# What the update procedure sends into the audit log once, when the platform can take it (#111 R14, R68 (12)). The
# procedure keeps each outcome in its own lasting record first, and sends it after writes reopen; sending it again
# never writes it twice (one entry per kept record: its update ID, result and the SHA-256 of the kept row).
RECORD_KEYS = {"update_id": str, "kind": str, "result": str, "reason": str, "from": str, "to": str, "approved_by": str,
               "done_by": str, "plan_sha256": str, "set": dict, "went_back_to": str, "postgres_major": int,
               "records": dict, "at": str, "reasons": list, "record_sha256": str}
RECORD_RESULTS = ("ok", "failed", "rolled_back", "refused", "gone_back")
PLATFORM_APP = "lablynx-oap"


def _record_of(text):
    import base64
    import binascii
    try:
        raw = base64.urlsafe_b64decode(text.encode("ascii") + b"=" * (-len(text) % 4))
        row = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, binascii.Error):
        raise SetError("the update record is not base64 JSON")
    if not isinstance(row, dict) or len(raw) > 16384:
        raise SetError("the update record is one JSON object of at most 16 KB")
    bad = sorted(k for k, v in row.items() if k not in RECORD_KEYS or not (v is None or isinstance(v, RECORD_KEYS[k])))
    if bad:
        raise SetError("the update record has fields it may not have: %s" % ", ".join(bad))
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,60}$", str(row.get("update_id") or "")):
        raise SetError("the update record names no update ID")
    if row.get("result") not in RECORD_RESULTS:
        raise SetError("the update record's result is one of %s" % ", ".join(RECORD_RESULTS))
    return row


def update_record(params, text):
    """One audit entry for the update's outcome, and the Host's report of the platform's version beside the Host's
    other reports (oap.host_reports, app lablynx-oap), in one transaction. Exactly once per update ID and result."""
    from .audit import writer as audit
    row = _record_of(text)
    action = "rollback" if row["result"] == "gone_back" else "update"
    version = row.get("to") if row["result"] in ("ok", "gone_back") else row.get("from")
    pool = db.Pool(params, size=1)
    try:
        with pool.tx() as tx:
            tx.run("SELECT pg_advisory_xact_lock(hashtext('oap.update_record'))")
            if tx.val("SELECT 1 FROM oap.audit_events WHERE category IN ('package.update', 'package.rollback') "
                      "AND detail->>'update_id' = :u AND detail->>'result' = :r "
                      "AND detail->>'record_sha256' IS NOT DISTINCT FROM :h", u=row["update_id"], r=row["result"],
                      h=row.get("record_sha256")):
                return {"update_id": row["update_id"], "result": row["result"], "sent": "before"}
            if row["result"] != "refused":
                tx.run("INSERT INTO oap.host_reports (app, unit, version, sha256, action, result, step, reason, left_behind, "
                       "from_version, to_version, approved_by) VALUES (:a, '', :v, NULL, :ac, :r, :st, :re, '[]'::jsonb, :f, "
                       ":t, :b)", a=PLATFORM_APP, v=version, ac=action, r="ok" if row["result"] == "gone_back" else row["result"],
                       st="update %s" % row["update_id"], re=str(row.get("reason") or "")[:2000], f=row.get("from"),
                       t=row.get("to"), b=str(row.get("approved_by") or "")[:200] or None)
            audit.write(tx, audit.Actor(kind="system"), "package." + action, target="package",
                        new="%s %s" % (PLATFORM_APP, version), detail=dict(row, app=PLATFORM_APP))
    finally:
        pool.close()
    return {"update_id": row["update_id"], "result": row["result"], "sent": "now"}


def write_json(folder, name, value):
    P._write_new(folder, name, json.dumps(value, sort_keys=True).encode("utf-8"), 0o640)



def run(params, step, folder, keep=None, source=None):
    """The update-set steps of `oap platform-step`. What a step finds goes into FOLDER (the folder shared with the
    Host) as JSON; it never reads anything from there."""
    word, _, arg = step.partition(":")
    if (word in ("folder-tree", "db-sums", "read-only-state", "db-version")) == bool(arg) or (step.endswith(":") and not arg):
        raise SetError("that step takes no name" if arg else "that step needs a name")
    if word in ("folder-backup", "folder-restore", "folder-tree", "folder-compare") and not source:
        raise SetError("--source names the folder")
    if word == "folder-backup":
        write_json(folder, "part-%s.json" % P._name(arg), backup_folder(keep, arg, source, folder))
    elif word == "folder-restore":
        restore_folder(keep, P._name(arg), source, folder)
    elif word == "folder-tree":
        entries = tree(source)
        write_json(folder, "tree.json", {"entries": len(entries), "tree_sha256": tree_sum(entries)})
    elif word == "part-check":
        write_json(folder, "part-%s.json" % P._name(arg), check_part(keep, arg, folder))
    elif word == "restore-clean":
        restore_clean(params, keep, P._name(arg), folder)
    elif word == "db-sums":
        write_json(folder, "db-sums.json", db_sums(params))
    elif word == "read-only-state":
        write_json(folder, "read-only.json", {"read_only": read_only_state(params)})
    elif word == "db-version":
        write_json(folder, "db-version.json", db_version(params))
    elif word == "folder-compare":
        write_json(folder, "compare-%s.json" % P._name(arg), folder_compare(keep, arg, source, folder))
    elif word == "update-record":
        write_json(folder, "update-record.json", update_record(params, arg))
    elif word == "update-end":
        if arg not in ("on", "off"):
            raise SetError("update-end:on or update-end:off names what read_only was before the update")
        end_update(params, arg == "on")
    else:
        raise SetError("no such step")
