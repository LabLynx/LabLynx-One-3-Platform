# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What an update needs from LabLynx OAP itself, run on the server by its own account.

    oap platform-step read-only-on | read-only-off | counts | backup:NAME | restore:NAME --dir DIR --keep KEEP

These work while the API is down, because an update has to be finished or undone then. They are the
platform's own commands: LabLynx OAP Host starts them as a service and holds no database credential
itself.

DIR is the folder the Host and the platform share. The only thing a step writes there is counts.json, and it
never reads anything from it.

KEEP is where backups live, and only the platform's account may write or read it: a step refuses a KEEP that
belongs to anyone else or that another account can write. The name of a backup is a plain file name inside
KEEP. A backup records the file's SHA-256 next to it at the moment it is made, and a restore takes only a
name a backup recorded, whose file still has that digest. So the Host can say which of the platform's own
backups to restore, and nothing else: it cannot hand a restore a file of its own, read a backup, or replace
one.
"""
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import time

from . import db

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\Z", re.ASCII)
COUNTS = {"entries": "SELECT count(*) FROM oap.records WHERE kind_id = 1", "items": "SELECT count(*) FROM oap.records WHERE kind_id = 2",
          "people": "SELECT count(*) FROM oap.users", "teams": "SELECT count(*) FROM oap.teams", "files": "SELECT count(*) FROM oap.uploads"}
DUMPS, DIGESTS = "dumps", "digests"
CHUNK = 1 << 20


class StepError(Exception):
    pass


def _name(name):
    if not NAME.match(name):
        raise StepError("that is not a backup name")
    return name


def _own_folder(path):
    """A folder that is this account's alone: owned by it, and no other account can write into it or read it."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        os.mkdir(path, 0o700)
        st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise StepError("the backup folder must belong to the platform's account alone (mode 0700)")
    return path


def _keep(keep, shared):
    """The two folders inside KEEP, after checking KEEP is the platform's own and is not the shared folder."""
    if not keep:
        raise StepError("no backup folder was given")
    if shared and os.path.realpath(keep) == os.path.realpath(shared):
        raise StepError("the backup folder must not be the folder shared with the Host")
    root = _own_folder(keep)
    return _own_folder(os.path.join(root, DUMPS)), _own_folder(os.path.join(root, DIGESTS))




def _digest_of(fh):
    h = hashlib.sha256()
    fh.seek(0)
    for block in iter(lambda: fh.read(CHUNK), b""):
        h.update(block)
    fh.seek(0)
    return h.hexdigest()


def _write_new(folder, name, data, mode=0o600):
    """Write a file under a temporary name and rename it into place, so a link planted under NAME is replaced, never
    followed."""
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".step-")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, os.path.join(folder, name))
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


# From an update's backup until the update finishes or is undone, no audit checkpoint is saved or copied, so an
# automatic rollback never loses one (#103 R90 (e)). The backup step sets the hold before it dumps, so a database put
# back from that backup still holds it; read-only-off, the last step of an update finished or undone, ends it and
# queues a whole-chain verification for the worker.
UPDATE_HOLD = "audit_update_hold"

# The steps of an update's one backup set (oap/update_set.py, #111 R68): folder parts, a clean database restore, the
# database sums, and read_only before and after the update.
UPDATE_SET_STEPS = ("folder-backup", "folder-restore", "folder-tree", "part-check", "restore-clean", "db-sums",
                    "read-only-state", "update-end", "db-version", "folder-compare", "update-record")


def read_only(params, on):
    con = db.connect(params)
    try:
        con.run("BEGIN")
        con.run("INSERT INTO oap.site_config (name, value) VALUES ('read_only', :v) "
                "ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, updated_at = now()", v="1" if on else "0")
        if not on:
            held = con.run("DELETE FROM oap.site_config WHERE name = :n RETURNING 1", n=UPDATE_HOLD)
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


def hold_audit_checkpoints(params):
    con = db.connect(params)
    try:
        con.run("INSERT INTO oap.site_config (name, value) VALUES (:n, to_char(now() AT TIME ZONE 'UTC', "
                "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
                n=UPDATE_HOLD)
    finally:
        con.close()


def update_hold(tx):
    """When the update hold began (text), or None."""
    return tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=UPDATE_HOLD)


def counts(params):
    con = db.connect(params)
    try:
        return {name: con.run(COUNTS[name])[0][0] for name in COUNTS}
    finally:
        con.close()


def backup(params, keep, name, shared=None):
    """A custom-format dump of the oap schema into KEEP, and its digest recorded beside it."""
    dumps, digests = _keep(keep, shared)
    _name(name)
    hold_audit_checkpoints(params)
    fd, tmp = tempfile.mkstemp(dir=dumps, prefix=".step-")
    os.close(fd)
    try:
        reach, env = db.pg_tool(params)
        subprocess.run(["pg_dump", "--format=custom", "--schema=oap", "--file=" + tmp] + reach
                       + ["--dbname=" + params["database"]], env=env, check=True, capture_output=True, text=True)
        with open(tmp, "rb") as fh:
            digest, size = _digest_of(fh), os.fstat(fh.fileno()).st_size
        os.replace(tmp, os.path.join(dumps, name))
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    record = {"name": name, "sha256": digest, "size": size, "made": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    _write_new(digests, name + ".json", json.dumps(record, sort_keys=True).encode("utf-8"))
    return record


def _recorded(digests, name):
    try:
        fd = os.open(os.path.join(digests, name + ".json"), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise StepError("no backup of that name was made by the platform")
    with os.fdopen(fd, "rb") as fh:
        try:
            record = json.loads(fh.read().decode("utf-8"))
        except ValueError:
            raise StepError("the record of that backup cannot be read, so it is not restored")
    if not isinstance(record, dict) or record.get("name") != name or not isinstance(record.get("sha256"), str):
        raise StepError("the record of that backup cannot be read, so it is not restored")
    return record


def restore(params, keep, name, shared=None):
    """Only a backup this step made, unchanged since. All of it or none of it: one transaction, and a failure leaves
    the database as it was. The file is checked and restored through one open handle, so it cannot be swapped between
    the two."""
    dumps, digests = _keep(keep, shared)
    record = _recorded(digests, _name(name))
    try:
        fd = os.open(os.path.join(dumps, name), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise StepError("the backup of that name is missing")
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise StepError("the backup of that name is not the platform's own file, so it is not restored")
        if st.st_size != record.get("size") or _digest_of(fh) != record["sha256"]:
            raise StepError("the backup of that name has changed since it was made, so it is not restored")
        before = _write_lock_before(params)
        reach, env = db.pg_tool(params)
        subprocess.run(["pg_restore", "--clean", "--if-exists", "--single-transaction", "--exit-on-error"] + reach
                       + ["--dbname=" + params["database"]], stdin=fh, env=env, check=True, capture_output=True)
        try:
            _write_lock_after(params, before)
        except BaseException:
            _write_lock_clear(params)       # the backup's own time must never come back as an open window
            raise


# THE INSTALLATION WRITE LOCK THROUGH AN AUTOMATIC ROLLBACK (#103 R115 (6)). This restore is the automatic rollback of a
# failed update. It keeps the time that was in force just before it and never makes it later, so any cancellation or
# earlier time Core set still applies; the latest time seen and the last accepted issue time never move back; and it
# keeps the current write-lock credential (every credential row as it stood, ended ones still ended).
def _write_lock_before(params):
    con = db.connect(params)
    try:
        if not con.run("SELECT to_regclass('oap.write_lock') IS NOT NULL")[0][0]:
            return None
        cols = ("writes_until", "latest_seen", "last_issue_at", "credential_id", "ended_noted_for", "note",
                "count_boot", "count_mono", "waiting", "read_only_wanted")
        row = con.run("SELECT %s FROM oap.write_lock WHERE id = 1" % ", ".join(cols))
        creds = con.run("SELECT id, salt, token_hash, created_at, ended_at, ended_why FROM oap.write_lock_credentials")
        return {"row": dict(zip(cols, row[0])) if row else None, "creds": creds}
    finally:
        con.close()


def _write_lock_after(params, before):
    if before is None:
        return
    con = db.connect(params)
    try:
        con.run("BEGIN")
        if not con.run("SELECT to_regclass('oap.write_lock') IS NOT NULL")[0][0]:
            con.run("ROLLBACK")
            return
        for cid, salt, h, created, ended, why in before["creds"]:
            have = con.run("SELECT ended_at FROM oap.write_lock_credentials WHERE id = :i", i=cid)
            if not have:
                con.run("INSERT INTO oap.write_lock_credentials (id, salt, token_hash, created_at, ended_at, ended_why) "
                        "VALUES (:i, :s, :h, :c, :e, :w)", i=cid, s=salt, h=h, c=created, e=ended, w=why)
            elif have[0][0] is None and ended is not None:
                con.run("UPDATE oap.write_lock_credentials SET ended_at = :e, ended_why = :w WHERE id = :i",
                        i=cid, e=ended, w=why)
        con.run("SELECT setval(pg_get_serial_sequence('oap.write_lock_credentials', 'id'), "
                "GREATEST((SELECT max(id) FROM oap.write_lock_credentials), 1))")
        if not con.run("SELECT 1 FROM oap.write_lock WHERE id = 1"):
            con.run("INSERT INTO oap.write_lock (id) VALUES (1)")
        b = before["row"] or {}
        con.run("UPDATE oap.write_lock SET writes_until = :u, credential_id = :c, note = :n, ended_noted_for = :e, "
                "latest_seen = GREATEST(latest_seen, CAST(:s AS timestamptz)), "
                "last_issue_at = GREATEST(last_issue_at, CAST(:i AS timestamptz)), "
                "count_boot = :cb, count_mono = :cm, waiting = :w, read_only_wanted = :ro, nonce_hash = NULL WHERE id = 1",
                u=b.get("writes_until"), c=b.get("credential_id"), n=b.get("note"), e=b.get("ended_noted_for"),
                s=b.get("latest_seen"), i=b.get("last_issue_at"), cb=b.get("count_boot"), cm=b.get("count_mono"),
                w=bool(b.get("waiting")), ro=bool(b.get("read_only_wanted")))
        con.run("COMMIT")
    finally:
        con.close()


def _write_lock_clear(params):
    """When the time in force can't be put back, the installation is left locked (the value cleared), never open on the
    backup's time (#103 R115 (6): never later)."""
    try:
        con = db.connect(params)
        try:
            con.run("UPDATE oap.write_lock SET writes_until = NULL, nonce_hash = NULL WHERE id = 1")
        finally:
            con.close()
    except Exception:  # noqa: BLE001 - the original failure is the one reported
        pass


def run(params, step, folder, keep=None, source=None):
    if step.split(":", 1)[0] in UPDATE_SET_STEPS:
        from . import update_set
        return update_set.run(params, step, folder, keep, source)
    if step == "read-only-on":
        read_only(params, True)
    elif step == "read-only-off":
        read_only(params, False)
    elif step == "counts":
        found = counts(params)
        _write_new(folder, "counts.json", json.dumps(found).encode("utf-8"), 0o640)     # the Host reads it, by its group
    elif step.startswith("backup:"):
        backup(params, keep, _name(step[len("backup:"):]), folder)
    elif step.startswith("restore:"):
        restore(params, keep, _name(step[len("restore:"):]), folder)
    else:
        raise StepError("no such step")
