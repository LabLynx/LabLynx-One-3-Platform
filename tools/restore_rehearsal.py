# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# LIVE SYSTEM: with the Swarm driver this stops and starts the services of a running lablynxone stack, backs up and
# restores its database, file store, application data and keys, and can create missing Swarm secrets and configs from a
# kept copy. Run it only on a server named in an approved go (release item 5.7). Its tests use stand-in drivers.
"""BACKUP, RESTORE AND REINSTALL, proved (release item 5.7; #111 R13, R68 (3), (7), (9); #103 R44, R52).

    python3 -I tools/restore_rehearsal.py --state DIR backup RUN [--app SHORT=SERVICE:VOLUME ...] [--by NAME]
    python3 -I tools/restore_rehearsal.py --state DIR compare RUN       read-only: what differs from the backup now
    python3 -I tools/restore_rehearsal.py --state DIR explain RUN       read-only: the columns and files behind each difference
    python3 -I tools/restore_rehearsal.py --state DIR keys-restore RUN  put back missing keys from the kept copy
    python3 -I tools/restore_rehearsal.py --state DIR restore RUN       put the whole backup back and check it
    python3 -I tools/restore_rehearsal.py --state DIR resume            finish a restore that stopped
    python3 -I tools/restore_rehearsal.py --state DIR abandon           close a backup that never got its keys, starting nothing
    python3 -I tools/restore_rehearsal.py --state DIR use-app-keys APP=SECRET ... --by NAME --why TEXT
                                                                       move applications onto their own named key secrets
    python3 -I tools/restore_rehearsal.py --state DIR status

Built only from the update procedure's proved parts (oap_host.stack_update): the same close (read_only on, maintenance
page, every writer stopped and confirmed), the same backup set (database dump read back, per-table sums and schema,
record counts, the file store and each application's data folder as per-file trees), the same clean restore with its
comparisons, and the same reopening. Two things are added:

  * KEYS. The stack's secrets and configs and the protected write-lock record are copied, value for value, into a
    folder only root can open, with each one's SHA-256; no value is ever printed. `compare` reads the live values again
    and compares the sums; `keys-restore` creates a secret or config that is missing from the copy (a reinstall), and
    refuses one that exists with a different value. The write-lock record is never put back (no restore changes it,
    #111 R72): its difference is reported, and a restore keeps the installation's lock as it stands, as the automatic
    rollback's clean restore does (#103 R115 (6)).
  * LICENSE. LabLynx.One's license and installation ID live in its own data folder (license/license.json,
    license/installation-id), so they are an application data part (--app) and come back with it.

`restore` needs the backup's own images to be running (restore into the same version; after a reinstall, install that
version first), and the live keys to equal the backup's (run `keys-restore` first after a reinstall). If a restore step
fails everything stays closed (exit 3) and `resume` carries on from the same set, as an update's rollback does.

Exit codes: 0 done and equal, 1 a difference found (compare) or a backup that could not be made (nothing changed),
2 refused before anything changed, 3 a restore that stopped (closed; resume)."""
import argparse
import hashlib
import json
import os
import re
import shutil
import sys


sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "host"))
from oap_host import stack_update as SU  # noqa: E402  (run from the Platform checkout, like the update tool)

RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,60}$")
NOTICE = ("LabLynx.One is being backed up or restored. This is planned downtime: no changes can be made until it "
          "finishes.")
# The platform's own bookkeeping, which moves whenever the installation is open: its worker's schedule and jobs, the
# write lock's clock, the audit log and its checkpoints (closing and reopening are audited), and the site settings (the
# set is taken with read_only on). A compare made while the installation runs names these apart and doesn't count
# them; the restore's own comparison (rb:restore:db) is made with everything stopped and counts every table and the
# schema, which is the proof that a restore matches its backup.
ABANDON_REASON = "abandoned: the installation was replaced after the backup (wipe and reinstall); nothing to put back"
MOVES_BY_ITSELF = ("job_schedules", "jobs", "write_lock", "audit_events", "audit_checkpoints", "site_config",
                   # 5.7 r57-b4-2 (2026-12-11, step 1.2): every use of a key sets its last_used_at
                   # (oap/auth/apikeys.py), and the Host reports each application it starts (oap/packages/record.py)
                   "api_keys", "host_reports")


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def folder_sums(folder):
    """{relative path: SHA-256} of every file under FOLDER."""
    out = {}
    for here, dirs, files in os.walk(folder):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(here, f)
            out[os.path.relpath(p, folder)] = _sha(p)
    return out


WRITE_LOCK_PREFIX = "write-lock-record/"


HOST_PARTS = ("host-state", "host-app-settings")   # D.5062: the Host's state and its applications' key and settings files
APP_KEY_TARGET = "oap_api_key"         # where an application's service finds its key (oap_host/provisioner.py)
APP_KEY_PREFIX = "app-key--"           # a kept application key: secrets/app-key--<its secret's own name>
APP_SERVICE = re.compile(r"^oap-app-[a-z0-9][a-z0-9-]{0,60}$")
APP_SECRET = re.compile(r"^oap-app-[a-z0-9][a-z0-9-]{0,60}-key-[0-9a-f]{12}$")


def app_secret_names(sums):
    """The applications' key secrets a backup kept, by their own names."""
    return sorted(k.split("/", 1)[1][len(APP_KEY_PREFIX):] for k in sums
                  if k.startswith("secrets/" + APP_KEY_PREFIX))


def keys_only(sums):
    """The keys a restore puts back and compares: not the protected write-lock record, which no restore changes
    (#111 R72): it is copied and its difference reported, never put back, and the installation's lock stays as it is."""
    return {k: v for k, v in sums.items() if not k.startswith(WRITE_LOCK_PREFIX)}


def lock_only(sums):
    return {k: v for k, v in sums.items() if k.startswith(WRITE_LOCK_PREFIX)}


def key_diff(want, got):
    """Every key that is missing, added or different, in words."""
    out = []
    for k in sorted(set(want) | set(got)):
        if k not in got:
            out.append("%s is missing" % k)
        elif k not in want:
            out.append("%s is not in the backup" % k)
        elif want[k] != got[k]:
            out.append("%s differs" % k)
    return out


SKIP_DIRS = (".oap-restore-staging", ".oap-restore-aside")   # oap/update_set.py's tree() leaves these out
TABLE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")


def copy_rows(text, cols=None):
    """PostgreSQL COPY text (with its `COPY t (cols) FROM stdin;` line when it is pg_restore's) as (columns,
    {first column's value: [every field]}). Used only to name what differs; no value leaves this module."""
    rows = {}
    for line in text.splitlines():
        if line.startswith("COPY ") and cols is None:
            cols = [c.strip().strip('"') for c in line[line.index("(") + 1:line.rindex(")")].split(",")]
            continue
        if line == "\\." or not line or line.startswith(("--", "SET ", "SELECT ")):
            continue
        f = line.split("\t")
        if cols is not None and len(f) == len(cols):
            rows[f[0]] = f
    return cols or [], rows


# Tables whose first column is a NAME that may be shown (a setting's name; never a secret): explain lists their keys
# added, gone and changed. Every other table shows column names and counts only.
NAMED_KEYS = ("site_config",)
# Tables whose added rows are shown by these columns only (a refused try holds no secret: oap/audit/refused.py).
SHOWN_COLUMNS = {"refused_tries": ("minute", "who_kind", "who_ref", "route", "kind", "n")}


def column_diff(cols, before, after, named=False, shown=()):
    """Which columns differ in rows both sides hold (how many rows each), and how many rows were added or gone; with
    NAMED, also which keys (first column) were added, gone or changed, and the columns changed in each."""
    changed, per_key = {}, {}
    for k in set(before) & set(after):
        for i, c in enumerate(cols):
            if before[k][i] != after[k][i]:
                changed[c] = changed.get(c, 0) + 1
                per_key.setdefault(k, []).append(c)
    out = {"columns": changed, "rows_added": len(set(after) - set(before)), "rows_gone": len(set(before) - set(after)),
           "rows": len(set(before) | set(after))}
    if shown:
        idx = [(c, cols.index(c)) for c in shown if c in cols]
        out["added"] = [{c: after[k][i] for c, i in idx} for k in sorted(set(after) - set(before))][:50]
    if named:
        out.update(keys_added=sorted(set(after) - set(before)), keys_gone=sorted(set(before) - set(after)),
                   keys_changed={k: sorted(v) for k, v in sorted(per_key.items())})
    return out


def _entries_of_folder(folder):
    out = {}
    for here, dirs, files in os.walk(folder, followlinks=False):
        if os.path.relpath(here, folder) == ".":
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in dirs + files:
            path = os.path.join(here, name)
            rel = os.path.normpath(os.path.relpath(path, folder))
            st = os.lstat(path)
            mode = st.st_mode & 0o7777
            if os.path.islink(path):
                out[rel] = ("l", mode, 0, os.readlink(path))
            elif os.path.isdir(path):
                out[rel] = ("d", mode, 0, "")
            else:
                out[rel] = ("f", mode, st.st_size, _sha(path))
    return out


def _entries_of_archive(path):
    import tarfile
    out = {}
    with tarfile.open(path, "r:") as tf:
        for m in tf:
            rel = os.path.normpath(m.name)
            if m.isdir():
                out[rel] = ("d", m.mode & 0o7777, 0, "")
            elif m.issym():
                out[rel] = ("l", m.mode & 0o7777, 0, m.linkname)
            else:
                h = hashlib.sha256()
                fh = tf.extractfile(m)
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
                out[rel] = ("f", m.mode & 0o7777, m.size, h.hexdigest())
    return out


def file_diff(archive, folder):
    """The files a backed-up folder part holds against the live folder: added, gone, and for each changed one which of
    kind, mode, size and contents changed. Folders count only when their own kind or mode changed."""
    a, b = _entries_of_archive(archive), _entries_of_folder(folder)
    changed = {}
    for rel in sorted(set(a) & set(b)):
        what = [n for n, x, y in zip(("kind", "mode", "size", "contents"), a[rel], b[rel]) if x != y]
        if what:
            changed[rel] = what
    return {"added": sorted(set(b) - set(a)), "gone": sorted(set(a) - set(b)), "changed": changed}


class Rehearsal(SU.Update):
    """The backup and restore of a whole installation, on the update procedure's own steps."""

    def folder(self, uid):
        return os.path.join(self.root, "rehearsals", uid)

    def keep_for_audit(self, row):
        """Backups and restores are recorded in records.jsonl only; the platform's update-record step takes updates."""

    def lasting(self, st, result, reason=""):
        # the update procedure's names for these outcomes, in this tool's words
        result = {"rolled_back": "restored", "failed": "not_done"}.get(result, result)
        super().lasting(st, result, reason)

    # ------------------------------------------------------------------------------------------------- backup
    def backup_run(self, run, by, folders=(), volumes=None, app_services=None, notice=NOTICE):
        why = []
        if not RUN_ID.match(str(run or "")):
            why.append("%r is not a run name" % run)
        elif os.path.exists(self.folder(run)):
            why.append("run %s already exists; a run name is used once" % run)
        if self.open_update():
            why.append("%s is not finished; resume it first" % self.open_update())
        if not str(by or "").strip():
            why.append("the backup names nobody who made it")
        # D.5062: a backup covers every installed application; one it doesn't name is refused before anything closes
        if hasattr(self.d, "installed_apps"):
            named = set((app_services or {}).values())
            for svc in self.d.installed_apps():
                if svc not in named:
                    why.append("installed application %s is not in the backup: name it with --app" % svc)
        if why:
            for w in why:
                self.log("refused: " + w)
            return 2
        now = self.d.running()
        if "api" not in now:
            self.log("refused: the API is not running, so the platform's own steps cannot run")
            return 2
        plan = self.backup_plan(run, by, folders, volumes, app_services, now, notice)
        os.makedirs(os.path.join(self.root, "rehearsals"), mode=0o700, exist_ok=True)
        os.makedirs(self.folder(run), mode=0o700)
        st = {"plan": plan, "fingerprint": SU.plan_fingerprint(plan), "phase": "close", "done": [], "started": SU._now()}
        self.save(st)
        with open(os.path.join(self.root, "open"), "w") as fh:
            fh.write("rehearsal:" + run)
        try:
            self.close(st)
            self.backup(st)

            def keys():
                st["set"]["keys"] = self.d.keys_copy(run)
                if not st["set"]["keys"]:
                    raise SU.StepFailed("keys", "no key was copied")
                if hasattr(self.d, "app_keys"):
                    st["set"]["app_keys"] = self.d.app_keys()          # D.5062: which secret each application ran on
                return {"keys": len(st["set"]["keys"]), "app_keys": sorted(st["set"].get("app_keys") or {})}
            self.step(st, "backup:keys", keys)
        except SU.StepFailed as e:
            self.note(st, e.step, "failed", why=e.why)
            st["why"] = e.why
            return self.start_as_was(st)
        return self.reopen_as_was(st)

    def backup_plan(self, run, by, folders, volumes, app_services, now, notice=NOTICE):
        """The backup's plan. D.5062 (5.7, 2026-12-11): it also covers the Host's own parts (its state and each
        application's key and settings files), so a restore gives the Host back the keys the restored database knows;
        without them the Host put Core back on the reinstall's key as it started (r57-b4-3-restore-1, 05:34:45 UTC)."""
        folders, volumes = list(folders), dict(volumes or {})
        for part in getattr(self.d, "HOST_PARTS", ()):
            if part not in folders:
                folders.append(part)
                volumes[part] = self.d.volumes[part]
        return {"update_id": run, "kind": "backup", "approved_by": by, "downtime_notice": notice,
                "from": {"version": "installed", "images": now}, "to": {"version": "installed", "images": now},
                "folders": folders, "volumes": volumes, "app_services": app_services or {}}

    def reopen_as_was(self, st):
        plan = st["plan"]
        self.step(st, "update_end", lambda: self.ps(st, "update-end:%s" % ("on" if st["read_only_was"] else "off"), "from"))
        for svc in self.start_list(plan):     # D.4861: the API first
            def start(svc=svc):
                if not self.d.start(svc, plan["from"]["images"].get(svc) or self.d.image_of(svc)):
                    raise SU.Stuck("%s did not start again after the backup" % svc)
            try:
                self.step(st, "start:" + svc, start)
            except SU.Stuck as e:
                self.note(st, "reopen", "stuck", why=str(e))
                self.d.alert(str(e))
                return 3
        self.step(st, "maintenance_off", lambda: self.d.maintenance(False, ""))
        st["phase"] = "done"
        self.save(st)
        self.lasting(st, "backed_up")
        os.unlink(os.path.join(self.root, "open"))
        return 0

    def kept(self, run):
        """The complete backup of RUN, or Refused."""
        try:
            st = self.load(run)
        except (OSError, ValueError):
            raise SU.Refused("there is no backup %s" % run)
        s = st.get("set") or {}
        if st["plan"].get("kind") != "backup" or st.get("phase") != "done" or not s.get("complete") or not s.get("keys"):
            raise SU.Refused("backup %s is not complete" % run)
        return st

    # ------------------------------------------------------------------------------------------------ compare
    def compare(self, run, image=None):
        """What differs now from backup RUN, read only: every table and the schema, the counts, each folder part's
        tree, and every key. Tables the running platform moves by itself are named apart."""
        b = self.kept(run)
        s, plan = b["set"], b["plan"]
        image = image or self.d.running().get("api")
        if not image:
            raise SU.Refused("the API is not running, so the platform's own steps cannot run")
        sums = self.d.platform_step("db-sums", image)
        tables = sorted(t for t in set(sums["tables"]) | set(s["db_sums"]["tables"])
                        if sums["tables"].get(t) != s["db_sums"]["tables"].get(t))
        counts = self.d.platform_step("counts", image)
        out = {"run": run, "schema_equal": sums["schema"] == s["db_sums"]["schema"],
               "tables_differ": [t for t in tables if t not in MOVES_BY_ITSELF],
               "moved_by_itself": [t for t in tables if t in MOVES_BY_ITSELF],
               "counts_differ": sorted(k for k in set(counts) | set(s["counts"]) if counts.get(k) != s["counts"].get(k)),
               "folders": {}}
        live = self._keys_now(s)
        out["keys"] = key_diff(keys_only(s["keys"]), keys_only(live))
        if s.get("app_keys") and hasattr(self.d, "app_keys"):
            now_keys = self.d.app_keys()
            out["app_keys"] = {a: ("the backup's" if now_keys.get(a) == k else "another key")
                               for a, k in sorted(s["app_keys"].items())}
        out["write_lock_record"] = key_diff(lock_only(s["keys"]), lock_only(live)) or "equal"
        for part in self.folders(plan):
            t = self.d.folder_step("folder-tree", part, image)
            out["folders"][part] = "equal" if t["tree_sha256"] == s["parts"][part]["tree_sha256"] else "differs"
        # 5.7 r57-b4-2 (2026-12-11, step 1.2): an application's own data folder is written by the running application
        # (its log database, its license check-in), so a compare made while it runs names it apart, as it names the
        # tables above. The file store is always counted. The restore's own checks, made with everything stopped,
        # count every folder.
        apps = set(plan.get("app_services") or {}) | set(HOST_PARTS)          # the Host writes its own parts as it runs
        out["folders_moved_by_itself"] = sorted(p for p, v in out["folders"].items() if v != "equal" and p in apps
                                                and p != "files")
        out["equal"] = (out["schema_equal"] and not out["tables_differ"] and not out["counts_differ"] and not out["keys"]
                        and all(v == "the backup's" for v in (out.get("app_keys") or {}).values())
                        and all(v == "equal" or p in out["folders_moved_by_itself"] for p, v in out["folders"].items()))
        return out

    # ------------------------------------------------------------------------------------------------- keys
    def keys_restore(self, run):
        b = self.kept(run)
        got = self.d.keys_put_back(run, b["set"]["keys"])
        rec = {"at": SU._now(), "update_id": run, "kind": "keys-restore", "result": "refused" if got["refused"] else "done",
               "created": got["created"], "kept": got["kept"], "refused": got["refused"]}
        with open(os.path.join(self.root, "records.jsonl"), "a") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
        return got

    # ------------------------------------------------------------------------------------------------ restore
    def restore_run(self, run, by, notice=NOTICE):
        try:
            b = self.kept(run)
        except SU.Refused as e:
            self.log("refused: %s" % e)
            return 2
        why = []
        if self.open_update():
            why.append("%s is not finished; resume it first" % self.open_update())
        if not str(by or "").strip():
            why.append("the restore names nobody who did it")
        bp = b["plan"]
        now = self.d.running()
        for svc, img in sorted(bp["from"]["images"].items()):
            if now.get(svc) != img:
                why.append("%s runs %s, not the backup's %s: install the backup's version first" % (svc, now.get(svc), img))
        if not why:
            missing = key_diff(keys_only(b["set"]["keys"]), keys_only(self._keys_now(b["set"])))
            if missing:
                why.append("the keys are not the backup's (%s): run keys-restore first" % "; ".join(missing))
        if why:
            for w in why:
                self.log("refused: " + w)
            return 2
        k = 1
        while os.path.exists(self.folder("%s-restore-%d" % (run, k))):
            k += 1
        uid = "%s-restore-%d" % (run, k)
        plan = dict(bp, update_id=uid, kind="restore", approved_by=by, downtime_notice=notice, restore_of=run)
        os.makedirs(self.folder(uid), mode=0o700)
        st = {"plan": plan, "fingerprint": SU.plan_fingerprint(plan), "phase": "close", "done": [], "started": SU._now(),
              "set": b["set"]}
        self.save(st)
        with open(os.path.join(self.root, "open"), "w") as fh:
            fh.write("rehearsal:" + uid)
        try:
            self.close(st)
            if (b["set"].get("app_keys") or {}) and hasattr(self.d, "use_app_keys"):
                # D.5062: with everything stopped, each application's service onto the backup's key secret, so it
                # starts again on the key the restored database knows
                def app_keys():
                    got = self.d.use_app_keys(b["set"]["app_keys"])
                    bad = {a: w for a, w in got.items() if w not in ("moved", "already")}
                    if bad:
                        raise SU.StepFailed("app_keys", "; ".join("%s: %s" % x for x in sorted(bad.items())))
                    return {"app_keys": got}
                self.step(st, "app_keys", app_keys)
        except SU.StepFailed as e:
            self.note(st, e.step, "failed", why=e.why)
            st["why"] = e.why
            return self.start_as_was(st)
        st["phase"] = "rollback"
        self.save(st)
        return self._restore(st)

    def _keys_now(self, s):
        names = sorted(set(app_secret_names(s.get("keys") or {})) | {v for v in (s.get("app_keys") or {}).values() if v})
        return self.d.keys_now(app_secrets=names) if names else self.d.keys_now()

    def _restore(self, st):
        code = self.rollback(st)
        return 0 if code == 1 and st.get("phase") == "done" else code

    def resume(self, put_back_newest=False):
        uid = self.open_update()
        if not uid or not uid.startswith("rehearsal:"):
            self.log("nothing of this tool's is open")
            return 0
        st = self.load(uid.split(":", 1)[1])
        if st["plan"].get("kind") == "restore":
            return self._restore(st)
        if st.get("set", {}).get("keys"):
            return self.reopen_as_was(st)
        return self.start_as_was(st)

    def explain(self, run):
        """What each difference a compare finds IS (5.7 step 1.2): for every table that differs, counted or named apart,
        the columns that differ and the rows added or gone; for every folder part that differs, the files added, gone
        or changed and what changed in each. Read only; column names, counts and file names, never a value."""
        b = self.kept(run)
        got = self.compare(run)
        parts = b["set"]["parts"]
        tables = sorted(set(got["tables_differ"]) | set(got["moved_by_itself"]))
        bad = [t for t in tables if not TABLE.match(t)]
        if bad:
            raise SU.Refused("not a table name: %s" % bad)
        out = {"run": run, "compare": got, "tables": {}, "folders": {}}
        if tables:
            out["tables"] = self.d.table_detail(parts["db"]["name"], tables, self.d.running().get("api"))
        for part, v in sorted(got["folders"].items()):
            if v != "equal":
                out["folders"][part] = self.d.folder_detail(part, parts[part]["name"])
        return out

    def use_app_keys(self, pairs, by, why):
        """D.5062 (2026-12-11): move each named application's service onto a named key secret that already exists (its
        own: oap-app-<app>-key-<12 hex>), recorded with who and why. For an installation whose applications run on keys
        its database doesn't know (a restore made before backups kept the applications' keys). Refused, and nothing
        changed, while a run is open, for an application this server doesn't run, or for a secret that isn't that
        application's own or doesn't exist."""
        bad, want = [], {}
        running = set(self.d.installed_apps()) if hasattr(self.d, "installed_apps") else None
        if self.open_update():
            bad.append("%s is not finished" % self.open_update())
        if not str(by or "").strip() or not str(why or "").strip():
            bad.append("name who does it and why")
        for p in pairs or []:
            short, eq, name = str(p).partition("=")
            if not eq or short not in getattr(self.d, "apps", {}) or (running is not None and self.d.apps[short] not in running):
                bad.append("%r does not name an application this server runs" % p)
            elif not APP_SECRET.match(name) or not name.startswith("oap-app-%s-key-" % short):
                bad.append("%s is not %s's own key secret" % (name, short))
            elif not self.d._present_name("secret", name):
                bad.append("secret %s does not exist" % name)
            else:
                want[short] = name
        if bad or not want:
            for w in bad or ["no application named"]:
                self.log("refused: " + w)
            return 2
        got = {a: w for a, w in self.d.use_app_keys(want).items() if a in want}
        ok = all(w in ("moved", "already") for w in got.values())
        row = {"at": SU._now(), "kind": "app-keys", "result": "done" if ok else "failed", "by": by, "why": why,
               "app_keys": got}
        with open(os.path.join(self.root, "records.jsonl"), "a") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
        self.log("app-keys %s" % json.dumps(got, sort_keys=True))
        return 0 if ok else 1

    def abandon(self):
        """Close a backup that stopped before its keys were copied, WITHOUT starting anything (5.7, 2026-12-11).
        `resume` starts every service the backup stopped on the images it recorded; after a wipe and reinstall those
        are no longer the installation's (rb4wipe-4: Core had moved to a newer image), so resume would move it back.
        Allowed only when the open run's set has no keys and every service the run stopped is running now (1/1).
        It removes the open marker and records the run not_done; it starts and stops nothing. Anything else is
        refused (exit 2) and changes nothing."""
        uid = self.open_update()
        if not uid or not uid.startswith("rehearsal:"):
            self.log("refused: nothing of this tool's is open")
            return 2
        run = uid.split(":", 1)[1]
        try:
            st = self.load(run)
        except (OSError, ValueError) as e:
            self.log("refused: the open run %s cannot be read: %s" % (run, e))
            return 2
        if (st.get("set") or {}).get("keys"):
            self.log("refused: run %s holds keys; resume it instead" % run)
            return 2
        stopped = []
        try:
            with open(os.path.join(self.folder(run), "journal.jsonl")) as fh:
                for line in fh:
                    step = json.loads(line).get("step") or ""
                    if step.startswith("stop:") and step[5:] not in stopped:
                        stopped.append(step[5:])
        except FileNotFoundError:
            pass
        down = []
        for svc in stopped:
            try:
                r = self.d.replicas(svc)
            except Exception as e:  # noqa: BLE001 - said, and nothing changes
                r = "unreadable (%s)" % e
            if r != "1/1":
                down.append("%s at %s" % (svc, r))
        if down:
            self.log("refused: not every service run %s stopped is running: %s" % (run, "; ".join(down)))
            return 2
        self.note(st, "abandon", "done", why=ABANDON_REASON, running=stopped)
        st["phase"] = "abandoned"
        self.save(st)
        self.lasting(st, "not_done", ABANDON_REASON)
        os.unlink(os.path.join(self.root, "open"))
        return 0

    def status(self):
        uid = self.open_update()
        out = {"open": uid, "records": []}
        try:
            with open(os.path.join(self.root, "records.jsonl")) as fh:
                out["records"] = [json.loads(x) for x in fh][-10:]
        except FileNotFoundError:
            pass
        if uid and uid.startswith("rehearsal:"):
            st = self.load(uid.split(":", 1)[1])
            out.update(phase=st.get("phase"), stuck=st.get("stuck"), done=st.get("done"))
        return out


class SwarmKeysDriver(SU.SwarmDriver):
    """The update's Swarm driver, plus the stack's keys. Secret values are read only inside a one-off task that mounts
    them (Swarm never gives a secret's value back), and written into the keys volume, which only root and the
    platform's own account can open; configs are read from Swarm (they are not secret); the write-lock record is read
    from its volume. Nothing prints a value."""

    SECRETS = ("db_password", "db_runtime_password", "db_tls_key", "oap_env_1_0_0", "oap_setup_record", "oap_pepper",
               "oap_secret_key", "oap_saml_key", "host_api_key", "host_provisioner_key", "unit_master_key",
               "core_write_lock")
    CONFIGS = ("db_tls_crt", "db_tls_ca")
    HOST_PARTS = HOST_PARTS

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.volumes.setdefault("keys", "%s_restore-keys" % self.stack)
        for part in self.HOST_PARTS:
            self.volumes.setdefault(part, "%s_%s" % (self.stack, part))

    def replicas(self, name):
        """The service's replicas as `service ls` shows them ("1/1"), read only; its own line, matched by exact name
        (the engine's name filter matches a prefix)."""
        full = self.svc(name)
        out = self.sh("service", "ls", "--filter", "name=" + full, "--format", "{{.Name}} {{.Replicas}}").stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == full:
                return parts[1]
        return "missing"

    # 5.7 step 1.2 (2026-12-11): restore explain. The table rows come from a one-off task of the API image (the
    # platform's own reach to its database, as every platform step has it): the backup's rows from the dump with
    # pg_restore, the live rows with psql COPY, the same columns in the same order, written into the update tool's
    # shared folder (the platform account's and root's alone), compared here and removed at once. Nothing is printed.
    EXPLAIN_SCRIPT = (
        "import os,subprocess,sys\n"
        "from oap import db, settings\n"
        "p=settings.load().db_params()\n"
        "reach,env=db.pg_tool(p)\n"
        "dump=os.path.join('/var/lib/oap-backups','dumps',sys.argv[1])\n"
        "out='/var/lib/oap-update-shared'\n"
        "for t in sys.argv[2:]:\n"
        "    s=subprocess.run(['pg_restore','--file=-','--data-only','--schema=oap','--table='+t,dump],"
        "capture_output=True,text=True,check=True).stdout\n"
        "    head=[l for l in s.splitlines() if l.startswith('COPY ')]\n"
        "    if not head: raise SystemExit('the dump holds no rows block for '+t)\n"
        "    cols=head[0][head[0].index('(')+1:head[0].rindex(')')]\n"
        "    l=subprocess.run(['psql','--no-psqlrc','--quiet','--set=ON_ERROR_STOP=1','-c',"
        "'COPY (SELECT %s FROM oap.%s) TO STDOUT'%(cols,t)]+reach+['--dbname='+p['database']],"
        "env=env,capture_output=True,text=True,check=True).stdout\n"
        "    open(os.path.join(out,t+'.backup'),'w').write(s)\n"
        "    open(os.path.join(out,t+'.live'),'w').write(l)\n")

    def table_detail(self, dump, tables, image):
        if not RUN_ID.match(str(dump)) or any(not TABLE.match(t) for t in tables):
            raise SU.Refused("explain takes a dump name and table names")
        shared = self.mountpoint("shared")
        for f in os.listdir(shared):
            os.unlink(os.path.join(shared, f))
        try:
            code = self.task(image, ["python", "-c", self.EXPLAIN_SCRIPT, dump] + list(tables))
            if code != 0:
                tail = (getattr(self, "last_task_log", "") or "").strip()
                raise SU.StepFailed("explain", "the rows task ended with exit %d%s" % (code, (": " + tail[-400:]) if tail else ""))
            out = {}
            for t in tables:
                with open(os.path.join(shared, t + ".backup")) as fh:
                    cols, before = copy_rows(fh.read())
                with open(os.path.join(shared, t + ".live")) as fh:
                    _c, after = copy_rows(fh.read(), cols)
                out[t] = column_diff(cols, before, after, named=t in NAMED_KEYS, shown=SHOWN_COLUMNS.get(t, ()))
            return out
        finally:
            for f in os.listdir(shared):
                os.unlink(os.path.join(shared, f))

    def folder_detail(self, part, archive):
        if not RUN_ID.match(str(archive)):
            raise SU.Refused("explain takes an archive name")
        arc = os.path.join(self.mountpoint("sets"), "dumps", archive)
        if part == "files":
            live = os.path.join(self.sh("volume", "inspect", "-f", "{{.Mountpoint}}", self.volumes["files"]).stdout.strip(),
                                "files")
        elif part in self.volumes and part not in ("db", "routes", "sets", "shared", "write_lock_record", "keys"):
            live = self.sh("volume", "inspect", "-f", "{{.Mountpoint}}", self.volumes[part]).stdout.strip()
        else:
            raise SU.Refused("the plan names no volume for the folder part %s" % part)
        return file_diff(arc, live)

    def _keys_dir(self, run, fresh=False):
        if self.sh("volume", "inspect", self.volumes["keys"], check=False).returncode != 0:
            self.sh("volume", "create", "--label", "com.docker.stack.namespace=" + self.stack, self.volumes["keys"])
        root = self.mountpoint("keys")
        os.chmod(root, 0o700)
        d = os.path.join(root, run)
        if fresh:
            shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d, mode=0o700, exist_ok=True)
        if os.geteuid() == 0:
            # D.4860 (2026-12-10, 5.7 backup rb4wipe-4, readout seq 3917: drwx------ 0 0 on the volume's top folder):
            # the keys task runs as the platform's account and must pass through both folders to reach its secrets
            # folder; root's alone, it failed at once. Both belong to that account, readable by it alone, as D.4777
            # made the update tool's sets and shared volumes.
            self.own(root)
            self.own(d)
        return d

    def _present(self, kind, name):
        return self.sh(kind, "inspect", "%s_%s" % (self.stack, name), check=False).returncode == 0

    # D.5062 (5.7, 2026-12-11): every installed application, and each one's key secret
    def _present_name(self, kind, name):
        return self.sh(kind, "inspect", name, check=False).returncode == 0

    def installed_apps(self):
        """The applications installed on this server: their services (oap-app-<app>, made outside the stack)."""
        out = self.sh("service", "ls", "--filter", "name=oap-app-", "--format", "{{.Name}}").stdout.split()
        return sorted(n for n in out if APP_SERVICE.match(n))

    def _app_secret_of(self, service):
        spec = json.loads(self.sh("service", "inspect", service).stdout)[0]["Spec"]
        for x in spec["TaskTemplate"]["ContainerSpec"].get("Secrets") or []:
            if (x.get("File") or {}).get("Name") == APP_KEY_TARGET:
                return x["SecretName"], x["File"]
        return None, None

    def app_keys(self):
        """{application: the key secret its service mounts now}, for the applications the plan names."""
        return {short: self._app_secret_of(svc)[0] for short, svc in sorted(self.apps.items())}

    def use_app_keys(self, want):
        """Each named application's service onto the backup's key secret, its other settings as they are; what was done
        for each, in words. Only the key's secret changes (the Host has no command that brings an application back on a
        restored key, and it owns the service, so this is the smallest change)."""
        out = {}
        for short, svc in sorted(self.apps.items()):
            name = (want or {}).get(short)
            if not name:
                out[short] = "not in the backup"
                continue
            cur, f = self._app_secret_of(svc)
            if cur == name:
                out[short] = "already"
                continue
            if not APP_SECRET.match(name) or not self._present_name("secret", name):
                out[short] = "the backup's key secret %s is missing" % name
                continue
            f = f or {"UID": "10001", "GID": "10001", "Mode": 0o400}
            add = "source=%s,target=%s,uid=%s,gid=%s,mode=0%o" % (name, APP_KEY_TARGET, f.get("UID", "10001"),
                                                                 f.get("GID", "10001"), int(f.get("Mode", 0o400)))
            argv = ["service", "update", "--detach=false"] + (["--secret-rm", cur] if cur else []) + ["--secret-add", add, svc]
            self.sh(*argv)
            out[short] = "moved"
        return out

    def _copy_into(self, run, app_secrets=None):
        d = self._keys_dir(run, fresh=True)
        for sub in ("secrets", "configs", "write-lock-record"):
            os.makedirs(os.path.join(d, sub), mode=0o700)
        if os.geteuid() == 0:
            self.own(os.path.join(d, "secrets"))                    # the task writes the values as the platform account
        name = self.svc("keys-task")
        self.sh("service", "rm", name, check=False)
        flags = ["--name", name, "--restart-condition", "none", "--detach=true", "--user", "10001:10001",
                 "--mount", "type=volume,source=%s,target=/srv/keys" % self.volumes["keys"]]
        present = [s for s in self.SECRETS if self._present("secret", s)]
        for s in present:
            flags += ["--secret", "source=%s_%s,target=%s,uid=10001,gid=10001,mode=0400" % (self.stack, s, s)]
        # D.5062: each application's key secret, under its own name (the ones the services mount, or, after a
        # reinstall, the backup's by name)
        names = app_secrets if app_secrets is not None else [n for n in self.app_keys().values() if n]
        for n in sorted(set(names)):
            if APP_SECRET.match(n) and self._present_name("secret", n):
                flags += ["--secret", "source=%s,target=%s%s,uid=10001,gid=10001,mode=0400" % (n, APP_KEY_PREFIX, n)]
                present.append(APP_KEY_PREFIX + n)
        script = ("import os,shutil,sys\nd=os.path.join('/srv/keys',sys.argv[1],'secrets')\n"
                  "for n in sys.argv[2:]:\n    shutil.copyfile('/run/secrets/'+n,os.path.join(d,n))\n"
                  "    os.chmod(os.path.join(d,n),0o400)\n")
        # 5.7 r57-b4-1 (2026-12-11): the API image's own entry (build/api/entry.sh) runs `oap.cli migrate` first, which
        # fails here (no database address, network or environment), so the task ended with exit 1 before the copy
        # ran. The task names python as its entry, so only the copy runs.
        flags += ["--entrypoint", "python"]
        self.sh("service", "create", *flags, self.image_of("api"), "-I", "-c", script, run, *present)
        end = SU.time.monotonic() + self.timeout
        try:
            while True:
                st = self.sh("service", "ps", name, "--format", "{{.CurrentState}}|{{.Error}}", "--no-trunc").stdout.strip()
                if st.startswith("Complete"):
                    break
                if st.startswith(("Failed", "Rejected", "Shutdown")):
                    # as D.4776 keeps the update task's: the failed task's own last lines, before it is removed
                    try:
                        lg = self.sh("service", "logs", "--no-trunc", "--tail", "20", name, check=False)
                        tail = SU._redact((lg.stdout or "") + (lg.stderr or ""))[-1500:]
                    except Exception:  # noqa: BLE001 - reading the log never changes how the failure is handled
                        tail = ""
                    raise SU.StepFailed("keys", "the keys task ended: %s%s" % (st[:200], (" | " + tail) if tail else ""))
                if SU.time.monotonic() > end:
                    # D.4859: never wait for ever on a task the swarm does not start (it stays Pending)
                    raise SU.TimedOut("keys", "the keys task did not finish within %d s (last state: %s)"
                                      % (self.timeout, (st or "none")[:200]))
                self.sleep(2)
        finally:
            self.sh("service", "rm", name, check=False)
        for c in self.CONFIGS:
            if self._present("config", c):
                import base64
                spec = json.loads(self.sh("config", "inspect", "%s_%s" % (self.stack, c)).stdout)[0]["Spec"]
                with open(os.path.join(d, "configs", c), "wb") as fh:
                    fh.write(base64.b64decode(spec["Data"]))
        wl = self.sh("volume", "inspect", "-f", "{{.Mountpoint}}", self.volumes["write_lock_record"], check=False)
        if wl.returncode == 0:
            shutil.copytree(wl.stdout.strip(), os.path.join(d, "write-lock-record"), dirs_exist_ok=True)
        return d

    def keys_copy(self, run):
        return folder_sums(self._copy_into(run))

    def keys_now(self, app_secrets=None):
        d = self._copy_into(".now", app_secrets)
        try:
            return folder_sums(d)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def keys_put_back(self, run, want):
        d = self._keys_dir(run)
        have = folder_sums(d)
        out = {"created": [], "kept": [], "refused": [], "not_put_back": sorted(lock_only(want))}
        want = keys_only(want)
        bad = key_diff(keys_only(want), keys_only(have))
        if bad:
            out["refused"].append("the kept copy is not the backup's: " + "; ".join(bad))
            return out
        now = self.keys_now(app_secrets=app_secret_names(want))
        for rel in sorted(want):
            kind, _, name = rel.partition("/")
            if rel in now:
                (out["kept"] if now[rel] == want[rel] else out["refused"]).append(rel)
                continue
            if kind == "secrets" and name.startswith(APP_KEY_PREFIX):
                self.sh("secret", "create", name[len(APP_KEY_PREFIX):], os.path.join(d, rel))
                out["created"].append(rel)
                continue
            if kind in ("secrets", "configs"):
                self.sh(kind[:-1], "create", "%s_%s" % (self.stack, name), os.path.join(d, rel))
                out["created"].append(rel)
        return out


def _apps(values):
    folders, volumes, services = [], {}, {}
    for v in values or []:
        m = re.match(r"^([a-z][a-z0-9-]{0,40})=([a-z0-9][a-z0-9_.-]{0,120}):([a-z0-9][a-z0-9_.-]{0,120})$", v)
        if not m:
            raise SU.Refused("--app takes SHORT=SERVICE:VOLUME, not %r" % v)
        folders.append(m.group(1))
        services[m.group(1)] = m.group(2)
        volumes[m.group(1)] = m.group(3)
    return folders, volumes, services


def main(argv=None):
    ap = argparse.ArgumentParser(prog="restore_rehearsal.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--state", required=True)
    ap.add_argument("--stack", default="lablynxone")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("backup")
    b.add_argument("run")
    b.add_argument("--app", action="append")
    b.add_argument("--by", required=True)
    for name in ("compare", "keys-restore", "explain"):
        sub.add_parser(name).add_argument("run")
    r = sub.add_parser("restore")
    r.add_argument("run")
    r.add_argument("--by", required=True)
    sub.add_parser("resume")
    sub.add_parser("abandon")
    k = sub.add_parser("use-app-keys")
    k.add_argument("pairs", nargs="+")
    k.add_argument("--by", required=True)
    k.add_argument("--why", required=True)
    sub.add_parser("status")
    a = ap.parse_args(argv)
    # D.4859: the first line, before anything can wait (stderr: status prints JSON on stdout)
    print("%s tool start restore_rehearsal %s %s" % (SU._now(), a.cmd, getattr(a, "run", "") or ""), file=sys.stderr,
          flush=True)
    if a.cmd == "status":
        print(json.dumps(Rehearsal(None, a.state).status(), indent=1, sort_keys=True))
        return 0
    try:
        if a.cmd == "use-app-keys":
            shorts = sorted({p.partition("=")[0] for p in a.pairs if re.match(r"^[a-z][a-z0-9-]{0,40}=", p)})
            u = Rehearsal(SwarmKeysDriver(a.stack, apps={x: "oap-app-" + x for x in shorts}), a.state)
            return u.use_app_keys(a.pairs, a.by, a.why)
        if a.cmd == "backup":
            folders, volumes, services = _apps(a.app)
        else:
            bare = Rehearsal(None, a.state)
            uid = a.run if a.cmd not in ("resume", "abandon") else (bare.open_update() or ":").split(":", 1)[1]
            p = bare.load(uid)["plan"] if uid else {}
            folders, volumes, services = p.get("folders") or [], p.get("volumes") or {}, p.get("app_services") or {}
        u = Rehearsal(SwarmKeysDriver(a.stack, volumes=volumes, apps=services), a.state)
        if a.cmd == "backup":
            return u.backup_run(a.run, a.by, folders, volumes, services)
        if a.cmd == "compare":
            got = u.compare(a.run)
            print(json.dumps(got, indent=1, sort_keys=True))
            return 0 if got["equal"] else 1
        if a.cmd == "explain":
            print(json.dumps(u.explain(a.run), sort_keys=True))     # one line: the poll shows the log's last 60
            return 0
        if a.cmd == "keys-restore":
            got = u.keys_restore(a.run)
            print(json.dumps(got, indent=1, sort_keys=True))
            return 2 if got["refused"] else 0
        if a.cmd == "restore":
            return u.restore_run(a.run, a.by)
        if a.cmd == "abandon":
            return u.abandon()
        return u.resume()
    except (SU.Refused, OSError, ValueError) as e:
        print("refused: %s" % e)
        return 2


if __name__ == "__main__":
    sys.exit(main())
