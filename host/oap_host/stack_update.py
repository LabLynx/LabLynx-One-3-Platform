# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# LIVE SYSTEM: with --driver swarm this stops, moves and starts the services of a running lablynxone stack, backs up and
# restores its database and volumes. Run it only on a server named in an approved go. Its tests use the stand-in driver
# (tests/unit/stack_update_world.py) on private PostgreSQL clusters and scratch folders, and a recording docker.
"""ONE SAFE UPDATE PROCEDURE for the lablynxone stack (#111 R11, R12, R13, R14, R26, R45, R67 (4), R68; #103 R44, R90 (e);
release change C24: every update has planned downtime, and the first release is put only on new installations).

    python3 -m oap_host.stack_update --state DIR [--driver swarm --stack NAME] run PLAN.json
    python3 -m oap_host.stack_update --state DIR [--driver ...] resume        carry on, or undo, after a restart
    python3 -m oap_host.stack_update --state DIR status                       where it is, and every step so far

One update runs at a time, under the update ID its plan names. The plan says which images run now (the starting state),
which run after (the next state), the starting versions the release lists, who approved it, and the downtime notice.
The steps, each saved before it starts and after it finishes, so a restart carries on or undoes it (R68 (1)):

  1 CHECK BEFORE ANYTHING CHANGES (R67 (4)). Refused, with every reason and nothing changed, unless: the plan is whole
    and approved, its starting version is listed, what runs now is exactly the starting state, every next image is named
    by digest, the version goes forward, there is room for the backup set, and no other update is open.
  2 CLOSE (R68 (2); #103 R44). read_only is turned on (what it was is kept, and put back at the end), the front shows
    only the maintenance page, and every service that can write or copy data stops: the worker, the backups, every
    application and the API. Each one is confirmed stopped. If one can't be, everything starts again as it was.
  3 BACK UP TOGETHER (R68 (3); R26, R45). With nothing writing: one set of the database (oap platform-step backup),
    the file store and every application's data folder (folder parts). Each part is read back in full and its
    fingerprint recorded, with the record counts, the database sums and the complete earlier state (images, version,
    read_only). No audit checkpoint is saved from here until the update ends (#103 R90 (e)).
  4 CHANGE (R68 (4)). The data change runs once, from the new API image, before any new service starts. Then each
    changed service gets the next image.
  5 CHECK WHILE STILL CLOSED (R68 (6)). Every started service runs the right image and answers its health check;
    the record counts match the backup's apart from what the plan declares; the file store is exactly the backup's;
    the audit chain verifies (FAIL fails the update; INCOMPLETE is recorded, never a pass).
  6 IF ANYTHING FAILS BEFORE REOPENING (R68 (7)): everything is stopped, the whole set is restored together into
    clean places, the database sums and every folder are compared with the backup's and must be identical, the
    earlier images are put back and must pass their health check, then writes reopen with read_only as it was.
    If a restore fails, everything stays closed and says so (R68 (9)); `resume` tries again.
  7 REOPEN (R68 (8)). One permanent record makes the new state active and ends automatic rollback; then read_only goes
    back to what it was, the writers start on their new images and the maintenance page comes down. After that record,
    nothing rolls back by itself (R12).

Every step and its result goes into the update's journal, and the outcome into the lasting record of updates (R14,
R68 (12)), both in the state folder, which no update or restore replaces (R13).
"""
import argparse
import hashlib
import json
import os
import re
import sys
import time

DIGEST = re.compile(r"^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$")
UPDATE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,60}$")
VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
PART = re.compile(r"^[a-z][a-z0-9-]{0,40}$")
# The services an update stops, in this order, so nothing is left that could write or copy data; and starts in the
# reverse order. db stays up (the update's own steps use it); the front stays up to show the maintenance page.
STOP_ORDER = ("worker", "backup", "backup-nightly", "host", "relay", "admin", "api")
KEPT_UP = ("db", "front")


class Refused(Exception):
    pass


class StepFailed(Exception):
    def __init__(self, step, why):
        super().__init__("%s: %s" % (step, why))
        self.step, self.why = step, why


class Stuck(Exception):
    """A restore could not finish: everything stays closed until a person at the server acts (R68 (9))."""


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _parts(v):
    core, _, pre = v.partition("-")
    return tuple(int(x) for x in core.split("+")[0].split(".")), (0 if pre else 1, pre)


def _write_json(path, value):
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(value, fh, indent=1, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def plan_fingerprint(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def check_plan(plan):
    """Every reason the plan itself is refused, in words."""
    why = []
    if not isinstance(plan, dict):
        return ["the plan is not a JSON object"]
    if not UPDATE_ID.match(str(plan.get("update_id") or "")):
        why.append("the plan names no valid update ID")
    if not str(plan.get("approved_by") or "").strip():
        why.append("the plan names no approval")
    if not str(plan.get("downtime_notice") or "").strip():
        why.append("the plan states no planned downtime notice (C24; R68 (2))")
    for side in ("from", "to"):
        s = plan.get(side)
        if not isinstance(s, dict) or not VERSION.match(str(s.get("version") or "")):
            why.append("the plan's %s state names no version" % side)
            continue
        imgs = s.get("images")
        if not isinstance(imgs, dict) or not imgs:
            why.append("the plan's %s state names no images" % side)
            continue
        for svc, img in sorted(imgs.items()):
            if not DIGEST.match(str(img)):
                why.append("%s's %s image is not named by digest: %s" % (side, svc, img))
    for side in ("from", "to"):
        if isinstance(plan.get(side), dict) and isinstance(plan[side].get("images"), dict) and "api" not in plan[side]["images"]:
            why.append("the plan's %s state names no API image (the platform's own steps run from it)" % side)
    starts = plan.get("starting_versions")
    if not isinstance(starts, list) or not starts:
        why.append("the plan lists no supported starting versions (R67 (2))")
    if not why:
        f, t = plan["from"], plan["to"]
        if f["version"] not in starts:
            why.append("version %s is not a supported starting version of this release (R67 (2): only %s)"
                       % (f["version"], ", ".join(starts)))
        if t["images"].get("api") != f["images"].get("api"):
            if _parts(t["version"]) <= _parts(f["version"]):
                why.append("version %s does not come after %s" % (t["version"], f["version"]))
        elif t["version"] != f["version"]:
            why.append("the platform's image does not change, so its version must not either (%s, %s)" % (f["version"], t["version"]))
        if set(t["images"]) != set(f["images"]):
            why.append("the next state must name the same services as the starting state")
        if t["images"] == f["images"]:
            why.append("the next state is the starting state: nothing to update")
        moved = {s for s in t["images"] if t["images"][s] != f["images"].get(s)}
        if moved & {"host", "relay"} and moved - {"host", "relay"}:
            why.append("the Host is updated first, as its own update, with nothing else in it (R69): this plan also "
                       "changes %s" % ", ".join(sorted(moved - {"host", "relay"})))
    for p in plan.get("folders") or []:
        if not PART.match(str(p)):
            why.append("%r is not a folder part name" % p)
    allowed = plan.get("count_changes") or {}
    if not isinstance(allowed, dict):
        why.append("count_changes must map a count's name to the change the release states")
    return why


class Update:
    """The procedure. The driver does each act on the server; this class decides the order, records every step and
    makes sure a failure leaves either the new state checked or the earlier state restored, never a mix."""

    def __init__(self, driver, state_dir, log=print):
        self.d, self.root, self.log = driver, state_dir, log
        os.makedirs(os.path.join(state_dir, "updates"), mode=0o700, exist_ok=True)

    # ----------------------------------------------------------------------------------------------- the records
    def folder(self, uid):
        return os.path.join(self.root, "updates", uid)

    def load(self, uid):
        with open(os.path.join(self.folder(uid), "state.json")) as fh:
            return json.load(fh)

    def save(self, st):
        _write_json(os.path.join(self.folder(st["plan"]["update_id"]), "state.json"), st)

    def note(self, st, step, event, **detail):
        row = dict(at=_now(), update_id=st["plan"]["update_id"], step=step, event=event, **detail)
        with open(os.path.join(self.folder(st["plan"]["update_id"]), "journal.jsonl"), "a") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self.log("%s %s %s%s" % (row["at"], step, event, (" " + json.dumps(detail, sort_keys=True)) if detail else ""))

    def lasting(self, st, result, reason=""):
        """The lasting record of every update (R14, R68 (12)): plan fingerprint, versions, approval, result."""
        p = st["plan"]
        row = {"at": _now(), "update_id": p["update_id"], "plan_sha256": st["fingerprint"], "from": p["from"]["version"],
               "to": p["to"]["version"], "approved_by": p["approved_by"], "result": result, "reason": reason,
               "set": {k: v.get("sha256") for k, v in (st.get("set") or {}).get("parts", {}).items()}}
        with open(os.path.join(self.root, "records.jsonl"), "a") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self.d.report(row)

    def active(self):
        try:
            with open(os.path.join(self.root, "active.json")) as fh:
                return json.load(fh)
        except FileNotFoundError:
            return None

    def open_update(self):
        try:
            with open(os.path.join(self.root, "open")) as fh:
                return fh.read().strip() or None
        except FileNotFoundError:
            return None

    # ---------------------------------------------------------------------------------------------------- run
    def run(self, plan):
        why = check_plan(plan)
        uid = str(plan.get("update_id") or "") if isinstance(plan, dict) else ""
        busy = self.open_update()
        if busy:
            why.append("update %s is not finished; resume it first (only one update runs at a time)" % busy)
        if not why and os.path.exists(self.folder(uid)):
            why.append("update %s has already run; an update ID is used once (R68 (1))" % uid)
        if not why:
            why += self.preflight(plan)
        if why:
            self.refusal(plan, why)
            return 2
        os.makedirs(self.folder(uid), mode=0o700)
        st = {"plan": plan, "fingerprint": plan_fingerprint(plan), "phase": "close", "done": [], "started": _now()}
        self.save(st)
        with open(os.path.join(self.root, "open"), "w") as fh:
            fh.write(uid)
        self.note(st, "check", "passed", plan_sha256=st["fingerprint"])
        return self.carry_on(st)

    def refusal(self, plan, why):
        """Refused before anything changed (R67 (5)): recorded, with every reason."""
        uid = plan.get("update_id") if isinstance(plan, dict) else None
        row = {"at": _now(), "update_id": uid, "result": "refused", "reasons": why,
               "plan_sha256": plan_fingerprint(plan) if isinstance(plan, dict) else None}
        with open(os.path.join(self.root, "records.jsonl"), "a") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
        for w in why:
            self.log("refused: " + w)

    def preflight(self, plan):
        why = []
        try:
            now = self.d.running()
        except Exception as e:  # noqa: BLE001 - an unreadable server is a refusal, never a guess
            return ["what runs now cannot be read: %s" % e]
        for svc, img in sorted(plan["from"]["images"].items()):
            if now.get(svc) != img:
                why.append("%s runs %s, not the starting state's %s (R67 (4))" % (svc, now.get(svc) or "nothing", img))
        act = self.active()
        if act and act.get("version") != plan["from"]["version"]:
            why.append("the active state is version %s, not %s" % (act.get("version"), plan["from"]["version"]))
        try:
            free, need = self.d.room()
            if free < need:
                why.append("there is room for %d bytes, and the backup set, the new images and a restore need %d" % (free, need))
        except Exception as e:  # noqa: BLE001
            why.append("the room for the backup set cannot be read: %s" % e)
        return why

    def resume(self):
        uid = self.open_update()
        if not uid:
            self.log("no update is open")
            return 0
        st = self.load(uid)
        # After a restart, power loss or lost connection (R68 (1)): a close or backup that stopped part way changed
        # nothing, so everything starts as it was; a change or check that stopped part way is undone, because nobody
        # can say what a half-run step did. A rollback or a reopen carries on from its next step.
        if st["phase"] in ("close", "backup"):
            st["why"], st["phase"] = "the update stopped during its %s (restart); nothing had changed" % st["phase"], "unchanged"
        elif st["phase"] in ("change", "check"):
            st["why"], st["phase"] = "the update stopped during its %s (restart), so it is undone" % st["phase"], "rollback"
        self.save(st)
        self.note(st, "resume", "phase", phase=st["phase"])
        return self.carry_on(st)

    def carry_on(self, st):
        try:
            if st["phase"] == "close":
                self.close(st)
                st["phase"] = "backup"
                self.save(st)
            if st["phase"] == "backup":
                self.backup(st)
                st["phase"] = "change"
                self.save(st)
            if st["phase"] in ("change", "check"):
                self.change(st)
                st["phase"] = "check"
                self.save(st)
                self.check(st)
                st["phase"] = "reopen"
                self.save(st)
            if st["phase"] == "reopen":
                self.reopen(st)
                return 0
            if st["phase"] == "rollback":
                return self.rollback(st)
            if st["phase"] == "unchanged":
                return self.start_as_was(st)
            return 0 if st["phase"] == "done" else 1
        except StepFailed as e:
            self.note(st, e.step, "failed", why=e.why)
            st["why"] = e.why
            st["failed_step"] = e.step
            # Before the backup set is complete nothing has changed: start everything as it was. After it, undo.
            st["phase"] = "rollback" if st["phase"] in ("change", "check") else "unchanged"
            self.save(st)
            return self.rollback(st) if st["phase"] == "rollback" else self.start_as_was(st)

    def ps(self, st, step, side):
        """A platform step, run from the API image of the side named: the earlier version's code backs up and restores,
        the next version's code checks and ends the update."""
        return self.d.platform_step(step, st["plan"][side]["images"]["api"])

    def fs(self, st, step, part, side):
        return self.d.folder_step(step, part, st["plan"][side]["images"]["api"])

    def step(self, st, name, fn):
        if name in st["done"]:
            return
        self.note(st, name, "start")
        try:
            out = fn()
        except (StepFailed, Stuck) as e:
            self.note(st, name, "failed", why=getattr(e, "why", str(e)))
            raise
        st["done"].append(name)
        self.save(st)
        self.note(st, name, "done", **(out if isinstance(out, dict) else {}))

    # -------------------------------------------------------------------------------------------------- close
    def stop_list(self, plan):
        services = set(plan["from"]["images"]) | set(self.d.writers())
        return [s for s in STOP_ORDER if s in services] + sorted(s for s in services if s not in STOP_ORDER and s not in KEPT_UP)

    def close(self, st):
        plan = st["plan"]

        def keep_read_only():
            st["read_only_was"] = bool(self.ps(st, "read-only-state", "from").get("read_only"))
            return {"read_only_was": st["read_only_was"]}
        self.step(st, "read_only_was", keep_read_only)
        self.step(st, "read_only_on", lambda: self.ps(st, "read-only-on", "from"))
        self.step(st, "maintenance_on", lambda: self.d.maintenance(True, plan["downtime_notice"]))
        for svc in self.stop_list(plan):
            def stop(svc=svc):
                if not self.d.stop(svc):
                    raise StepFailed("close", "%s did not stop, so nothing is changed" % svc)
            self.step(st, "stop:" + svc, stop)

        def confirm():
            left = [s for s in self.stop_list(plan) if not self.d.stopped(s)]
            if left:
                raise StepFailed("close", "still running: %s" % ", ".join(left))
        self.step(st, "closed", confirm)

    def start_as_was(self, st):
        """Nothing changed: the earlier images start again, read_only goes back, the maintenance page comes down."""
        plan = st["plan"]
        try:
            if "read_only_was" in st:
                self.ps(st, "update-end:%s" % ("on" if st["read_only_was"] else "off"), "from")
            for svc in reversed(self.stop_list(plan)):
                img = plan["from"]["images"].get(svc) or self.d.image_of(svc)
                self.d.start(svc, img)
            self.d.maintenance(False, "")
        except Exception as e:  # noqa: BLE001 - said, and the update stays open for resume
            self.note(st, "start_as_was", "failed", why=str(e))
            return 1
        st["phase"] = "done"
        self.save(st)
        self.note(st, "start_as_was", "done", why=st.get("why", ""))
        self.lasting(st, "failed", st.get("why", ""))
        os.unlink(os.path.join(self.root, "open"))
        return 1

    # ------------------------------------------------------------------------------------------------- backup
    def backup(self, st):
        plan, uid = st["plan"], st["plan"]["update_id"]
        st.setdefault("set", {"parts": {}})

        def counts():
            st["set"]["counts"] = self.ps(st, "counts", "from")
            return {"counts": st["set"]["counts"]}
        self.step(st, "counts", counts)

        def dump():
            name = "%s-db.dump" % uid
            self.ps(st, "backup:" + name, "from")
            st["set"]["parts"]["db"] = self.ps(st, "part-check:" + name, "from")
            return {"sha256": st["set"]["parts"]["db"]["sha256"]}
        self.step(st, "backup:db", dump)

        def sums():
            st["set"]["db_sums"] = self.ps(st, "db-sums", "from")
            return {"schema": st["set"]["db_sums"]["schema"]}
        self.step(st, "db_sums", sums)
        for part in self.folders(plan):
            def folder(part=part):
                name = "%s-%s.tar" % (uid, part)
                self.fs(st, "folder-backup:" + name, part, "from")
                rec = self.fs(st, "part-check:" + name, part, "from")
                st["set"]["parts"][part] = rec
                return {"sha256": rec["sha256"], "tree_sha256": rec["tree_sha256"], "entries": rec["entries"]}
            self.step(st, "backup:" + part, folder)

        def earlier_state():
            st["set"]["earlier"] = {"version": plan["from"]["version"], "images": plan["from"]["images"],
                                    "read_only": st["read_only_was"], "active": self.active()}
            st["set"]["complete"] = True
            return {"parts": sorted(st["set"]["parts"])}
        self.step(st, "set_complete", earlier_state)

    def folders(self, plan):
        return ["files"] + [p for p in (plan.get("folders") or []) if p != "files"]

    # ------------------------------------------------------------------------------------------------- change
    def changed(self, plan):
        return [s for s in reversed(self.stop_list(plan)) if plan["to"]["images"].get(s) != plan["from"]["images"].get(s)]

    def change(self, st):
        plan = st["plan"]
        if plan["to"]["images"].get("api") != plan["from"]["images"].get("api"):
            def migrate():
                r = self.d.migrate(plan["to"]["images"]["api"])
                if r != 0:
                    raise StepFailed("change", "the data change did not finish (exit %s)" % r)
            self.step(st, "migrate", migrate)
        # Checked while closed: the API (the platform's answers) and each changed application. The worker, the backups
        # and the other writers stay stopped until the update is accepted.
        for svc in self.check_services(plan):
            def start(svc=svc):
                if not self.d.start(svc, plan["to"]["images"][svc]):
                    raise StepFailed("change", "%s did not start on its new image" % svc)
            self.step(st, "start:" + svc, start)
        if "change" not in st["done"]:
            st["done"].append("change")
            self.save(st)

    def check_services(self, plan):
        out = ["api"] if "api" in plan["to"]["images"] else []
        return out + [s for s in self.changed(plan) if s not in out and s not in STOP_ORDER]

    # -------------------------------------------------------------------------------------------------- check
    def check(self, st):
        plan, s = st["plan"], st["set"]

        def images():
            now = self.d.running()
            wrong = ["%s runs %s" % (svc, now.get(svc)) for svc in self.check_services(plan)
                     if now.get(svc) != plan["to"]["images"][svc]]
            if wrong:
                raise StepFailed("check", "not the next state's images: " + "; ".join(wrong))
        self.step(st, "check:images", images)
        for svc in self.check_services(plan):
            def health(svc=svc):
                ok, why = self.d.health(svc)
                if not ok:
                    raise StepFailed("check", "%s failed its health check: %s" % (svc, why))
                return {"health": why}
            self.step(st, "check:health:" + svc, health)

        def counts():
            now = self.ps(st, "counts", "to")
            allowed = plan.get("count_changes") or {}
            off = {k: [s["counts"].get(k), now.get(k)] for k in sorted(set(now) | set(s["counts"]))
                   if (now.get(k) or 0) - (s["counts"].get(k) or 0) != int(allowed.get(k, 0))}
            if off:
                raise StepFailed("check", "the record counts do not match the backup's: %s" % json.dumps(off, sort_keys=True))
            return {"counts": now}
        self.step(st, "check:counts", counts)

        def files():
            t = self.fs(st, "folder-tree", "files", "to")
            if t["tree_sha256"] != s["parts"]["files"]["tree_sha256"]:
                raise StepFailed("check", "the file store is not the one that was backed up")
            return {"tree_sha256": t["tree_sha256"]}
        self.step(st, "check:files", files)

        def audit():
            code, answer = self.d.audit_verify(plan["to"]["images"].get("api"))
            if code == 1:
                raise StepFailed("check", "the audit chain did not verify: %s" % answer)
            return {"audit": "PASS" if code == 0 else "INCOMPLETE (recorded, not a pass)", "exit": code}
        self.step(st, "check:audit", audit)

    # ------------------------------------------------------------------------------------------------- reopen
    def reopen(self, st):
        plan = st["plan"]

        def accept():
            # One permanent record: the new state is active and automatic rollback ends (R68 (8), R12).
            _write_json(os.path.join(self.root, "active.json"),
                        {"version": plan["to"]["version"], "images": plan["to"]["images"], "update_id": plan["update_id"],
                         "since": _now(), "automatic_rollback": "ended", "set": st["set"]["parts"]})
        self.step(st, "accept", accept)
        self.step(st, "update_end", lambda: self.ps(st, "update-end:%s" % ("on" if st["read_only_was"] else "off"), "to"))
        for svc in reversed(self.stop_list(plan)):
            if svc in self.check_services(plan):
                continue
            def start(svc=svc):
                img = plan["to"]["images"].get(svc) or self.d.image_of(svc)
                if not self.d.start(svc, img):
                    raise Stuck("%s did not start after the update was accepted; it is not rolled back (R12)" % svc)
            try:
                self.step(st, "start:" + svc, start)
            except Stuck as e:
                self.note(st, "reopen", "stuck", why=str(e))
                return 1
        self.step(st, "maintenance_off", lambda: self.d.maintenance(False, ""))
        st["phase"] = "done"
        self.save(st)
        self.lasting(st, "ok")
        os.unlink(os.path.join(self.root, "open"))
        return 0

    # ----------------------------------------------------------------------------------------------- rollback
    def rollback(self, st):
        plan, s = st["plan"], st.get("set") or {}
        try:
            if not s.get("complete"):
                raise Stuck("the backup set is not complete, so nothing can be restored")
            for svc in self.stop_list(plan):
                def stop(svc=svc):
                    if not self.d.stop(svc):
                        raise Stuck("%s did not stop for the restore" % svc)
                self.step(st, "rb:stop:" + svc, stop)

            def restore_db():
                self.ps(st, "restore-clean:" + s["parts"]["db"]["name"], "from")
                got = self.ps(st, "db-sums", "from")
                if got != s["db_sums"]:
                    bad = sorted(t for t in set(got["tables"]) | set(s["db_sums"]["tables"])
                                 if got["tables"].get(t) != s["db_sums"]["tables"].get(t))
                    raise Stuck("the restored database is not the backup's (schema %s; tables %s)"
                                % ("same" if got["schema"] == s["db_sums"]["schema"] else "differs", ", ".join(bad) or "none"))
                return {"schema": got["schema"], "tables": len(got["tables"])}
            self.step(st, "rb:restore:db", restore_db)
            for part in self.folders(plan):
                def restore_folder(part=part):
                    self.fs(st, "folder-restore:" + s["parts"][part]["name"], part, "from")
                    t = self.fs(st, "folder-tree", part, "from")
                    if t["tree_sha256"] != s["parts"][part]["tree_sha256"]:
                        raise Stuck("the restored %s folder is not the backup's" % part)
                    return {"tree_sha256": t["tree_sha256"]}
                self.step(st, "rb:restore:" + part, restore_folder)

            def earlier_api():
                if "api" in plan["from"]["images"] and not self.d.start("api", plan["from"]["images"]["api"]):
                    raise Stuck("the earlier API image would not start")
                ok, why = self.d.health("api") if "api" in plan["from"]["images"] else (True, "")
                if not ok:
                    raise Stuck("the earlier version did not come back healthy: %s" % why)
                return {"health": why}
            self.step(st, "rb:earlier", earlier_api)

            def counts():
                now = self.ps(st, "counts", "from")
                if now != s["counts"]:
                    raise Stuck("the counts after the restore are not the backup's")
            self.step(st, "rb:counts", counts)
            self.step(st, "rb:update_end", lambda: self.ps(
                st, "update-end:%s" % ("on" if st["read_only_was"] else "off"), "from"))
            for svc in reversed(self.stop_list(plan)):
                if svc == "api":
                    continue
                def start(svc=svc):
                    if not self.d.start(svc, plan["from"]["images"].get(svc) or self.d.image_of(svc)):
                        raise Stuck("%s did not start on its earlier image" % svc)
                self.step(st, "rb:start:" + svc, start)
            self.step(st, "rb:maintenance_off", lambda: self.d.maintenance(False, ""))
        except Exception as e:  # noqa: BLE001 - Stuck, or any other failure of a restore step: stay closed
            why = str(e) if isinstance(e, Stuck) else "%s: %s" % (type(e).__name__, e)
            if st.get("stuck") != why:
                st["stuck"] = why
                self.save(st)
                self.note(st, "rollback", "stuck", why=why, action="writes stay closed; the set is kept; "
                          "`stack_update resume` tries again once the cause is fixed (R68 (9))")
                self.d.alert("update %s could not be undone: %s" % (plan["update_id"], why))
            return 3
        st["phase"] = "done"
        st.pop("stuck", None)
        self.save(st)
        self.lasting(st, "rolled_back", st.get("why", ""))
        os.unlink(os.path.join(self.root, "open"))
        return 1

    # ------------------------------------------------------------------------------------------------- status
    def status(self):
        uid = self.open_update()
        out = {"open": uid, "active": self.active()}
        if uid:
            st = self.load(uid)
            out.update(phase=st["phase"], done=st["done"], stuck=st.get("stuck"), why=st.get("why"))
        try:
            with open(os.path.join(self.root, "records.jsonl")) as fh:
                out["records"] = [json.loads(x) for x in fh if x.strip()][-10:]
        except FileNotFoundError:
            out["records"] = []
        return out


# ---------------------------------------------------------------------------------------------- the Swarm driver
class SwarmDriver:
    """The acts of an update on a single-node Docker Swarm running the lablynxone stack, as root on that server (the
    root job on lablynxone-test; LimStudio's part elsewhere, #111 R70). Every act names the stack's own services and
    volumes only. One-off tasks run the API image as a service with the API's own secrets, configs, networks and the
    file-store volume, and the update-set volume mounted at the platform's backup folder."""

    # The volumes an update reads or writes, by their role. The stack names its data volumes with the release that made
    # them (lablynxone_oap-files-1-0-0), so a plan names them in "volumes"; these are the 1.0.0 stack's names. "sets"
    # keeps the backup sets (mounted at the platform's own backup folder, so it is the platform account's alone);
    # "shared" is where a step writes its answer.
    VOLUMES = {"files": "{stack}_oap-files-1-0-0", "db": "{stack}_db-data-1-0-0", "routes": "{stack}_host-routes",
               "sets": "{stack}_update-sets", "shared": "{stack}_update-shared"}

    def __init__(self, stack, volumes=None, run=None, docker="docker", timeout=900, sleep=time.sleep, apps=None):
        import subprocess
        if not re.match(r"^[a-z0-9][a-z0-9_-]{0,40}$", stack):
            raise Refused("%r is not a stack name" % stack)
        self.stack, self.docker, self.timeout, self.sleep = stack, docker, timeout, sleep
        self.volumes = {k: v.format(stack=stack) for k, v in self.VOLUMES.items()}
        for k, v in sorted((volumes or {}).items()):
            if not re.match(r"^%s_[a-z0-9][a-z0-9_.-]{0,80}$" % re.escape(stack), str(v)):
                raise Refused("volume %s is not one of stack %s's own volumes: %s" % (k, stack, v))
            self.volumes[k] = v
        self.apps = {}
        for short, full in sorted((apps or {}).items()):
            if not PART.match(str(short)) or not re.match(r"^[a-z0-9][a-z0-9_.-]{0,120}$", str(full)) or short in STOP_ORDER + KEPT_UP:
                raise Refused("%r is not an application service the update can name" % short)
            self.apps[short] = full
        self._run = run or (lambda argv, **kw: subprocess.run(argv, capture_output=True, text=True, **kw))

    def sh(self, *argv, check=True):
        r = self._run([self.docker] + list(argv))
        if check and r.returncode != 0:
            raise RuntimeError("%s: %s" % (" ".join(argv[:3]), (r.stderr or r.stdout or "").strip()[-300:]))
        return r

    def svc(self, name):
        """The stack's own services by their short names; an application's service by the name its plan gives it
        ("app_services": LimStudio names those services itself, outside the stack)."""
        return self.apps.get(name) or "%s_%s" % (self.stack, name)

    def inspect(self, name):
        return json.loads(self.sh("service", "inspect", self.svc(name)).stdout)[0]

    def running(self):
        out = {}
        names = self.sh("service", "ls", "--filter", "label=com.docker.stack.namespace=" + self.stack,
                        "--format", "{{.Name}}").stdout.split()
        for n in names:
            short = n[len(self.stack) + 1:]
            spec = self.inspect(short)["Spec"]
            out[short] = spec["TaskTemplate"]["ContainerSpec"]["Image"]
        for short in self.apps:
            out[short] = self.image_of(short)
        return out

    def writers(self):
        return [s for s in self.running() if s not in KEPT_UP]

    def image_of(self, name):
        return self.inspect(name)["Spec"]["TaskTemplate"]["ContainerSpec"]["Image"]

    def room(self):
        for v in ("sets", "shared"):
            if self.sh("volume", "inspect", self.volumes[v], check=False).returncode != 0:
                self.sh("volume", "create", "--label", "com.docker.stack.namespace=" + self.stack, self.volumes[v])
        st = os.statvfs(self.mountpoint("sets"))
        # the set (database and files), the new images and a restore at the same time (R67 (4)): three times the data
        need = sum(self.du(self.mountpoint(v)) for v in ("files", "db")) * 3
        return st.f_bavail * st.f_frsize, need

    def du(self, path):
        total = 0
        for here, _d, files in os.walk(path):
            for f in files:
                try:
                    total += os.lstat(os.path.join(here, f)).st_size
                except OSError:
                    pass
        return total

    def mountpoint(self, role):
        return self.sh("volume", "inspect", "-f", "{{.Mountpoint}}", self.volumes[role]).stdout.strip()

    def stop(self, name):
        self.sh("service", "scale", "--detach=false", "%s=0" % self.svc(name))
        return self.stopped(name)

    def stopped(self, name):
        left = self.sh("service", "ps", self.svc(name), "--filter", "desired-state=running", "-q").stdout.split()
        return not left

    def start(self, name, image):
        # Swarm never rolls an update back by itself, nor carries on past a failed task (R68 (5)).
        self.sh("service", "update", "--detach=false", "--image", image, "--update-failure-action", "pause",
                "--rollback-parallelism", "0", "--no-resolve-image", self.svc(name))
        self.sh("service", "scale", "--detach=false", "%s=1" % self.svc(name))
        return self.image_of(name) == image

    def maintenance(self, on, notice):
        path = os.path.join(self.mountpoint("routes"), "maintenance.html")
        if on:
            with open(path + ".tmp", "w") as fh:
                fh.write(notice)
            os.replace(path + ".tmp", path)
        elif os.path.exists(path):
            os.unlink(path)

    def task(self, image, argv, extra_mounts=(), owner=False):
        """A one-off service from IMAGE with the API's secrets, configs, networks and file store; its exit code. With
        OWNER, the platform step reaches the database as the database's owner (the stack's lablynxone_db_password),
        because a clean restore drops and remakes the whole oap schema, audit tables included, which the runtime
        account cannot; the data change (migrate) runs as the API's own account, as the API's start runs it."""
        api = self.inspect("api")["Spec"]["TaskTemplate"]["ContainerSpec"]
        name = self.svc("update-task")
        self.sh("service", "rm", name, check=False)
        flags = ["--name", name, "--restart-condition", "none", "--detach=true", "--user", "10001:10001",
                 "--label", "com.lablynx.update-task=1"]
        for s in api.get("Secrets") or []:
            flags += ["--secret", "source=%s,target=%s,uid=10001,gid=10001,mode=0400" % (s["SecretName"], s["File"]["Name"])]
        for c in api.get("Configs") or []:
            flags += ["--config", "source=%s,target=%s,mode=0444" % (c["ConfigName"], c["File"]["Name"])]
        for k in api.get("Env") or []:
            if owner and k.split("=", 1)[0] in ("OAP_DATABASE_URL", "OAP_DATABASE_PASSWORD_FILE"):
                continue
            flags += ["--env", k]
        if owner:
            url = [k for k in api.get("Env") or [] if k.startswith("OAP_DATABASE_URL=")]
            flags += ["--secret", "source=%s_db_password,target=lablynxone_db_owner_password,uid=10001,gid=10001,mode=0400" % self.stack,
                      "--env", "OAP_DATABASE_PASSWORD_FILE=/run/secrets/lablynxone_db_owner_password",
                      "--env", re.sub(r"postgresql://[^@/]+@", "postgresql://oap@", url[0]) if url else "OAP_DATABASE_URL="]
        for n in self.inspect("api")["Spec"]["TaskTemplate"].get("Networks") or []:
            flags += ["--network", n["Target"]]
        flags += ["--mount", "type=volume,source=%s,target=/var/lib/oap" % self.volumes["files"],
                  "--mount", "type=volume,source=%s,target=/var/lib/oap-backups" % self.volumes["sets"],
                  "--mount", "type=volume,source=%s,target=/var/lib/oap-update-shared" % self.volumes["shared"]]
        for m in extra_mounts:
            flags += ["--mount", m]
        self.sh("service", "create", *flags, image, *argv)
        end = time.monotonic() + self.timeout
        while time.monotonic() < end:
            st = self.sh("service", "ps", name, "--format", "{{.CurrentState}}|{{.Error}}", "--no-trunc").stdout.strip()
            if st.startswith("Complete"):
                self.sh("service", "rm", name, check=False)
                return 0
            if st.startswith(("Failed", "Rejected", "Shutdown")):
                self.sh("service", "rm", name, check=False)
                m = re.search(r"non-zero exit \((\d+)\)", st)
                return int(m.group(1)) if m else 1
            self.sleep(2)
        self.sh("service", "rm", name, check=False)
        raise RuntimeError("the one-off task did not finish within %d s" % self.timeout)

    def _step(self, step, image, source=None, mounts=()):
        shared = self.mountpoint("shared")
        for f in os.listdir(shared):
            os.unlink(os.path.join(shared, f))
        argv = ["python", "-m", "oap.cli", "platform-step", step, "--dir", "/var/lib/oap-update-shared",
                "--keep", "/var/lib/oap-backups"] + (["--source", source] if source else [])
        code = self.task(image, argv, mounts, owner=True)
        if code != 0:
            raise StepFailed("platform-step", "%s ended with exit %d" % (step, code))
        found = sorted(os.listdir(shared))
        if not found:
            return {}
        with open(os.path.join(shared, found[0])) as fh:
            return json.load(fh)

    def platform_step(self, step, image):
        return self._step(step, image)

    def folder_step(self, step, part, image):
        if part == "files":
            return self._step(step, image, source="/var/lib/oap/files")
        if part not in self.volumes or part in ("db", "routes", "sets", "shared"):
            raise StepFailed("backup", "the plan names no volume for the folder part %s" % part)
        vol = self.volumes[part]
        return self._step(step, image, source="/srv/part", mounts=("type=volume,source=%s,target=/srv/part" % vol,))

    def migrate(self, image):
        return self.task(image, ["python", "-m", "oap.cli", "migrate"])

    def health(self, name):
        if name != "api":
            ok = self.sh("service", "ps", self.svc(name), "--filter", "desired-state=running",
                         "--format", "{{.CurrentState}}").stdout.startswith("Running")
            return ok, "running" if ok else "not running"
        code = self.task(self.image_of("api"), ["python", "-c",
                         "import json,sys,urllib.request as u;r=u.urlopen('http://api:8710/readyz',timeout=10);"
                         "sys.exit(0 if json.load(r).get('ready') else 1)"])
        return code == 0, "ready" if code == 0 else "readyz answered not ready (exit %d)" % code

    def audit_verify(self, image):
        return self.task(image, ["python", "-m", "oap.cli", "audit-verify"]), ""

    def report(self, row):
        pass

    def alert(self, text):
        print("ALERT: " + text, file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="oap_host.stack_update", description=__doc__.split("\n\n")[0])
    ap.add_argument("--state", required=True)
    ap.add_argument("--driver", choices=("swarm",), default="swarm")
    ap.add_argument("--stack", default="lablynxone")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("plan")
    sub.add_parser("resume")
    sub.add_parser("status")
    a = ap.parse_args(argv)
    if a.cmd == "status":
        print(json.dumps(Update(None, a.state).status(), indent=1, sort_keys=True))
        return 0
    if a.cmd == "resume":
        uid = Update(None, a.state).open_update()
        plan = Update(None, a.state).load(uid)["plan"] if uid else {}
    else:
        with open(a.plan) as fh:
            plan = json.load(fh)
    try:
        p = plan if isinstance(plan, dict) else {}
        driver = SwarmDriver(a.stack, volumes=p.get("volumes"), apps=p.get("app_services"))
    except Refused as e:
        print("refused: %s" % e)
        return 2
    u = Update(driver, a.state)
    return u.resume() if a.cmd == "resume" else u.run(plan)


if __name__ == "__main__":
    sys.exit(main())
