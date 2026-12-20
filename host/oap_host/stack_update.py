# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# LIVE SYSTEM: with --driver swarm this stops, moves and starts the services of a running lablynxone stack, backs up and
# restores its database and volumes. Run it only on a server named in an approved go. Its tests use the stand-in driver
# (tests/unit/stack_update_world.py) on private PostgreSQL clusters and scratch folders, and a recording docker.
"""ONE SAFE UPDATE PROCEDURE for the lablynxone stack (#111 R11, R12, R13, R14, R26, R45, R67 (4), R68; #103 R44, R90 (e);
release change C24: every update has planned downtime, and the first release is put only on new installations).

    python3 -m oap_host.stack_update --state DIR [--driver swarm --stack NAME] [--host-config FILE] run PLAN.json
    python3 -m oap_host.stack_update --state DIR [...] --rehearsal --records DIR --publishers FILE run PLAN.json
    python3 -m oap_host.stack_update --state DIR [--driver ...] resume        carry on, or undo, after a restart
    python3 -m oap_host.stack_update --state DIR status                       where it is, and every step so far
    python3 -m oap_host.stack_update --state DIR sets                         the complete backup sets kept (R68 (9), (11))
    python3 -m oap_host.stack_update --state DIR goback-preview --set UPDATE_ID      what going back to that set would lose
    python3 -m oap_host.stack_update --state DIR goback --set UPDATE_ID --approved-by NAME --done-by NAME --confirm SHA256
                                                                              going back later, a person's choice (R68 (10))
    python3 -m oap_host.stack_update --state DIR resume --put-back-newest     a go-back that stopped: put the newest set back

One update runs at a time, under the update ID its plan names. The plan says which images run now (the starting state),
which run after (the next state), the starting versions the release lists, who approved it, and the downtime notice.
The steps, each saved before it starts and after it finishes, so a restart carries on or undoes it (R68 (1)):

  1 CHECK BEFORE ANYTHING CHANGES (R67 (4)). Refused, with every reason and nothing changed, unless: the plan is whole
    and approved, its starting version is listed, what runs now is exactly the starting state, every next image is named
    by digest, the version goes forward, there is room for the backup set, and no other update is open. And (6.2 review
    P62-01; #111 R67 (1) (d)) the installation's two sealed records hold, as the Host checks them at install, and the
    starting state and the next state are each one complete state the stack record allows: the same LabLynx OAP
    version, each part (api, worker, ...) at exactly that state's digest, any other service at a digest the state lists.
    The matched states are written in the journal's check row.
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
R68 (12)), both in the state folder, which no update or restore replaces (R13). Each outcome is also kept in the
state folder's outbox and sent into the platform's audit log once writes are open again (`oap platform-step
update-record`, one entry per update ID and result, never two); one the platform can't take yet stays in the outbox and
is sent by the next run, resume or `send-records` (R68 (12): "the Host keeps it and sends it once").

GOING BACK LATER (R68 (10); R12; #103 R90 (d); R72 (5)) is a person's choice, made at the server: `goback-preview`
compares the installation now with a kept complete set and says what each part would lose (the records counted, the
tables that differ, and every file added or changed since in the file store and each application's data folder);
`goback` needs that preview's fingerprint, an approver and the person doing it (two different people), and is refused
if the preview is older than 30 minutes. Writes are closed as in (2), and the comparison is taken again: if more would
be lost than was shown, nothing is changed and everything starts as it was. Then a new complete set is made of the
current data and state, every write-lock credential is marked ended (R72 (5), before anything is restored), and the
old set is restored together with the complete earlier state it belongs to (its images, version and read_only), into
clean places, and checked as in (7). The audit chain's verification is run and recorded: after an older database is
put back it fails until the restore record of #103 R90 (d) is added (`oap audit-restore-record`), which is said, never
taken as a pass. Then one permanent record makes that state active, and only then do writes reopen; the installation
starts locked, and a new write-lock credential is made under a grant (R72 (5)). If it stops or fails before that
record, everything stays closed: `resume` finishes it, or `resume --put-back-newest` puts the newest set back with its
own state and checks.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import subprocess
import time

DIGEST = re.compile(r"^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$")
UPDATE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,60}$")
VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
PART = re.compile(r"^[a-z][a-z0-9-]{0,40}$")
# The services an update stops, in this order, so nothing is left that could write or copy data; and starts in the
# reverse order. db stays up (the update's own steps use it); the front stays up to show the maintenance page.
STOP_ORDER = ("worker", "backup", "backup-nightly", "host", "relay", "admin", "api")
KEPT_UP = ("db", "front")
WRITE_LOCK_TABLES = ("write_lock", "write_lock_credentials")
TASK_UID = 10001          # the API image's account: every one-off platform step runs as it (D.4777)
PREVIEW_MAX_AGE = 1800      # seconds a go-back's preview stays good for its confirmation



def _redact(text):
    """D.4776: a task's log lines as kept in the journal: anything that looks like a password, key or token is taken out."""
    return re.sub(r"(?i)(password|passwd|secret|token|key)(\s*[=:]\s*)\S+", r"\1\2[hidden]", text or "")

class Refused(Exception):
    pass


class StepFailed(Exception):
    def __init__(self, step, why):
        super().__init__("%s: %s" % (step, why))
        self.step, self.why = step, why


class TimedOut(StepFailed):
    """D.4859 (2026-12-10, 5.7 backup rb4wipe-4 on lablynxone-test): an act on the server that did not answer in time.
    It is a failed step, so it is written to the journal and the log and handled like any other (start as was before
    the set is complete, roll back after it), never a run that waits for ever with nothing written."""


class Stuck(Exception):
    """A restore could not finish: everything stays closed until a person at the server acts (R68 (9))."""


def say(text):
    """One log line, written at once. The tool's output goes to a file (systemd-run StandardOutput=append:), where print
    is block-buffered: a running backup showed an empty log for two hours (D.4859)."""
    print(text, flush=True)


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
        if "db" in moved:
            fm, tm = f.get("postgres_major"), t.get("postgres_major")
            if not isinstance(fm, int) or not isinstance(tm, int):
                why.append("the plan changes the database image and does not name both PostgreSQL major versions, so "
                           "the change can't be checked (R67 (4))")
            elif fm != tm:
                why.append("the plan would change PostgreSQL's major version from %d to %d; that needs its own approved "
                           "procedure (R67 (4))" % (fm, tm))
            else:
                why.append("the plan moves the database image; this procedure keeps the database running and never "
                           "moves it, so the plan is refused before anything changes")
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


def _image_digest(image):
    return str(image or "").rpartition("@")[2]


def match_state(side, states):
    """The first complete allowed state of the sealed stack record that this side of a plan is (6.2 review P62-01; #111
    R67 (1) (d)), or None. It is that state when the state names this side's version of LabLynx OAP, and every image the
    side names is that state's: a service the state names as a part runs exactly that part's digest, and any other
    service (an application's runner) runs a digest the state lists."""
    for s in states or []:
        if not isinstance(s, dict) or s.get("state") != "complete":
            continue
        if (s.get("versions") or {}).get("oap") != side.get("version"):
            continue
        parts = {p: e.get("digest") for p, e in (s.get("images") or {}).items() if isinstance(e, dict)}
        if not parts.get("api"):
            continue
        listed = set(parts.values())
        if all((_image_digest(img) == parts[svc]) if svc in parts else (_image_digest(img) in listed)
               for svc, img in side["images"].items()):
            return s
    return None


def sealed_check(plan, folder, publishers):
    """(every reason the plan is refused, the states it matched). The installation's two sealed records are checked
    first, as the Host checks them at install (sealed_list); then the plan's starting state and its next state must each
    be one complete state the stack record allows. A plan that names an image no sealed record lists is refused before
    anything changes, whoever approved it (P62-01)."""
    from . import sealed_list as SL
    from .package import Refused as RecordsRefused
    try:
        report, stack = SL._checked(folder, publishers)
    except RecordsRefused as e:
        return ["the installation's sealed records can't be checked, so nothing is updated: %s" % e.reason], None
    except OSError as e:
        return ["the installation's sealed records can't be read, so nothing is updated: %s" % e], None
    why, matched = [], {"records": report["records"]}
    for side in ("from", "to"):
        s = match_state(plan[side], stack.get("allowed_states"))
        if s is None:
            why.append("the plan's %s state (LabLynx OAP %s, %s) is not a complete state the sealed records allow "
                       "(#111 R67 (1) (d))" % (side, plan[side].get("version"),
                                               ", ".join("%s %s" % (k, _image_digest(v)[:19]) for k, v in
                                                         sorted(plan[side]["images"].items()))))
        else:
            matched[side] = {"order": s.get("order"), "versions": s.get("versions"), "state_sha256": SL.body_fingerprint(s)}
    return why, matched


class Update:
    """The procedure. The driver does each act on the server; this class decides the order, records every step and
    makes sure a failure leaves either the new state checked or the earlier state restored, never a mix."""

    def __init__(self, driver, state_dir, log=say):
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
               "set": {k: v.get("sha256") for k, v in (st.get("set") or {}).get("parts", {}).items()},
               "kind": p.get("kind") or "update"}
        if p.get("kind") == "goback":
            row.update(done_by=p.get("done_by"), went_back_to=p.get("goback_of"))
        if isinstance(st.get("postgres_major"), int):
            row["postgres_major"] = st["postgres_major"]
        if isinstance(p.get("records"), dict):
            row["records"] = p["records"]
        with open(os.path.join(self.root, "records.jsonl"), "a") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self.keep_for_audit(row)
        self.d.report(row)

    # ------------------------------------------------------------------------- the audit log, once (R14, R68 (12))
    def outbox(self):
        path = os.path.join(self.root, "outbox")
        os.makedirs(path, mode=0o700, exist_ok=True)
        return path

    def keep_for_audit(self, row):
        row = dict(row)
        row["record_sha256"] = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
        tag = row["record_sha256"][:12]
        if not row.get("update_id"):
            row["update_id"] = "refused-" + tag
        _write_json(os.path.join(self.outbox(), "%s.%s.%s.json" % (row["update_id"], row["result"], tag)), row)

    def send_records(self):
        """Every kept outcome not yet in the platform's audit log, oldest first, through the platform's own step run
        from the API image that runs now. One the platform can't take stays kept; nothing here changes an update."""
        if self.d is None or self.open_update():
            return {"sent": [], "kept": sorted(os.listdir(self.outbox()))}
        sent, kept = [], []
        for name in sorted(os.listdir(self.outbox()), key=lambda n: os.stat(os.path.join(self.outbox(), n)).st_mtime_ns):
            path = os.path.join(self.outbox(), name)
            with open(path) as fh:
                row = json.load(fh)
            text = base64.urlsafe_b64encode(json.dumps(row, sort_keys=True, separators=(",", ":")).encode()).decode().rstrip("=")
            try:
                image = self.d.running().get("api")
                if not image:
                    raise RuntimeError("the API is not running")
                self.d.platform_step("update-record:" + text, image)
            except Exception as e:  # noqa: BLE001 - kept, and sent by the next run
                self.log("the record of %s stays kept until the platform can take it: %s" % (name, e))
                kept.append(name)
                continue
            os.unlink(path)
            sent.append(name)
        return {"sent": sent, "kept": kept}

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
        self.send_records()
        code = self._run(plan)
        self.send_records()
        return code

    def _run(self, plan):
        why = check_plan(plan)
        uid = str(plan.get("update_id") or "") if isinstance(plan, dict) else ""
        busy = self.open_update()
        if busy:
            why.append("update %s is not finished; resume it first (only one update runs at a time)" % busy)
        if not why and os.path.exists(self.folder(uid)):
            why.append("update %s has already run; an update ID is used once (R68 (1))" % uid)
        sealed = None
        if not why:
            why += self.preflight(plan)
            # 6.2 review P62-01 (#111 R67 (1) (d)): both states are ones the installation's sealed records allow
            try:
                folder, publishers = self.d.sealed_records()
            except Exception as e:  # noqa: BLE001 - no records to check against: refused, never assumed
                why.append("the installation's sealed records can't be found, so the plan can't be checked against "
                           "them and nothing is updated: %s" % e)
            else:
                found, sealed = sealed_check(plan, folder, publishers)
                why += found
        if why:
            plan.pop("_postgres_major", None)
            self.refusal(plan, why)
            return 2
        os.makedirs(self.folder(uid), mode=0o700)
        major = plan.pop("_postgres_major", None)
        st = {"plan": plan, "fingerprint": plan_fingerprint(plan), "phase": "close", "done": [], "started": _now(),
              "postgres_major": major}
        self.save(st)
        with open(os.path.join(self.root, "open"), "w") as fh:
            fh.write(uid)
        self.note(st, "check", "passed", plan_sha256=st["fingerprint"], sealed=sealed)
        return self.carry_on(st)

    def refusal(self, plan, why):
        """Refused before anything changed (R67 (5)): recorded, with every reason."""
        uid = plan.get("update_id") if isinstance(plan, dict) else None
        row = {"at": _now(), "update_id": uid if isinstance(uid, str) and UPDATE_ID.match(uid) else None,
               "result": "refused", "reasons": [str(w)[:500] for w in why][:40],
               "plan_sha256": plan_fingerprint(plan) if isinstance(plan, dict) else None,
               "kind": (plan.get("kind") if isinstance(plan, dict) and plan.get("kind") in ("update", "goback") else "update")}
        with open(os.path.join(self.root, "records.jsonl"), "a") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
        self.keep_for_audit(row)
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
        why += self.postgres_check(plan)
        try:
            free, need = self.d.room()
            if free < need:
                why.append("there is room for %d bytes, and the backup set, the new images and a restore need %d" % (free, need))
        except Exception as e:  # noqa: BLE001
            why.append("the room for the backup set cannot be read: %s" % e)
        return why

    def postgres_check(self, plan):
        """R67 (4): the running database server's PostgreSQL major version is read (a missing answer is a refusal), and
        a plan that names one for either state must name that one."""
        try:
            got = self.d.platform_step("db-version", plan["from"]["images"]["api"])
            major = int(got["major"])
        except Exception as e:  # noqa: BLE001 - can't be checked, so refused
            return ["the database server's PostgreSQL version cannot be read, so the update can't be checked (R67 (4)): %s" % e]
        plan.setdefault("_postgres_major", major)
        why = []
        for side in ("from", "to"):
            named = plan[side].get("postgres_major")
            if named is not None and named != major:
                why.append("the database server runs PostgreSQL %d and the plan's %s state names %s; an update never "
                           "changes PostgreSQL's major version (R67 (4))" % (major, side, named))
        return why

    def resume(self, put_back_newest=False):
        self.send_records()
        code = self._resume(put_back_newest)
        self.send_records()
        return code

    def _resume(self, put_back_newest=False):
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
        elif st["phase"] == "goback" and put_back_newest:
            # R68 (10): a go-back that stopped before its permanent record can be finished, or the newest set put back
            # with its own state, checks and permanent record. A person at the server chose the second.
            st["why"], st["phase"] = "the go-back was stopped and the newest set put back by %s's choice" % (
                st["plan"].get("done_by") or "the person at the server"), "rollback"
            st.pop("stuck", None)
        elif put_back_newest:
            self.log("--put-back-newest is only for a go-back that stopped before its permanent record")
            return 2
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
                st["phase"] = "goback" if st["plan"].get("kind") == "goback" else "change"
                self.save(st)
            if st["phase"] == "goback":
                code = self.go_back(st)
                if code:
                    return code
                st["phase"] = "reopen"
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

    def start_list(self, plan):
        """D.4861 (2026-12-10, 5.7 backup rb4wipe-4 on lablynxone-test): the order things start again in. The API
        first (the database it needs stays up throughout), then the rest in the reverse of the stop order. The plain
        reverse put the applications (oap-app-lablynx-one) before the API, and an application that waits on the API
        never settled, so the restart waited on it. Starting the API waits until the swarm has it running."""
        # D.5235 (2026-12-11, 5.7 on lablynxone-test): then the relay and the Host, before every application: an
        # application reaches the outside only through the relay (Core checks in with its license server as it starts),
        # and the relay's list is the Host's. With the applications first, Core's first check-in found no relay.
        stop = self.stop_list(plan)
        early = [s for s in ("api", "relay", "host") if s in stop]
        return early + [s for s in reversed(stop) if s not in early]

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
        if plan.get("kind") == "goback":
            def compare_again():
                # R68 (10): the person approved what the preview showed. Taken again with writes closed; if more
                # would be lost now, nothing is changed and everything starts as it was.
                again = self.compare(plan["goback_of"], plan["from"]["images"]["api"])
                shown = plan["preview"]
                if again["database"]["counts_now"] != shown["database"]["counts_now"] or again["folders"] != shown["folders"]:
                    raise StepFailed("close", "more would be lost than the preview showed (something was saved after it): "
                                     "nothing is changed; take a new preview")
                return {"lost": again["summary"]}
            self.step(st, "compare_again", compare_again)

    def start_as_was(self, st):
        """Nothing changed: the earlier images start again, read_only goes back, the maintenance page comes down."""
        plan = st["plan"]
        try:
            if "read_only_was" in st:
                self.ps(st, "update-end:%s" % ("on" if st["read_only_was"] else "off"), "from")
            for svc in self.start_list(plan):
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
        # D.5235: in the start order (the API, the relay and the Host before every application)
        return [s for s in self.start_list(plan) if plan["to"]["images"].get(s) != plan["from"]["images"].get(s)]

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
        apps = [s for s in self.changed(plan) if s not in out and s not in STOP_ORDER]
        # D.5235 (2026-12-11): an application reaches the outside only through the relay (Core checks in with its
        # license server as it starts), so a changed application is started and checked with the relay already up.
        # The relay carries connections to approved addresses only and writes no data; the other writers stay stopped.
        if apps and "relay" in plan["to"]["images"]:
            out.append("relay")
        return out + apps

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
            rec = {"version": plan["to"]["version"], "images": plan["to"]["images"], "update_id": plan["update_id"],
                   "since": _now(), "automatic_rollback": "ended", "set": st["set"]["parts"]}
            if plan.get("kind") == "goback":
                rec.update(went_back_to=plan["goback_of"], set_restored=st["old_set"]["parts"],
                           approved_by=plan["approved_by"], done_by=plan["done_by"])
            _write_json(os.path.join(self.root, "active.json"), rec)
        self.step(st, "accept", accept)
        self.step(st, "update_end", lambda: self.ps(st, "update-end:%s" % ("on" if st["read_only_was"] else "off"), "to"))
        for svc in self.start_list(plan):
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
        self.lasting(st, "gone_back" if plan.get("kind") == "goback" else "ok", st.get("audit_note", ""))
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
                # 5.7 r57-b4-2-restore-1 (2026-12-11): the clean restore keeps the write lock as it stands just before
                # it (#103 R115 (6), oap/platform_step.py _write_lock_after), so its two tables are the installation's
                # whenever the lock's clock moved after the backup; as gb:restore:db does, they are left out and named.
                every = set(got["tables"]) | set(s["db_sums"]["tables"])
                bad = sorted(t for t in every if t not in WRITE_LOCK_TABLES
                             and got["tables"].get(t) != s["db_sums"]["tables"].get(t))
                if bad or got["schema"] != s["db_sums"]["schema"]:
                    raise Stuck("the restored database is not the backup's (schema %s; tables %s)"
                                % ("same" if got["schema"] == s["db_sums"]["schema"] else "differs", ", ".join(bad) or "none"))
                kept = sorted(t for t in every if t in WRITE_LOCK_TABLES
                              and got["tables"].get(t) != s["db_sums"]["tables"].get(t))
                return {"schema": got["schema"], "tables": len(got["tables"]), "write_lock_kept": kept}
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
            for svc in self.start_list(plan):          # D.5235: the relay and the Host before every application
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
        if plan.get("kind") == "goback" and s.get("earlier", {}).get("active"):
            # the newest set was put back with its own state: one permanent record says that state is active again
            _write_json(os.path.join(self.root, "active.json"),
                        dict(s["earlier"]["active"], since=_now(), put_back_by=plan["update_id"]))
        st["phase"] = "done"
        st.pop("stuck", None)
        self.save(st)
        self.lasting(st, "rolled_back", st.get("why", ""))
        os.unlink(os.path.join(self.root, "open"))
        return 1

    # ------------------------------------------------------------------------------------- going back later (R68 (10))
    def sets(self):
        """The complete backup sets kept, newest first: each one's update, the state it goes back to, and its parts."""
        out = []
        for uid in os.listdir(os.path.join(self.root, "updates")):
            try:
                st = self.load(uid)
            except (OSError, ValueError):
                continue
            s = st.get("set") or {}
            if st.get("phase") == "done" and s.get("complete"):
                out.append({"update_id": uid, "made": st.get("started"), "kind": st["plan"].get("kind") or "update",
                            "goes_back_to": s["earlier"]["version"], "images": s["earlier"]["images"],
                            "parts": {k: v.get("sha256") for k, v in s["parts"].items()}})
        return sorted(out, key=lambda r: r["made"] or "", reverse=True)

    def old_set(self, set_uid):
        if not UPDATE_ID.match(str(set_uid or "")):
            raise Refused("%r is not an update ID" % set_uid)
        try:
            old = self.load(set_uid)
        except (OSError, ValueError):
            raise Refused("there is no update %s, so there is no set to go back to" % set_uid)
        s = old.get("set") or {}
        if old.get("phase") != "done" or not s.get("complete") or not (s.get("earlier") or {}).get("images"):
            raise Refused("update %s has no complete backup set with its earlier state, so nothing goes back to it" % set_uid)
        return old

    def compare(self, set_uid, image):
        """A fresh comparison of the installation now with the kept set: what each part would lose (R68 (10))."""
        old = self.old_set(set_uid)
        s = old["set"]
        counts_now = self.d.platform_step("counts", image)
        sums_now = self.d.platform_step("db-sums", image)
        then = s["db_sums"]["tables"]
        database = {"counts_now": counts_now, "counts_then": s["counts"],
                    "counts_lost": {k: (counts_now.get(k) or 0) - (s["counts"].get(k) or 0) for k in sorted(counts_now)},
                    "tables_that_differ": sorted(t for t in set(then) | set(sums_now["tables"])
                                                 if then.get(t) != sums_now["tables"].get(t)),
                    "tables_only_now": sorted(set(sums_now["tables"]) - set(then)),
                    "schema_differs": sums_now["schema"] != s["db_sums"]["schema"]}
        folders = {}
        for part in self.folders(old["plan"]):
            got = self.d.folder_step("folder-compare:" + s["parts"][part]["name"], part, image)
            folders[part] = {k: got[k] for k in ("lost", "lost_paths", "lost_sha256", "comes_back", "entries_now",
                                                 "entries_then")}
        summary = ["%s %+d" % (k, -v) for k, v in database["counts_lost"].items() if v] + \
                  ["%s: %d files added or changed since would be lost" % (p, f["lost"]) for p, f in folders.items() if f["lost"]]
        return {"set": set_uid, "back_to": s["earlier"]["version"], "database": database, "folders": folders,
                "summary": summary or ["nothing counted would be lost"]}

    def goback_preview(self, set_uid):
        old = self.old_set(set_uid)
        act = self.active()
        if not act:
            raise Refused("no state is recorded as active, so there is nothing to go back from")
        cmp_ = self.compare(set_uid, act["images"]["api"])
        prev = {"at": _now(), "at_epoch": int(time.time()), "set": set_uid, "from": {"version": act["version"],
                "images": act["images"]}, "to": {"version": old["set"]["earlier"]["version"],
                "images": old["set"]["earlier"]["images"]}, "comparison": cmp_}
        prev["fingerprint"] = plan_fingerprint({k: v for k, v in prev.items() if k not in ("at", "at_epoch")})
        folder = os.path.join(self.root, "goback-previews")
        os.makedirs(folder, mode=0o700, exist_ok=True)
        _write_json(os.path.join(folder, set_uid + ".json"), prev)
        return prev

    def goback(self, set_uid, approved_by, done_by, confirm, notice=None):
        """R68 (10). Refused, recorded, with every reason and nothing changed, unless every check passes."""
        self.send_records()
        ts = time.strftime("%Y%m%d%H%M%S", time.gmtime())
        why, plan = [], {"update_id": "back-%s" % ts, "kind": "goback", "goback_of": str(set_uid)[:61]}
        try:
            old = self.old_set(set_uid)
        except Refused as e:
            old, why = None, [str(e)]
        approved_by, done_by = str(approved_by or "").strip(), str(done_by or "").strip()
        if not approved_by or not done_by:
            why.append("going back later needs the person who approved it and the person doing it (R68 (10))")
        elif approved_by.lower() == done_by.lower():
            why.append("the person doing the go-back can't approve it; a different person does (R68 (10))")
        busy = self.open_update()
        if busy:
            why.append("update %s is not finished; resume it first (only one update runs at a time)" % busy)
        act = self.active()
        if not act:
            why.append("no state is recorded as active, so there is nothing to go back from")
        prev = None
        try:
            with open(os.path.join(self.root, "goback-previews", "%s.json" % set_uid)) as fh:
                prev = json.load(fh)
        except (OSError, ValueError):
            why.append("there is no preview of going back to %s: run goback-preview first and read what would be lost" % set_uid)
        if prev is not None:
            if confirm != prev.get("fingerprint"):
                why.append("--confirm is not the fingerprint of the latest preview, so it does not show this choice")
            elif time.time() - int(prev.get("at_epoch") or 0) > PREVIEW_MAX_AGE:
                why.append("the preview is older than %d minutes; take a new one" % (PREVIEW_MAX_AGE // 60))
            elif act and (prev["from"]["images"] != act["images"] or prev["from"]["version"] != act["version"]):
                why.append("the active state changed after the preview; take a new one")
        if not why:
            earlier = old["set"]["earlier"]
            plan = {"kind": "goback", "update_id": "back-%s" % ts, "goback_of": set_uid, "approved_by": approved_by,
                    "done_by": done_by, "downtime_notice": notice or ("LabLynx.One is being returned to an earlier "
                    "version. This is planned downtime, and no changes can be made until it finishes."),
                    "starting_versions": [act["version"]], "from": {"version": act["version"], "images": act["images"]},
                    "to": {"version": earlier["version"], "images": earlier["images"]},
                    "folders": old["plan"].get("folders") or [], "volumes": old["plan"].get("volumes"),
                    "app_services": old["plan"].get("app_services"), "count_changes": {},
                    "preview": prev["comparison"], "confirm": confirm}
            if os.path.exists(self.folder(plan["update_id"])):
                why.append("another go-back started this second; try again")
        sealed = None
        if not why:
            # D.4332 (6.2 challenge on P62-01): going back puts a whole earlier state back, so the state it leaves and
            # the state it returns to must each be one the installation's sealed records allow, as for an update
            # (#111 R67 (1) (d)); a kept set whose state no sealed record lists is refused before anything changes.
            try:
                folder, publishers = self.d.sealed_records()
            except Exception as e:  # noqa: BLE001 - no records to check against: refused, never assumed
                why.append("the installation's sealed records can't be found, so going back can't be checked against "
                           "them and nothing is changed: %s" % e)
            else:
                found, sealed = sealed_check(plan, folder, publishers)
                why += found
        if not why:
            try:
                now = self.d.running()
                for svc, img in sorted(act["images"].items()):
                    if now.get(svc) != img:
                        why.append("%s runs %s, not the active state's %s" % (svc, now.get(svc) or "nothing", img))
            except Exception as e:  # noqa: BLE001
                why.append("what runs now cannot be read: %s" % e)
            try:
                free, need = self.d.room()
                if free < need:
                    why.append("there is room for %d bytes, and a new set and the restore need %d" % (free, need))
            except Exception as e:  # noqa: BLE001
                why.append("the room for the new set cannot be read: %s" % e)
            why += self.postgres_check(plan)
            for part in ["db"] + self.folders(old["plan"]):
                try:
                    self.d.platform_step("part-check:" + old["set"]["parts"][part]["name"], act["images"]["api"])
                except Exception as e:  # noqa: BLE001
                    why.append("the kept set's %s part can't be used: %s" % (part, e))
        if why:
            plan.pop("_postgres_major", None)
            self.refusal(dict(plan, approved_by=approved_by), why)
            self.send_records()
            return 2
        uid = plan["update_id"]
        os.makedirs(self.folder(uid), mode=0o700)
        major = plan.pop("_postgres_major", None)
        st = {"plan": plan, "fingerprint": plan_fingerprint(plan), "phase": "close", "done": [], "started": _now(),
              "postgres_major": major, "old_set": old["set"]}
        self.save(st)
        with open(os.path.join(self.root, "open"), "w") as fh:
            fh.write(uid)
        self.note(st, "check", "passed", plan_sha256=st["fingerprint"], went_back_to=set_uid,
                  approved_by=approved_by, done_by=done_by, sealed=sealed)
        code = self.carry_on(st)
        self.send_records()
        return code

    def go_back(self, st):
        """The old set and the complete earlier state it belongs to, put back together and checked (R68 (10), (7)).
        Any failure keeps everything closed (exit 3): `resume` finishes it, `resume --put-back-newest` undoes it."""
        plan, o = st["plan"], st["old_set"]
        back = plan["to"]["images"]
        try:
            def credentials():
                # R72 (5): before anything is restored, every write-lock credential is marked ended and the running
                # installation is locked; if that can't be saved, the restore doesn't start.
                if not self.d.write_lock_before_restore(plan["from"]["images"]["api"]):
                    raise Stuck("the write-lock credentials could not be marked ended, so nothing is restored (R72 (5))")
            self.step(st, "gb:write_lock", credentials)
            st["audit_note"] = ("every write-lock credential was marked ended and the installation locked before the "
                                "restore (R72 (5)); a new credential is made under a grant")

            def restore_db():
                self.d.platform_step("restore-clean:" + o["parts"]["db"]["name"], back["api"])
                got = self.d.platform_step("db-sums", back["api"])
                # Every table and the schema are the kept set's, except the write lock's own two tables: the restore
                # keeps the lock as it stands now (locked, every credential ended: R72 (5)) and never as it was then.
                bad = sorted(t for t in set(got["tables"]) | set(o["db_sums"]["tables"]) if t not in WRITE_LOCK_TABLES
                             and got["tables"].get(t) != o["db_sums"]["tables"].get(t))
                if bad or got["schema"] != o["db_sums"]["schema"]:
                    raise Stuck("the database put back is not the kept set's (schema %s; tables %s)"
                                % ("same" if got["schema"] == o["db_sums"]["schema"] else "differs", ", ".join(bad) or "none"))
                return {"schema": got["schema"], "tables": len(got["tables"])}
            self.step(st, "gb:restore:db", restore_db)
            for part in self.folders(plan):
                def restore_folder(part=part):
                    self.d.folder_step("folder-restore:" + o["parts"][part]["name"], part, back["api"])
                    t = self.d.folder_step("folder-tree", part, back["api"])
                    if t["tree_sha256"] != o["parts"][part]["tree_sha256"]:
                        raise Stuck("the %s folder put back is not the kept set's" % part)
                    return {"tree_sha256": t["tree_sha256"]}
                self.step(st, "gb:restore:" + part, restore_folder)

            def earlier():
                if not self.d.start("api", back["api"]):
                    raise Stuck("the earlier API image would not start")
                ok, why = self.d.health("api")
                if not ok:
                    raise Stuck("the earlier version did not come back healthy: %s" % why)
                return {"health": why}
            self.step(st, "gb:earlier", earlier)
            for svc in self.check_services(plan):
                if svc == "api":
                    continue
                def app(svc=svc):
                    if not self.d.start(svc, back[svc]):
                        raise Stuck("%s did not start on its earlier image" % svc)
                    ok, why = self.d.health(svc)
                    if not ok:
                        raise Stuck("%s failed its health check: %s" % (svc, why))
                    return {"health": why}
                self.step(st, "gb:check:" + svc, app)

            def images():
                now = self.d.running()
                wrong = ["%s runs %s" % (svc, now.get(svc)) for svc in self.check_services(plan) if now.get(svc) != back[svc]]
                if wrong:
                    raise Stuck("not the earlier state's images: " + "; ".join(wrong))
            self.step(st, "gb:check:images", images)

            def counts():
                now = self.d.platform_step("counts", back["api"])
                if now != o["counts"]:
                    raise Stuck("the counts after the go-back are not the kept set's")
                return {"counts": now}
            self.step(st, "gb:counts", counts)

            def audit():
                code, answer = self.d.audit_verify(back["api"])
                lock = ("every write-lock credential was marked ended and the installation locked before the restore "
                        "(R72 (5)); a new credential is made under a grant")
                if code == 1:
                    # #103 R90 (d): an older database put back fails the whole-chain verification until the restore
                    # record is on record. Said here and in the lasting record; never taken as a pass.
                    st["audit_note"] = lock + ("; audit verification FAIL after the go-back, as #103 R90 (d) expects for "
                                               "an older database: the restore-key holder adds the restore record (oap "
                                               "audit-restore-record) after the restore is approved as a controlled change")
                elif code != 0:
                    st["audit_note"] = lock + "; audit verification INCOMPLETE after the go-back (recorded, not a pass)"
                else:
                    st["audit_note"] = lock + "; audit verification PASS"
                return {"audit": {0: "PASS", 1: "FAIL (#103 R90 (d))"}.get(code, "INCOMPLETE"), "exit": code}
            self.step(st, "gb:audit", audit)
        except Exception as e:  # noqa: BLE001 - Stuck, or any other failure: everything stays closed (R68 (10))
            why = str(e) if isinstance(e, Stuck) else "%s: %s" % (type(e).__name__, e)
            if st.get("stuck") != why:
                st["stuck"] = why
                self.save(st)
                self.note(st, "goback", "stuck", why=why, action="everything stays closed; `stack_update resume` "
                          "finishes the go-back, or `stack_update resume --put-back-newest` puts the newest set back")
                self.d.alert("going back with %s could not finish: %s" % (plan["update_id"], why))
            return 3
        st.pop("stuck", None)
        return 0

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
               "sets": "{stack}_update-sets", "shared": "{stack}_update-shared",
               "write_lock_record": "{stack}_write-lock-record"}

    def __init__(self, stack, volumes=None, run=None, docker="docker", timeout=900, sleep=time.sleep, apps=None,
                 records=None, publishers=None):
        import subprocess
        self.records_dir, self.publishers_file = records, publishers
        if not re.match(r"^[a-z0-9][a-z0-9_-]{0,40}$", stack):
            raise Refused("%r is not a stack name" % stack)
        self.stack, self.docker, self.timeout, self.sleep = stack, docker, timeout, sleep
        self.volumes = {k: v.format(stack=stack) for k, v in self.VOLUMES.items()}
        self.apps = {}
        for short, full in sorted((apps or {}).items()):
            if not PART.match(str(short)) or not re.match(r"^[a-z0-9][a-z0-9_.-]{0,120}$", str(full)) or short in STOP_ORDER + KEPT_UP:
                raise Refused("%r is not an application service the update can name" % short)
            self.apps[short] = full
        for k, v in sorted((volumes or {}).items()):
            # An application's data volume is made by the server's provisioning service, not the stack, and is named
            # oap-app-<app>-data there (oap_host/provisioner.py, the /v1 route; D.4249, found 2026-12-09 preparing 5.7).
            # Exactly that name is taken for an application the plan names, and for nothing else.
            own_app = k in self.apps and str(v) == "oap-app-%s-data" % k
            if not own_app and not re.match(r"^%s_[a-z0-9][a-z0-9_.-]{0,80}$" % re.escape(stack), str(v)):
                raise Refused("volume %s is not one of stack %s's own volumes: %s" % (k, stack, v))
            self.volumes[k] = v
        self._run = run or (lambda argv, **kw: subprocess.run(argv, capture_output=True, text=True, **kw))

    def sh(self, *argv, check=True):
        # D.4859: every engine command has a time limit (`service scale/update --detach=false` waits for the swarm to
        # converge and has none of its own); a command that does not answer is a failed step, said in words.
        try:
            r = self._run([self.docker] + list(argv), timeout=self.timeout)
        except subprocess.TimeoutExpired:
            raise TimedOut("engine", "%s %s did not answer within %d s" % (self.docker, " ".join(argv[:3]), self.timeout))
        if check and r.returncode != 0:
            raise RuntimeError("%s: %s" % (" ".join(argv[:3]), (r.stderr or r.stdout or "").strip()[-300:]))
        return r

    def svc(self, name):
        """The stack's own services by their short names; an application's service by the name its plan gives it
        ("app_services": LimStudio names those services itself, outside the stack)."""
        return self.apps.get(name) or "%s_%s" % (self.stack, name)

    def inspect(self, name):
        return json.loads(self.sh("service", "inspect", self.svc(name)).stdout)[0]

    def sealed_records(self):
        """(the records folder, the publishers allowed to seal them): the Host's own, named with --records and
        --publishers (6.2 review P62-01). Refused when either is not named."""
        if not self.records_dir or not self.publishers_file:
            raise Refused("the update names no sealed records folder and publishers file (--records, --publishers)")
        with open(self.publishers_file, encoding="utf-8") as fh:
            return self.records_dir, {p["key_id"]: p for p in json.load(fh)["publishers"]}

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
        # D.4775 (2026-12-10, 5.7 backup on lablynxone-test): the update tool's own volumes (sets, shared) were made only
        # by room(), which an update calls and a backup or restore does not, so restore_rehearsal.py backup stopped at
        # its first platform step ("volume lablynxone_update-shared not found"). They are made here on first use, as
        # room() makes them, under the stack's label; no other volume is ever made by this driver.
        if role in ("sets", "shared") and self.sh("volume", "inspect", self.volumes[role], check=False).returncode != 0:
            self.sh("volume", "create", "--label", "com.docker.stack.namespace=" + self.stack, self.volumes[role])
        path = self.sh("volume", "inspect", "-f", "{{.Mountpoint}}", self.volumes[role]).stdout.strip()
        if role in ("sets", "shared"):
            # D.4777 (2026-12-10, live): the platform's steps run as TASK_UID (the API's account) and write here; a new
            # local volume belongs to root, so the first step failed with "Permission denied". The update tool's two own
            # volumes belong to that account, readable by it alone; a wrong owner is corrected each time.
            stt = os.stat(path)
            if (stt.st_uid, stt.st_gid) != (TASK_UID, TASK_UID) or stt.st_mode & 0o777 != 0o700:
                self.own(path)
        return path

    def own(self, path):
        os.chown(path, TASK_UID, TASK_UID)
        os.chmod(path, 0o700)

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
        flags = ["--name", name, "--restart-condition", "none", "--detach=true", "--user", "%d:%d" % (TASK_UID, TASK_UID),
                 "--label", "com.lablynx.update-task=1"]
        for s in api.get("Secrets") or []:
            flags += ["--secret", "source=%s,target=%s,uid=10001,gid=10001,mode=0400" % (s["SecretName"], s["File"]["Name"])]
        for c in api.get("Configs") or []:
            flags += ["--config", "source=%s,target=%s,mode=0444" % (c["ConfigName"], c["File"]["Name"])]
        for k in api.get("Env") or []:
            flags += ["--env", k]
        if owner:
            # The Host holds and writes no database address or credential: it only hands the step the owner's secret
            # file, and the platform's own step reaches its own database with it (oap/cli.py, OAP_STEP_OWNER_*).
            flags += ["--secret", "source=%s_db_password,target=lablynxone_db_owner_password,uid=10001,gid=10001,mode=0400" % self.stack,
                      "--env", "OAP_STEP_OWNER_PASSWORD_FILE=/run/secrets/lablynxone_db_owner_password"]
        for n in self.inspect("api")["Spec"]["TaskTemplate"].get("Networks") or []:
            flags += ["--network", n["Target"]]
        flags += ["--mount", "type=volume,source=%s,target=/var/lib/oap" % self.volumes["files"],
                  "--mount", "type=volume,source=%s,target=/var/lib/oap-backups" % self.volumes["sets"],
                  "--mount", "type=volume,source=%s,target=/var/lib/oap-update-shared" % self.volumes["shared"]]
        for m in extra_mounts:
            flags += ["--mount", m]
        # 5.6 offline pass (2026-12-11; the class 5.7 met in the keys task, 972c0f6): the API image's ENTRYPOINT
        # (build/api/entry.sh) runs `oap.cli migrate` before the command. In a rollback the earlier image's migrate
        # meets a database that records the next version's migration and has no file for it ("recorded as applied but
        # its file is missing"), so restore-clean never ran and the update stayed closed. A one-off task never changes
        # the database structure as a side effect: the task's own program is its entry, and only its command runs.
        flags += ["--entrypoint", argv[0]]
        self.sh("service", "create", *flags, image, *argv[1:])
        end = time.monotonic() + self.timeout
        while time.monotonic() < end:
            st = self.sh("service", "ps", name, "--format", "{{.CurrentState}}|{{.Error}}", "--no-trunc").stdout.strip()
            if st.startswith("Complete"):
                self.sh("service", "rm", name, check=False)
                return 0
            if st.startswith(("Failed", "Rejected", "Shutdown")):
                # D.4776 (2026-12-10): keep the failed task's own last lines before it is removed, so the journal says
                # why (a 5.7 backup on lablynxone-test failed with only "read-only-state ended with exit 1").
                try:
                    logs = self.sh("service", "logs", "--no-trunc", "--tail", "40", name, check=False)
                    self.last_task_log = _redact((logs.stdout or "") + (logs.stderr or ""))[-3000:]
                except Exception:  # reading the log must never change how a failed step is handled
                    self.last_task_log = ""
                self.sh("service", "rm", name, check=False)
                m = re.search(r"non-zero exit \((\d+)\)", st)
                return int(m.group(1)) if m else 1
            self.sleep(2)
        last = self.sh("service", "ps", name, "--format", "{{.CurrentState}}|{{.Error}}", "--no-trunc", check=False)
        self.sh("service", "rm", name, check=False)
        raise TimedOut("platform-step", "the one-off task did not finish within %d s (last state: %s)"
                       % (self.timeout, ((last.stdout or "").strip() or "none")[:300]))

    def _step(self, step, image, source=None, mounts=()):
        shared = self.mountpoint("shared")
        for f in os.listdir(shared):
            os.unlink(os.path.join(shared, f))
        argv = ["python", "-m", "oap.cli", "platform-step", step, "--dir", "/var/lib/oap-update-shared",
                "--keep", "/var/lib/oap-backups"] + (["--source", source] if source else [])
        code = self.task(image, argv, mounts, owner=True)
        if code != 0:
            tail = getattr(self, "last_task_log", "") or ""
            raise StepFailed("platform-step", "%s ended with exit %d%s" % (step, code, (": " + tail.strip().splitlines()[-1][:400]) if tail.strip() else ""))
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
        if part not in self.volumes or part in ("db", "routes", "sets", "shared", "write_lock_record"):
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
        # 5.7 r57-b4-2-restore-1 (2026-12-11, rb:earlier): /readyz answers only the API's own loopback (D.3996), so a
        # one-off task on the stack's network asking http://api:8710/readyz always failed, and it asked once, straight
        # after the start. It is asked inside the API's running container, again every few seconds until it answers
        # ready or the time limit passes (D.4859), and a not-ready answer names its checks (states, never a path).
        ask = ("import json,sys,urllib.request as u,urllib.error as e\n"
               "try:\n    r=u.urlopen('http://127.0.0.1:8710/readyz',timeout=10);b=json.load(r)\n"
               "except e.HTTPError as x:\n    b=json.load(x)\n"
               "except Exception as x:\n    print(repr(x)[:200]);sys.exit(1)\n"
               "print(json.dumps(b.get('checks')));sys.exit(0 if b.get('ok') else 1)\n")
        tries, last = max(1, min(self.timeout, 300) // 5), "no answer"     # counted, so an injected sleep ends it too
        for n in range(tries):
            ids = self.sh("ps", "-q", "--filter", "label=com.docker.swarm.service.name=" + self.svc("api"),
                          "--filter", "status=running").stdout.split()
            if ids:
                r = self.sh("exec", ids[0], "python", "-c", ask, check=False)
                if r.returncode == 0:
                    return True, "ready"
                last = ((r.stdout or "") + (r.stderr or "")).strip()[-300:] or "exit %d" % r.returncode
            else:
                last = "no running API container"
            if n + 1 < tries:
                self.sleep(5)
        return False, "readyz answered not ready: %s" % last

    def audit_verify(self, image):
        return self.task(image, ["python", "-m", "oap.cli", "audit-verify"]), ""

    def report(self, row):
        """The lasting record goes into the platform's audit log through the procedure's outbox (Update.send_records),
        run as the platform's own step; nothing else is sent anywhere."""

    def write_lock_before_restore(self, image):
        """R72 (5) under the Swarm driver, where LimStudio's part is this root job's: the platform's own command locks
        the running installation and marks every write-lock credential ended in the protected record, the stack's
        write-lock-record volume, mounted for this one task (the API mounts it read-only)."""
        return self.task(image, ["python", "-m", "oap.cli", "write-lock-before-restore"],
                         ("type=volume,source=%s,target=/etc/oap/write-lock" % self.volumes["write_lock_record"],)) == 0

    def alert(self, text):
        print("ALERT: " + text, file=sys.stderr)


HOST_CONFIG = "/etc/oap-host/host.json"


def host_records(host_config):
    """(records folder, publishers file) that the Host itself names in its host.json (D.4784): records_dir (default
    etc/oap-host/records) and publishers_file, each relative to the root the host.json sits under (<root>/etc/oap-host/)."""
    with open(host_config, encoding="utf-8") as fh:
        conf = json.load(fh)
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(host_config))))
    if not conf.get("publishers_file"):
        raise Refused("the Host's %s names no publishers_file" % host_config)

    def at(v):
        return v if os.path.isabs(v) else os.path.join(root, v)
    return at(conf.get("records_dir") or "etc/oap-host/records"), at(conf["publishers_file"])


def choose_records(records, publishers, host_config=HOST_CONFIG, rehearsal=False):
    """D.4784 (6.2 note on P62-01): the sealed-records check reads the HOST'S OWN records folder and publishers file,
    from its host.json, so a root operator cannot point an update at another folder by an argument. --records and
    --publishers may only repeat the Host's own; any other folder is refused unless --rehearsal says the run is a
    rehearsal (5.6's records folders, D.4762/D.4783), which must then name both."""
    if rehearsal:
        if not records or not publishers:
            raise Refused("a rehearsal names its records folder and publishers file (--records, --publishers)")
        return records, publishers
    try:
        own = host_records(host_config)
    except (OSError, ValueError) as e:
        raise Refused("the Host's own sealed records cannot be read from %s (%s); an update reads only those, and another "
                      "folder is for a rehearsal (--rehearsal)" % (host_config, e))
    if records is None and publishers is None:
        return own
    if (os.path.realpath(records or ""), os.path.realpath(publishers or "")) != tuple(os.path.realpath(p) for p in own):
        raise Refused("an update reads only the Host's own sealed records folder and publishers file (%s, %s, from %s); "
                      "another folder is for a rehearsal (--rehearsal)" % (own[0], own[1], host_config))
    return own


def main(argv=None):
    # D.4859: the first line, before anything can wait, on stderr so a command that prints JSON keeps its stdout clean
    print("%s tool start stack_update %s" % (_now(), " ".join((argv if argv is not None else sys.argv[1:])[-3:])),
          file=sys.stderr, flush=True)
    ap = argparse.ArgumentParser(prog="oap_host.stack_update", description=__doc__.split("\n\n")[0])
    ap.add_argument("--state", required=True)
    ap.add_argument("--driver", choices=("swarm",), default="swarm")
    ap.add_argument("--stack", default="lablynxone")
    ap.add_argument("--records", help="the Host's sealed records folder (6.2 review P62-01; the Host's records_dir)")
    ap.add_argument("--publishers", help="the Host's publishers file, which names who may seal records")
    ap.add_argument("--host-config", default=HOST_CONFIG,
                    help="the Host's host.json, whose records_dir and publishers_file the update reads (D.4784)")
    ap.add_argument("--rehearsal", action="store_true",
                    help="a rehearsal: --records and --publishers name a rehearsal folder, not the Host's own (D.4784)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("plan")
    rs = sub.add_parser("resume")
    rs.add_argument("--put-back-newest", action="store_true",
                    help="a go-back that stopped before its permanent record: put the newest set back instead (R68 (10))")
    sub.add_parser("status")
    sub.add_parser("sets")
    sub.add_parser("send-records")
    gp = sub.add_parser("goback-preview")
    gp.add_argument("--set", required=True)
    gb = sub.add_parser("goback")
    gb.add_argument("--set", required=True)
    gb.add_argument("--approved-by", required=True)
    gb.add_argument("--done-by", required=True)
    gb.add_argument("--confirm", required=True, help="the fingerprint goback-preview printed")
    gb.add_argument("--notice")
    a = ap.parse_args(argv)
    if a.cmd == "status":
        print(json.dumps(Update(None, a.state).status(), indent=1, sort_keys=True))
        return 0
    if a.cmd == "sets":
        print(json.dumps(Update(None, a.state).sets(), indent=1, sort_keys=True))
        return 0
    bare = Update(None, a.state)
    plan = {}
    try:
        if a.cmd == "resume":
            uid = bare.open_update()
            plan = bare.load(uid)["plan"] if uid else {}
        elif a.cmd == "run":
            with open(a.plan) as fh:
                plan = json.load(fh)
        elif a.cmd in ("goback-preview", "goback"):
            plan = bare.old_set(a.set)["plan"]
        p = plan if isinstance(plan, dict) else {}
        records, publishers = (a.records, a.publishers)
        if a.cmd in ("run", "resume"):
            records, publishers = choose_records(a.records, a.publishers, a.host_config, a.rehearsal)
        driver = SwarmDriver(a.stack, volumes=p.get("volumes"), apps=p.get("app_services"), records=records,
                             publishers=publishers)
    except Refused as e:
        print("refused: %s" % e)
        return 2
    u = Update(driver, a.state)
    if a.cmd == "resume":
        return u.resume(put_back_newest=a.put_back_newest)
    if a.cmd == "send-records":
        print(json.dumps(u.send_records(), indent=1, sort_keys=True))
        return 0
    if a.cmd == "goback-preview":
        try:
            print(json.dumps(u.goback_preview(a.set), indent=1, sort_keys=True))
        except Refused as e:
            print("refused: %s" % e)
            return 2
        return 0
    if a.cmd == "goback":
        return u.goback(a.set, a.approved_by, a.done_by, a.confirm, a.notice)
    return u.run(plan)


if __name__ == "__main__":
    sys.exit(main())
