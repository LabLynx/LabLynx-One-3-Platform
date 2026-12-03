# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The installation write lock (#103 R115).

LabLynx OAP keeps ONE general value, 'writes allowed until', a time (oap.write_lock, migration 0028). With no value, or
once that time has passed, the installation is LOCKED: every route that makes a change and that R115 (3) and (3a) don't
name answers 403 'This installation is locked against changes.' and changes nothing, whoever calls it (R115 (1), (2)).
LabLynx OAP has NO LICENSE LOGIC: it holds no license, contract or license answer, and it only compares this one time
with the clock. So a new installation starts locked, and an installation locks itself on time even if Core is stopped.

WHO SETS IT (R115 (4)). Only Core's write-lock credential, through GET and PUT /api/v2/oap/installation-write-lock. GET
also gives a one-use number; every set carries the newest one, and an accepted set uses it up. A set with an issue time,
or one that makes the time later, arrives within 25 seconds of its number, as the counter below measures. The check and
the saved change are one step (the row is locked FOR UPDATE).

THE CREDENTIAL (R93 (11)). Made only by `oap setup-write-lock-credential`. Only a salted SHA-256 is kept in the database.
The PROTECTED CREDENTIAL RECORD (#111 R72) is a file outside the database and its backups, named by the setting
write_lock_record_file: {"current": N | null, "ended": [N, ...]}. No restore changes it. LabLynx OAP refuses a credential
the record doesn't show as the current one, and clears the value when the record is missing, unreadable or names a
different current credential from the database.

THE CLOCK RULE (R115 (6)). The latest time seen is kept in the database and moved only forward (except by an accepted
issue time). While the server stays on it moves forward by a counter a clock change can't affect and that counts a
suspended server (CLOCK_BOOTTIME), saved at least every 30 seconds with which server start it belongs to (the kernel's
boot id). The lock compares the write time with the later of the clock and the latest time seen. After a server restart
with the clock more than a minute behind the latest time seen, the installation is locked, keeping the write time, until
the clock catches up or Core sets the time again. If a minute passes with no save that works, it is locked until one
does.

WHAT THIS CAN'T DO (R115 (10)): stop someone who controls the server or the database.
"""
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import secrets
import time

from . import errors, timefmt
from .audit import refused as refused_store
from .audit import writer as audit

log = logging.getLogger("oap.writelock")


LOCKED_MESSAGE = "This installation is locked against changes."
SET_WINDOW = 25.0               # seconds from giving a number to a set that needs it (#10 R101)
SAVE_EVERY = 30.0               # the counter is saved at least this often
NO_SAVE_LOCKS_AFTER = 60.0      # a minute with no save that works locks until one does
RESTART_SLACK = dt.timedelta(minutes=1)
NOTE_MOST = 200
TOKEN_PREFIX = "oapwl_"
SYSTEM = audit.Actor(kind="system")

ROW = ("SELECT writes_until, latest_seen, last_issue_at, count_boot, count_mono, waiting, nonce_hash, nonce_boot, "
       "nonce_mono, credential_id, read_only_wanted, ended_noted_for, note FROM oap.write_lock WHERE id = 1")


class Clock:
    """The wall clock, the counter (CLOCK_BOOTTIME: a clock change can't affect it, and it counts a suspended server) and
    which server start it belongs to. A test replaces it."""

    def wall(self):
        return dt.datetime.now(dt.timezone.utc)

    def mono(self):
        return time.clock_gettime(time.CLOCK_BOOTTIME)

    def boot(self):
        try:
            with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as fh:
                return fh.read().strip()
        except OSError:
            return None             # can't count: every reading is treated as a server restart


CLOCK = Clock()


# ------------------------------------------------------------------------------------------- the protected record
def read_record(path):
    """The protected credential record, or None when it is missing or unreadable."""
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(rec, dict) or not isinstance(rec.get("ended", []), list):
        return None
    cur = rec.get("current")
    if cur is not None and (not isinstance(cur, int) or isinstance(cur, bool)):
        return None
    return {"current": cur, "ended": [x for x in rec.get("ended", []) if isinstance(x, int)]}


def write_record(path, current, ended):
    """Replace the protected record whole (a temporary file renamed over it), readable by its owner and group only."""
    if not path:
        raise errors.OAPError(503, "No protected credential record is set up (write_lock_record_file).")
    tmp = "%s.%d.tmp" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"current": current, "ended": sorted(set(ended))}, fh)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


class FirstCredentialIncomplete(RuntimeError):
    """LabLynx OAP's first start is refused until the write-lock credential is complete (#111 R72 (1))."""


def first_credential_check(pool, settings):
    """#111 R72 (1) (5): on a new installation, the first start is refused until the setup command has made the first
    credential and saved its audit entry, and the protected record and the database both show it as the current one. This
    is for a new installation only: once the record lists an ended credential (a manual restore marks them, a replacement
    ends one), the installation starts, locked, and (R72 (2)) refuses what is missing. Raises FirstCredentialIncomplete;
    reads only."""
    rec = read_record(getattr(settings, "write_lock_record_file", ""))
    if rec is not None and rec["ended"]:
        return None
    problem = None
    try:
        with pool.tx(readonly=True) as tx:
            cur = tx.val("SELECT credential_id FROM oap.write_lock WHERE id = 1")
            live = tx.val("SELECT id FROM oap.write_lock_credentials WHERE ended_at IS NULL ORDER BY id DESC LIMIT 1")
            entry = tx.val("SELECT 1 FROM oap.audit_events WHERE category = 'write_lock.credential' AND new_value = :n "
                           "LIMIT 1", n=str(live)) if live is not None else None
    except Exception:  # noqa: BLE001 - an unready database is the health answer's to name, not a reason to refuse here
        return None
    if rec is None or rec["current"] is None:
        problem = "the protected credential record names no current credential"
    elif live is None or live != rec["current"] or cur != live:
        problem = "the record and the database don't both show one current credential"
    elif entry is None:
        problem = "the first credential's audit entry isn't saved"
    if problem:
        raise FirstCredentialIncomplete("The first write-lock credential isn't complete (%s), so LabLynx OAP doesn't start. "
                                        "Run `oap setup-write-lock-credential` first (#111 R72 (1))." % problem)
    return None


def end_every_credential(path):
    """Before a manual restore changes anything (R115 (6), #111 R72): every credential made until now is marked ended in
    the protected record, so after the restore each is refused, even one the restored database still accepts."""
    rec = read_record(path) or {"current": None, "ended": []}
    ended = list(rec["ended"]) + ([rec["current"]] if rec["current"] is not None else [])
    write_record(path, None, ended)
    return ended


def lock_before_restore(pool):
    """The first thing a manual restore's procedure does (R115 (6)): apply the write lock to the running installation
    itself, before anything is restored. The value is cleared at once and any one-use number with it, and the act is
    audited (an installation that already had no value has nothing to clear). From then on no write is accepted, whoever
    asks, until Core sets a new time with a credential made under a grant. Nothing here ever opens the lock."""
    with pool.tx() as tx:
        row = tx.one(ROW + " FOR UPDATE")
        if row is not None:
            _clear(tx, row, "the installation was locked before a manual restore")


# ------------------------------------------------------------------------------------------------- the decision
def _iso(v):
    return v.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z") if v is not None else None


def _counted(row, clock):
    """(the latest time seen, counted forward when this server start can count it; whether it could)."""
    seen = row["latest_seen"]
    boot = clock.boot()
    if seen is None or boot is None or row["count_boot"] != boot or row["count_mono"] is None:
        return seen, False
    elapsed = clock.mono() - row["count_mono"]
    if elapsed < 0:
        return seen, False
    return seen + dt.timedelta(seconds=elapsed), True


def evaluate(row, clock=None, record=None, check_record=True):
    """What the lock says now: {locked, why, writes_until, now}. `why` is one of: open, no time, ended, waiting (a server
    restart with the clock behind), no save, unreadable, record. An unknown value never means unlocked."""
    clock = clock or CLOCK
    if row is None:
        return {"locked": True, "why": "unreadable", "writes_until": None, "now": None}
    wall = clock.wall()
    counted, counting = _counted(row, clock)
    now = max(wall, counted) if counted is not None else wall
    out = {"writes_until": row["writes_until"], "now": now, "counting": counting}
    if check_record and row["credential_id"] is not None and (record is None or record["current"] != row["credential_id"]):
        return dict(out, locked=True, why="record")
    if row["writes_until"] is None:
        return dict(out, locked=True, why="no time")
    waiting = bool(row["waiting"])
    if not counting and row["latest_seen"] is not None and wall < row["latest_seen"] - RESTART_SLACK:
        waiting = True
    if waiting and (counted is None or wall >= counted - RESTART_SLACK):
        waiting = False
    if waiting:
        return dict(out, locked=True, why="waiting")
    if counting and clock.mono() - row["count_mono"] > NO_SAVE_LOCKS_AFTER:
        return dict(out, locked=True, why="no save")      # cleared by the save the caller tries first (tick)
    if now >= row["writes_until"]:
        return dict(out, locked=True, why="ended")
    return dict(out, locked=False, why="open")


def tick(tx, clock=None, force=False):
    """Save the latest time seen, the counter's value and which server start they belong to, when it is due (30 s) or
    the server start changed. Returns the row as it now stands."""
    clock = clock or CLOCK
    row = tx.one(ROW + " FOR UPDATE")
    if row is None:
        return None
    boot = clock.boot()
    counted, counting = _counted(row, clock)
    due = force or not counting or clock.mono() - row["count_mono"] >= SAVE_EVERY
    if not due:
        return row
    wall = clock.wall()
    waiting = bool(row["waiting"])
    if not counting and row["latest_seen"] is not None and wall < row["latest_seen"] - RESTART_SLACK:
        if not waiting:
            audit.write(tx, SYSTEM, "write_lock.waiting", target="write_lock",
                        detail={"why": "after a server restart the clock is more than a minute behind the latest "
                                       "time seen", "latest_seen": _iso(row["latest_seen"]), "clock": _iso(wall)})
        waiting = True
    if waiting and counted is not None and wall >= counted - RESTART_SLACK:
        waiting = False
        audit.write(tx, SYSTEM, "write_lock.caught_up", target="write_lock",
                    detail={"latest_seen": _iso(counted), "clock": _iso(wall)})
    # While waiting, the clock is behind: only the counted time moves the latest time seen.
    seen = counted if waiting else max(x for x in (wall, counted) if x is not None)
    if row["latest_seen"] is not None and seen < row["latest_seen"]:
        seen = row["latest_seen"]
    tx.run("UPDATE oap.write_lock SET latest_seen = :s, count_boot = :b, count_mono = :m, waiting = :w WHERE id = 1",
           s=seen, b=boot, m=clock.mono() if boot is not None else None, w=waiting)
    return tx.one(ROW)


def _note_end(tx, row, ev):
    """When the time passes, one audit entry records that the window ended, saved when the first write is refused
    after it (R115 (5))."""
    if ev["why"] == "ended" and row["ended_noted_for"] != row["writes_until"]:
        tx.run("UPDATE oap.write_lock SET ended_noted_for = writes_until WHERE id = 1")
        audit.write(tx, SYSTEM, "write_lock.ended", target="write_lock", old=_iso(row["writes_until"]),
                    detail={"writes_until": _iso(row["writes_until"])})


def _clear(tx, row, why):
    """Clear the value: never sets a time, always locks, and each clear is audited (R115 (6))."""
    if row["writes_until"] is None and row["nonce_hash"] is None:
        return
    tx.run("UPDATE oap.write_lock SET writes_until = NULL, nonce_hash = NULL WHERE id = 1")
    audit.write(tx, SYSTEM, "write_lock.cleared", target="write_lock", old=_iso(row["writes_until"]),
                detail={"why": why})


def _mismatch(row, record):
    return row is not None and row["credential_id"] is not None and \
        (record is None or record["current"] != row["credential_id"])


def state(pool, settings, clock=None, save=True):
    """(row, decision): the lock as it stands now, after the counter's save when one is due. Clears the value when the
    protected record doesn't match the database. A failed save leaves the last good one and is not raised."""
    clock = clock or CLOCK
    record = read_record(getattr(settings, "write_lock_record_file", ""))
    try:
        with pool.tx(readonly=True) as tx:
            row = tx.one(ROW)
    except Exception:  # noqa: BLE001 - saved data that can't be read: locked
        row = None
    if save and row is not None:
        _seen, counting = _counted(row, clock)
        due = not counting or clock.mono() - row["count_mono"] >= SAVE_EVERY or \
            (_mismatch(row, record) and (row["writes_until"] is not None or row["nonce_hash"] is not None))
        if due:
            try:
                with pool.tx() as tx:
                    row2 = tick(tx, clock)
                    if _mismatch(row2, record):
                        _clear(tx, row2, "the protected credential record is missing, unreadable or names another "
                                         "credential")
                        row2 = tx.one(ROW)
                row = row2
            except Exception:  # noqa: BLE001 - a failed save never damages the last good one
                pass
        if refused_store.held_alarm:
            refused_store.enter_held(pool)          # R115 (5): held entries go into the chain as soon as they can
    return row, evaluate(row, clock, record)


NOTICE_HOURS = 48
NOTICE_KEY = "write_lock_notice_%d"          # site_config: the lock time a site administrator has had their one notice for


def administrator_notice(pool, settings, user_id, clock=None):
    """R115 (7): each site administrator gets ONE notice for each lock time, at their next sign-in in its last 48 hours (and
    while it is on), with an audit entry. A renewal that sets a later time is a new time with its own notice. The notice is
    a display of the time: no license fact, no application. Returns the notice, or None when there is none to give now.
    The check and the mark are one statement, so two requests at once give it once."""
    clock = clock or CLOCK
    row, ev = state(pool, settings, clock, save=False)
    if row is None or row["writes_until"] is None:
        return None
    until = row["writes_until"]
    if clock.wall() < until - dt.timedelta(hours=NOTICE_HOURS):
        return None
    name, stamp = NOTICE_KEY % user_id, _iso(until)
    with pool.tx() as tx:
        made = tx.val("INSERT INTO oap.site_config (name, value) VALUES (:n, :v) ON CONFLICT (name) DO UPDATE SET "
                      "value = EXCLUDED.value, updated_at = now() WHERE oap.site_config.value IS DISTINCT FROM "
                      "EXCLUDED.value RETURNING 1", n=name, v=stamp)
        if not made:
            return None
        audit.write(tx, SYSTEM, "write_lock.notice", target="write_lock", new=stamp,
                    detail={"userid": user_id, "locked": bool(ev["locked"])})
    from .people import standing
    when = "%s (%s)" % (timefmt.out(until), standing.zone_label())
    text = ("Changes to records ended on %s. Records can still be viewed and exported." % when if ev["locked"] else
            "Changes to records will end on %s, and the time has not been renewed. After that, records can still be "
            "viewed and exported, but not changed." % when)
    return {"id": "write-lock:" + stamp, "kind": "write_lock", "writes_until": stamp, "locked": bool(ev["locked"]),
            "message": text}


def is_locked(pool, settings, clock=None):
    return state(pool, settings, clock)[1]["locked"]


def refuse(pool, row, ev, what, actor=None):
    """Raise 403 for a request the lock refuses. Each refusal is a refused try, and the first after the time passed
    records that the window ended."""
    try:
        with pool.tx() as tx:
            if row is not None:
                _note_end(tx, row, ev)
            audit.write(tx, actor or SYSTEM, "write_lock.refused", target="write_lock",
                        detail={"route": what, "why": ev["why"]})
    except Exception:  # noqa: BLE001 - the refusal stands whether or not its entry was saved
        pass
    raise errors.forbidden(LOCKED_MESSAGE)


def refuse_if_locked(pool, settings, what, actor=None, clock=None):
    """Raise 403 when the lock is on."""
    row, ev = state(pool, settings, clock)
    if ev["locked"]:
        refuse(pool, row, ev, what, actor)


def health(pool, settings, clock=None):
    """The lock's part of X-25 (R115 (7)): whether it is on, and the time writes end or ended, that no time is set, or
    that it can't be read. Nothing else: no credential, note, issue time or license fact."""
    row, ev = state(pool, settings, clock, save=False)
    if row is None:
        return {"locked": True, "writes_until": None, "time": "unreadable"}
    if row["writes_until"] is None:
        return {"locked": True, "writes_until": None, "time": "not set"}
    return {"locked": bool(ev["locked"]), "writes_until": _iso(row["writes_until"]),
            "time": "ended" if ev["locked"] and ev["why"] == "ended" else ("ends" if not ev["locked"] else "set")}


# --------------------------------------------------------------------------------------------- the credential
def _hash(salt, secret):
    return hashlib.sha256(salt + secret.encode("ascii", "replace")).digest()


def parse_token(text):
    """(credential number, secret) from 'oapwl_<n>_<secret>', or None."""
    if not isinstance(text, str) or not text.startswith(TOKEN_PREFIX):
        return None
    rest = text[len(TOKEN_PREFIX):]
    num, _, secret = rest.partition("_")
    if not num.isdigit() or len(num) > 9 or not secret or len(secret) > 200:
        return None
    return int(num), secret


def credential_of(request):
    """The write-lock credential a request presents ('Authorization: Bearer oapwl_...'), parsed, or None."""
    h = request.headers.get("authorization") or ""
    if not h.lower().startswith("bearer "):
        return None
    return parse_token(h[7:].strip())


def check_credential(tx, settings, parsed):
    """The credential's number when it is the current one in BOTH the database and the protected record; else None."""
    if parsed is None:
        return None
    num, secret = parsed
    row = tx.one("SELECT salt, token_hash, ended_at FROM oap.write_lock_credentials WHERE id = :i", i=num)
    if row is None or row["ended_at"] is not None:
        return None
    if not hmac.compare_digest(bytes(row["token_hash"]), _hash(bytes(row["salt"]), secret)):
        return None
    rec = read_record(getattr(settings, "write_lock_record_file", ""))
    if rec is None or rec["current"] != num or num in rec["ended"]:
        return None
    cur = tx.val("SELECT credential_id FROM oap.write_lock WHERE id = 1")
    return num if cur == num else None


def make_credential(tx, settings, actor, why, detail):
    """Make a new credential, end every earlier one at once and clear the value, in this transaction, and write the
    protected record naming it before the transaction commits (R93 (11)). Returns (number, token); the token is for the
    protected place alone."""
    path = getattr(settings, "write_lock_record_file", "")
    if not path:
        raise errors.OAPError(503, "No protected credential record is set up (write_lock_record_file).")
    salt, secret = secrets.token_bytes(16), secrets.token_urlsafe(32)
    ended = [r["id"] for r in tx.all("SELECT id FROM oap.write_lock_credentials WHERE ended_at IS NULL")]
    tx.run("UPDATE oap.write_lock_credentials SET ended_at = clock_timestamp(), ended_why = :w WHERE ended_at IS NULL",
           w="replaced: " + why)
    num = tx.val("INSERT INTO oap.write_lock_credentials (salt, token_hash) VALUES (:s, :h) RETURNING id",
                 s=salt, h=_hash(salt, secret))
    row = tx.one(ROW + " FOR UPDATE")
    tx.run("UPDATE oap.write_lock SET credential_id = :c, writes_until = NULL, nonce_hash = NULL WHERE id = 1", c=num)
    audit.write(tx, actor, "write_lock.credential", target="write_lock", new=str(num),
                old=_iso(row["writes_until"]) if row else None,
                detail=dict(detail, credential=num, ended=ended, why=why, cleared=True))
    rec = read_record(path) or {"current": None, "ended": []}
    old = rec["ended"] + ([rec["current"]] if rec["current"] is not None else []) + ended
    write_record(path, num, old)
    return num, "%s%d_%s" % (TOKEN_PREFIX, num, secret)


# ------------------------------------------------------------------------------------------ GET and PUT (R115 (4))
def _refused_set(pool, num, why):
    with pool.tx() as tx:
        audit.write(tx, SYSTEM, "write_lock.set_refused", target="write_lock",
                    detail={"credential": num, "why": why})


def read_for_core(pool, settings, num, clock=None):
    """GET: the time and a new one-use number (which ends the one before it). No number is given that can't be saved."""
    clock = clock or CLOCK
    refused_store.enter_held(pool)
    nonce = secrets.token_urlsafe(24)
    with pool.tx() as tx:
        row = tick(tx, clock, force=False)
        tx.run("UPDATE oap.write_lock SET nonce_hash = :h, nonce_boot = :b, nonce_mono = :m WHERE id = 1",
               h=hashlib.sha256(nonce.encode()).digest(), b=clock.boot(), m=clock.mono())
    ev = evaluate(row, clock, read_record(getattr(settings, "write_lock_record_file", "")))
    return {"writes_until": _iso(row["writes_until"]) if row else None, "locked": bool(ev["locked"]), "number": nonce}


def _instant(v, name):
    if not isinstance(v, str):
        raise errors.bad("Incorrect value for %s: an ISO 8601 time with its zone" % name)
    try:
        t = dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise errors.bad("Incorrect value for %s: an ISO 8601 time with its zone" % name)
    if t.tzinfo is None:
        raise errors.bad("Incorrect value for %s: an ISO 8601 time with its zone" % name)
    return t


def _apply_set(pool, clock, num, number, body, issued, note, hold):
    """One try at the set, in one transaction. hold=False saves the audit entry with the change, so a failure to save it rolls
    the change back. hold=True is the second try after that failed: a change that moves the time earlier, or to now, takes
    effect and its entry is kept in R108's store until it can be entered (R115 (5)); a change that moves it later makes
    nothing and is reported as one. Returns (refused, read_only_wanted, moved_later)."""
    refused = None
    later = False
    wanted = False
    with pool.tx() as tx:
        row = tick(tx, clock, force=True)
        if row is None:
            raise errors.OAPError(503, "The write lock's saved data can't be read.")
        now = clock.wall()
        until = now if body.get("writes_until") == "now" else _instant(body.get("writes_until"), "writes_until")
        given = row["nonce_hash"]
        if given is None or not hmac.compare_digest(bytes(given), hashlib.sha256(number.encode()).digest()):
            refused = "a missing, old or used number"
        else:
            tx.run("UPDATE oap.write_lock SET nonce_hash = NULL WHERE id = 1")      # used up, accepted or not
            boot = clock.boot()
            countable = boot is not None and row["nonce_boot"] == boot and row["nonce_mono"] is not None \
                and clock.mono() >= row["nonce_mono"]
            within = countable and clock.mono() - row["nonce_mono"] <= SET_WINDOW
            later = row["writes_until"] is None or until > row["writes_until"]
            if until <= now:
                later = False
            if issued is not None and not within:
                refused = "an issue time more than 25 seconds after its number, or a time that can't be counted"
            elif issued is None and later and not within:
                refused = "a later time more than 25 seconds after its number, or a time that can't be counted"
            elif issued is not None and row["last_issue_at"] is not None and issued < row["last_issue_at"]:
                refused = "an issue time earlier than the last one accepted"
        if refused is None and hold and later:
            raise _Rollback()
        if refused is None:
            sets = {"u": until, "n": note, "c": num}
            sql = "UPDATE oap.write_lock SET writes_until = :u, note = :n, waiting = false, credential_id = :c"
            if issued is not None:
                sql += ", latest_seen = :i, last_issue_at = :i, count_boot = :b, count_mono = :m"
                sets.update(i=issued, b=clock.boot(), m=clock.mono())
            tx.run(sql + " WHERE id = 1", **sets)
            kw = dict(target="write_lock", old=_iso(row["writes_until"]), new=_iso(until),
                      detail={"credential": num, "note": note, "issue_time_sent": issued is not None})
            if hold:
                refused_store.hold(tx, audit.payload_of(audit.Actor(kind="system"), "write_lock.set", **kw),
                                   at=clock.wall())
            else:
                audit.write(tx, audit.Actor(kind="system"), "write_lock.set", **kw)
            wanted = bool(row["read_only_wanted"])
    return refused, wanted, later


class _Rollback(Exception):
    pass



def set_by_core(pool, settings, num, body, clock=None):
    """PUT: set the time (R115 (4), (5), (6)). Body {writes_until (a time, or "now"), issued_at?, note?, number}. The check
    and the saved change are one step under the row's lock. Returns the new state."""
    clock = clock or CLOCK
    if not isinstance(body, dict) or set(body) - {"writes_until", "issued_at", "note", "number"}:
        raise errors.bad("Send writes_until, number and, when there is one, issued_at and note, and nothing else")
    number = body.get("number")
    if not isinstance(number, str) or not number:
        _refused_set(pool, num, "no number")
        raise errors.forbidden("The set needs the newest number from GET.")
    note = body.get("note")
    if note is not None and (not isinstance(note, str) or len(note) > NOTE_MOST):
        raise errors.bad("Incorrect value for note: at most %d characters" % NOTE_MOST)
    issued = _instant(body["issued_at"], "issued_at") if body.get("issued_at") is not None else None
    try:
        refused, wanted, later_set = _apply_set(pool, clock, num, number, body, issued=issued, note=note,
                                                hold=False)
    except errors.OAPError:
        raise
    except Exception as exc:  # noqa: BLE001 - the audit entry could not be saved, so the whole step rolled back (R115 (5))
        log.error("write lock audit entry not saved", extra={"oap": {"event": "write lock audit entry not saved",
                                                                      "detail": type(exc).__name__}})
        try:
            refused, wanted, later_set = _apply_set(pool, clock, num, number, body, issued=issued, note=note, hold=True)
        except _Rollback:
            refused_store.record(pool, settings, who_kind="key", who_ref=num,
                                 route="PUT /api/v2/oap/installation-write-lock", kind=refused_store.KIND_WRITE_LOCK_SET)
            raise errors.OAPError(503, "The set is refused: its audit entry can't be saved. Try again.")
    if refused is not None:
        _refused_set(pool, num, refused)
        raise errors.forbidden("The set is refused: %s. Get a new number and try again." % refused)
    if wanted:
        apply_wanted_read_only(pool, settings, clock)
    refused_store.enter_held(pool)
    with pool.tx(readonly=True) as tx:
        row = tx.one(ROW)
    ev = evaluate(row, clock, read_record(getattr(settings, "write_lock_record_file", "")))
    return {"writes_until": _iso(row["writes_until"]), "locked": bool(ev["locked"])}


# ------------------------------------------------------------------------------------------------ with R44 (8)
def want_read_only(pool, actor):
    """Turning read_only on was refused only because the lock is on: keep the request (R115 (8))."""
    with pool.tx() as tx:
        tx.run("UPDATE oap.write_lock SET read_only_wanted = true WHERE id = 1")
        audit.write(tx, actor, "write_lock.read_only_kept", target="write_lock",
                    detail={"what": "read_only is turned on the moment the lock ends, before any save"})


def apply_wanted_read_only(pool, settings, clock=None):
    """If a request to turn read_only on is kept and the lock has ended, turn read_only on now, before any save."""
    with pool.tx() as tx:
        if not tx.val("SELECT read_only_wanted FROM oap.write_lock WHERE id = 1"):
            return False
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('read_only', '1') "
               "ON CONFLICT (name) DO UPDATE SET value = '1', updated_at = now()")
        tx.run("UPDATE oap.write_lock SET read_only_wanted = false WHERE id = 1")
        audit.write(tx, SYSTEM, "write_lock.read_only_on", target="write_lock",
                    detail={"why": "the kept request to turn read_only on, now that the lock has ended"})
    return True
