# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The store of refused tries (#103 R108).

WHAT IS KEPT. Every refused try to view, search, download, export or print records, and every refused sign-in, leaves one
group in oap.refused_tries (migration 0032): who tried (a key's number, a signed-in person's number, or the source address
when the credential is unknown: behind the front, the person's address the front forwards, believed from the front only by
oap/proxies.py, D.4232), the route as its template (never the address with a record's number in it), the kind of
refusal, the team named if there is one, the minute, a count and the first and last times. It never holds a secret or a
value that was presented, search words or record contents, and a try at a record that does not exist is kept exactly as a
try at one the person can't open (both are KIND_NOT_OPENABLE).

APART FROM EVERYTHING ELSE. A refused try adds nothing to oap.audit_events (R38, R65 (4)) and nothing to R107's access
entries. Its store has no part in the audit chain, so a flood of refusals can't lengthen it or hold its lock.

BATCHES. A batch is saved in one transaction BEFORE the refusal is sent (the middleware calls record() with the response not
yet sent). Each batch is grouped by who, route, kind and minute. Counts of one group in different batches are added when read
(groups()). The number of NEW groups per minute is capped (Settings.refused_groups_per_minute); a try past the cap goes into
the one overflow group of that minute with its count, so none is lost without being counted. A group already seen that
minute is never refused its place, so a flood from one source can't hide other groups. The numbers start as settings with
documented defaults because R108 sets them after they are measured.

IF A BATCH CAN'T BE SAVED the request is still refused, and an alarm is raised: an error line in the log
(event "refused try not saved"), the counter oap_refused_not_saved_total in /metrics, and the entry kept in memory
(at most KEEP_UNSAVED) so the next successful save carries it. record() never raises.

ADD-ONLY. The platform's account can insert and read; migration 0032's trigger refuses every change and every removal for
it. Only the protected role oap_refused_remover removes rows, through `oap refused-remove` (remove_before), and only older
than the client's chosen time (Settings.refused_hold_days; 0, the default, is no end).
"""
import datetime as dt
import json
import logging
import threading

log = logging.getLogger("oap.refused")

KIND_UNKNOWN_CREDENTIAL = "unknown_credential"    # an unknown or refused key; no session
KIND_SESSION_ENDED = "session_ended"
KIND_CLOSED_ROUTE = "closed_route"                # a route that is closed (R107 (9)) or a credential outside its grant
KIND_NOT_OPENABLE = "not_openable"                # a record that does not exist, or that the person can't open: the same
KIND_NOT_RECORDED = "not_recorded"                # refused because R107 (4) could not record the access
KIND_WRITE_LOCK = "write_lock"                    # refused by the installation write lock (R115)
KIND_READ_ONLY = "read_only"
KIND_SIGNIN = "signin"                            # a refused sign-in (R95 (3), R113 (2))
KIND_WRITE_LOCK_SET = "write_lock_set"            # a refused set of the installation write lock (R115 (5))
KIND_PERMISSION = "permission"                    # any other refusal of a credential
KIND_LOCK_AUDIT_UNSAVED = "lock_audit_unsaved"    # a refused set of an earlier lock whose audit entry can't be saved (R115 (5))
KINDS = (KIND_UNKNOWN_CREDENTIAL, KIND_SESSION_ENDED, KIND_CLOSED_ROUTE, KIND_NOT_OPENABLE, KIND_NOT_RECORDED,
         KIND_WRITE_LOCK, KIND_WRITE_LOCK_SET, KIND_READ_ONLY, KIND_SIGNIN, KIND_PERMISSION, KIND_LOCK_AUDIT_UNSAVED)

KEEP_UNSAVED = 1000
_lock = threading.Lock()
_unsaved = []                  # tries whose batch could not be saved yet
not_saved = 0                  # tries whose batch failed: the alarm's counter
held_alarm = False            # an audit entry is held in the store and not yet entered (R115 (5))
overflowed = 0                 # tries counted in an overflow group


def _minute(t):
    return t.replace(second=0, microsecond=0)


def _save(tx, cap, tries):
    """One batch: the tries grouped, new groups past the cap into the overflow group."""
    global overflowed
    batch = tx.val("SELECT nextval('oap.refused_batch_seq')")
    tx.run("SELECT pg_advisory_xact_lock(hashtext('oap.refused_tries'))")      # one writer at a time counts the cap
    groups = {}
    for t in tries:
        key = (_minute(t["at"]), t["who_kind"], t["who_ref"], t["route"], t["kind"], t["team_id"])
        g = groups.setdefault(key, {"n": 0, "first": t["at"], "last": t["at"]})
        g["n"] += 1
        g["first"] = min(g["first"], t["at"])
        g["last"] = max(g["last"], t["at"])
    spent = {}
    for (minute, who_kind, who_ref, route, kind, team), g in groups.items():
        if minute not in spent:
            spent[minute] = tx.val("SELECT count(*) FROM (SELECT DISTINCT who_kind, who_ref, route, kind, team_id FROM "
                                   "oap.refused_tries WHERE minute = :m AND NOT overflow) x", m=minute)
        seen = tx.val("SELECT 1 FROM oap.refused_tries WHERE minute = :m AND who_kind = :k AND who_ref IS NOT DISTINCT FROM :r "
                      "AND route = :ro AND kind = :ki AND team_id IS NOT DISTINCT FROM :t AND NOT overflow LIMIT 1",
                      m=minute, k=who_kind, r=who_ref, ro=route, ki=kind, t=team)
        if seen or spent[minute] < cap:
            if not seen:
                spent[minute] += 1
            tx.run("INSERT INTO oap.refused_tries (batch_id, minute, who_kind, who_ref, route, kind, team_id, n, first_at, "
                   "last_at) VALUES (:b, :m, :k, :r, :ro, :ki, :t, :n, :f, :l)", b=batch, m=minute, k=who_kind, r=who_ref,
                   ro=route, ki=kind, t=team, n=g["n"], f=g["first"], l=g["last"])
        else:
            overflowed += g["n"]
            tx.run("INSERT INTO oap.refused_tries (batch_id, minute, who_kind, who_ref, route, kind, team_id, n, first_at, "
                   "last_at, overflow) VALUES (:b, :m, 'overflow', NULL, 'overflow', 'overflow', NULL, :n, :f, :l, true)",
                   b=batch, m=minute, n=g["n"], f=g["first"], l=g["last"])


def record(pool, settings, *, who_kind, who_ref, route, kind, team_id=None, now=None):
    """Save one refused try as a batch, before its refusal is sent. Returns True when saved. Never raises: when it can't be
    saved the request is still refused, and the alarm is raised (module docstring)."""
    global not_saved
    now = now or dt.datetime.now(dt.timezone.utc)
    if who_kind not in ("key", "session", "source"):
        raise ValueError("who_kind is key, session or source")
    t = {"at": now, "who_kind": who_kind, "who_ref": None if who_ref is None else str(who_ref)[:200],
         "route": str(route)[:200], "kind": kind, "team_id": team_id}
    with _lock:
        tries = _unsaved + [t]
    try:
        with pool.tx() as tx:
            _save(tx, max(1, int(getattr(settings, "refused_groups_per_minute", 200) or 200)), tries)
    except Exception as exc:  # noqa: BLE001 - the request is refused whether or not its try was saved
        with _lock:
            not_saved += 1
            if len(_unsaved) < KEEP_UNSAVED and t not in _unsaved:
                _unsaved.append(t)
        log.error("refused try not saved", extra={"oap": {"event": "refused try not saved",
                                                           "detail": type(exc).__name__}})
        return False
    with _lock:
        del _unsaved[:len(tries) - 1]
    return True


def hold(tx, payload_json, at=None):
    """Keep one audit entry (its JSON, as audit.payload_of makes it) in this store, in the caller's transaction, until it can be
    entered in the chain (R115 (5)): a change of the write lock that moves the time earlier, or to now, takes effect even when
    its entry can't be saved. The row is the store's own kind (KIND_LOCK_AUDIT_UNSAVED) with the entry as its payload, and
    an alarm shows in the log and /metrics while any entry is still held."""
    global held_alarm
    at = at or dt.datetime.now(dt.timezone.utc)
    batch = tx.val("SELECT nextval('oap.refused_batch_seq')")
    tx.run("INSERT INTO oap.refused_tries (batch_id, minute, who_kind, who_ref, route, kind, n, first_at, last_at, payload) "
           "VALUES (:b, :m, 'source', 'write_lock', 'audit entry held', :k, 1, :a, :a, CAST(:p AS jsonb))",
           b=batch, m=_minute(at), k=KIND_LOCK_AUDIT_UNSAVED, a=at, p=payload_json)
    held_alarm = True
    log.error("audit entry held", extra={"oap": {"event": "audit entry held", "detail": "write lock"}})


def held(tx):
    """The held entries not yet entered in the chain, oldest first: (id, saved_at, payload)."""
    return tx.all("SELECT r.id, r.saved_at, r.payload FROM oap.refused_tries r WHERE r.payload IS NOT NULL AND NOT EXISTS "
                  "(SELECT 1 FROM oap.audit_events a WHERE a.category = 'write_lock.set' AND "
                  "a.detail ->> 'held_refused_id' = r.id::text) ORDER BY r.id")


def enter_held(pool):
    """Enter every held entry in the chain, each in its own transaction naming the store row it came from (so none is entered
    twice and the store row, which can't change, is matched by the entry). Returns how many were entered; an entry that
    can't be entered yet stays held and the alarm stays on."""
    global held_alarm
    entered = 0
    try:
        with pool.tx(readonly=True) as tx:
            rows = held(tx)
    except Exception:  # noqa: BLE001 - nothing can be entered now
        return 0
    for r in rows:
        payload = r["payload"] if isinstance(r["payload"], dict) else json.loads(r["payload"])
        payload["detail"] = dict(payload.get("detail") or {}, held_refused_id=int(r["id"]),
                                 happened_at=r["saved_at"].isoformat())
        try:
            with pool.tx() as tx:
                tx.run("SELECT oap.audit_append(CAST(:p AS jsonb))", p=json.dumps(payload, separators=(",", ":")))
            entered += 1
        except Exception as exc:  # noqa: BLE001
            log.error("held audit entry not entered", extra={"oap": {"event": "held audit entry not entered",
                                                                      "detail": type(exc).__name__}})
    if rows and entered == len(rows):
        held_alarm = False
    return entered


def groups(tx, since=None):
    """The groups with their counts added across batches, newest minute first."""
    return tx.all("SELECT minute, who_kind, who_ref, route, kind, team_id, sum(n)::int AS n, min(first_at) AS first_at, "
                  "max(last_at) AS last_at, overflow FROM oap.refused_tries WHERE (CAST(:s AS timestamptz) IS NULL OR minute >= :s) "
                  "GROUP BY minute, who_kind, who_ref, route, kind, team_id, overflow ORDER BY minute DESC, route", s=since)


def total(tx):
    return int(tx.val("SELECT COALESCE(sum(n), 0) FROM oap.refused_tries") or 0)


def metrics_text(tx):
    return ("# TYPE oap_refused_tries_total counter\noap_refused_tries_total %d\n"
            "# TYPE oap_refused_overflow_total counter\noap_refused_overflow_total %d\n"
            % (total(tx), overflowed))


def alarm_text():
    """The part of /metrics that needs no database, so the alarm shows when the store is the thing that is down."""
    return ("# TYPE oap_refused_not_saved_total counter\noap_refused_not_saved_total %d\n"
            "# TYPE oap_audit_entries_held gauge\noap_audit_entries_held %d\n" % (not_saved, 1 if held_alarm else 0))


def remove_before(con_tx, cutoff):
    """For the protected account's job only: remove rows saved before cutoff. Returns how many rows. Refused by the table's
    trigger for any other account."""
    return con_tx.val("WITH d AS (DELETE FROM oap.refused_tries WHERE saved_at < :c RETURNING 1) SELECT count(*) FROM d",
                      c=cutoff)


def classify(status, message, *, reading_record=False):
    """The kind of a refusal answered with status and message, or None when the answer isn't a refusal of a credential."""
    from .. import errors, writelock
    from ..api import deps
    if status == 401:
        return KIND_SESSION_ENDED if message == deps.SESSION_ENDED else KIND_UNKNOWN_CREDENTIAL
    if status == 404:
        return KIND_NOT_OPENABLE if reading_record else None
    if status == 403 and (message or "").startswith(("The set is refused", "The set needs the newest number")):
        return KIND_WRITE_LOCK_SET
    if status == 423 or message == writelock.LOCKED_MESSAGE:
        return KIND_WRITE_LOCK
    if status == 503 and message == "This can't be shown: the access could not be recorded.":
        return KIND_NOT_RECORDED
    if status == 403:
        if message == deps.CLOSED_UNRECORDED or "access grant that doesn't include" in (message or ""):
            return KIND_CLOSED_ROUTE
        if message == errors.NOT_ALLOWED_MESSAGE:
            return KIND_NOT_OPENABLE
        if message == errors.READ_ONLY_MESSAGE:
            return KIND_READ_ONLY
        return KIND_PERMISSION
    return None


def mark(request, kind=KIND_SIGNIN):
    """A route names the refusal it is about to answer, so the middleware keeps it as that kind whatever its status."""
    request.state.refusal_kind = kind


def after(request, response, pool, settings):
    """Called by the middleware with an answer that has not been sent. If it refuses a credential, or a route marked it a
    refused sign-in, the try is saved first (record). Returns True when it was a refusal."""
    path = request.url.path
    if "/api/" not in path and "/auth/" not in path:
        return False
    message = getattr(request.state, "refusal_message", "") or ""
    kind = getattr(request.state, "refusal_kind", None)
    if kind is None:
        route = request.scope.get("route")
        kind = classify(response.status_code, message,
                        reading_record=request.method == "GET" and route is not None and bool(request.path_params))
    if kind is None:
        return False
    route = request.scope.get("route")
    label = "%s %s" % (request.method, route.path) if route is not None else "(no route)"
    cred = getattr(request.state, "cred", None)
    if cred is not None:
        who_kind, who_ref = cred
    else:
        who_kind, who_ref = "source", request.client.host if request.client else "unknown"
    record(pool, settings, who_kind=who_kind, who_ref=who_ref, route=label, kind=kind,
           team_id=getattr(request.state, "team", None))
    return True
