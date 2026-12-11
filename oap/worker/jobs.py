# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The job queue: rows in oap.jobs, claimed with FOR UPDATE SKIP LOCKED.

The contract other code uses:

    from oap.worker import jobs

    @jobs.register("export")
    def run_export(ctx, job):          # ctx: .pool, .settings, .store, .log; job: the oap.jobs row as a dict
        ...                            # do the work in the handler's own transactions
        return {"rows": 12}            # optional result, kept on the job (payload.result)

    jobs.enqueue(tx, "export", {"export_id": 7}, dedupe_key="export:7")

A job that raises is retried with a growing delay (30 s, 60 s, 120 s ... at most an hour); after
max_attempts (5) it is marked dead, stays in the table and is counted in /metrics. A dedupe_key
keeps a second copy of the same work out while one is queued or running. A job left 'running' by
a worker that died is put back after STALE_MINUTES.
"""
import datetime as dt
import traceback

from .. import errors
from ..audit import writer as audit
from ..db import jsonb

HANDLERS = {}
STALE_MINUTES = 30
BACKOFF_BASE_S = 30
BACKOFF_MAX_S = 3600


def register(kind):
    def deco(fn):
        HANDLERS[kind] = fn
        return fn
    return deco


def enqueue(tx, kind, payload=None, *, dedupe_key=None, run_at=None, priority=5):
    """Queue a job; returns its id. With a dedupe_key already queued or running, returns that
    job's id and queues nothing."""
    jid = tx.val("INSERT INTO oap.jobs (kind, payload, dedupe_key, run_at, priority) "
                 "VALUES (:k, CAST(:p AS jsonb), :d, COALESCE(CAST(:r AS timestamptz), now()), :pr) "
                 "ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL AND state IN ('queued','running') "
                 "DO NOTHING RETURNING id",
                 k=kind, p=jsonb(payload or {}), d=dedupe_key, r=run_at, pr=int(priority))
    if jid is None and dedupe_key is not None:
        jid = tx.val("SELECT id FROM oap.jobs WHERE dedupe_key = :d AND state IN ('queued','running')",
                     d=dedupe_key)
    return jid


def reap(tx):
    """Put back jobs a dead worker left 'running' (their attempt still counts)."""
    return tx.run("UPDATE oap.jobs SET state = 'queued', locked_by = NULL, locked_at = NULL, "
                  "last_error = 'the worker stopped while running it' "
                  "WHERE state = 'running' AND locked_at < now() - make_interval(mins => :m)", m=STALE_MINUTES)


# Kinds of job that nothing here runs any more. A database that once had them may still hold some, so the worker
# never takes them.
SYNC_KINDS = ("sync", "reconcile")


def claim(tx, worker_id, kinds=None):
    """Take the next due job (of `kinds` only, when given; otherwise any but SYNC_KINDS), or None.
    Another worker's claimed row is skipped, never waited on."""
    return tx.one("UPDATE oap.jobs SET state = 'running', locked_by = :w, locked_at = now(), attempts = attempts + 1 "
                  "WHERE id = (SELECT id FROM oap.jobs WHERE state = 'queued' AND run_at <= now() "
                  "AND (CAST(:k AS text[]) IS NULL OR kind = ANY(CAST(:k AS text[]))) "
                  "AND (CAST(:k AS text[]) IS NOT NULL OR kind <> ALL(CAST(:x AS text[]))) "
                  "ORDER BY priority, run_at, id FOR UPDATE SKIP LOCKED LIMIT 1) "
                  "RETURNING id, kind, payload, attempts, max_attempts, dedupe_key, created_at",
                  w=worker_id, k=list(kinds) if kinds else None, x=list(SYNC_KINDS))


def finish(tx, job_id, result=None):
    tx.run("UPDATE oap.jobs SET state = 'done', finished_at = now(), locked_by = NULL, last_error = NULL, "
           "payload = CASE WHEN CAST(:r AS jsonb) IS NULL THEN payload "
           "ELSE payload || jsonb_build_object('result', CAST(:r AS jsonb)) END WHERE id = :id",
           id=job_id, r=jsonb(result) if result is not None else None)


def error_text(exc):
    """What is kept of a failure: the exception type, where it was raised, and its message cut
    short. Handlers never put a secret in an exception message."""
    tb = traceback.extract_tb(exc.__traceback__)
    where = ("%s:%d" % (tb[-1].filename.rsplit("/", 1)[-1], tb[-1].lineno)) if tb else ""
    full = (errors.FULL_MESSAGE + " ") if errors.is_full(exc) else ""     # D.2771: said first, in the product's words
    return (full + "%s at %s: %s" % (type(exc).__name__, where, str(exc)))[:500]


def fail(tx, job, text):
    """A failed attempt: queued again after a delay, or dead after max_attempts."""
    attempts = int(job["attempts"])
    if attempts >= int(job["max_attempts"]):
        tx.run("UPDATE oap.jobs SET state = 'dead', finished_at = now(), locked_by = NULL, last_error = :e "
               "WHERE id = :id", id=job["id"], e=text)
        return "dead"
    delay = min(BACKOFF_MAX_S, BACKOFF_BASE_S * (2 ** (attempts - 1)))
    tx.run("UPDATE oap.jobs SET state = 'queued', locked_by = NULL, locked_at = NULL, last_error = :e, "
           "run_at = now() + make_interval(secs => :s) WHERE id = :id", id=job["id"], e=text, s=float(delay))
    return "queued"


# #103 R115 (3): the jobs that run while the installation write lock is on. The export job creates and updates only the
# export job and its file; the audit's own checks and copies, ending sessions and ending access grants are not covered;
# checking stored files and sending mail already queued change no record. Every other kind waits until the lock ends.
OPEN_UNDER_LOCK = frozenset(("export", "audit-verify", "audit-copy", "sessions-cleanup", "access-grant-ends",
                             "blob-verify", "outbox"))
LOCKED_WAIT_S = 300


def _write_locked(ctx):
    from .. import writelock
    return writelock.is_locked(ctx.pool, ctx.settings)


def run_one(ctx, worker_id, kinds=None):
    """Claim one job and run it. Returns (job id, outcome) or None when nothing is due."""
    with ctx.pool.tx() as tx:
        reap(tx)
        job = claim(tx, worker_id, kinds)
    if job is None:
        return None
    handler = HANDLERS.get(job["kind"])
    if job["kind"] not in OPEN_UNDER_LOCK and _write_locked(ctx):
        # #103 R115 (2): background jobs and the worker are bound by the installation write lock. The job changes
        # nothing and waits; the attempt it was given is handed back.
        with ctx.pool.tx() as tx:
            tx.run("UPDATE oap.jobs SET state = 'queued', locked_by = NULL, locked_at = NULL, "
                   "attempts = GREATEST(attempts - 1, 0), run_at = now() + make_interval(secs => :s) WHERE id = :id",
                   id=job["id"], s=float(LOCKED_WAIT_S))
        return job["id"], "locked"
    try:
        if handler is None:
            raise LookupError("no handler for job kind %r in this worker" % job["kind"])
        result = handler(ctx, job)
    except Exception as exc:  # noqa: BLE001 - recorded on the job, retried or dead
        text = error_text(exc)
        with ctx.pool.tx() as tx:
            outcome = fail(tx, job, text)
        ctx.log.error("job failed", extra={"oap": {"event": "job failed", "detail": {
            "job_id": job["id"], "kind": job["kind"], "outcome": outcome, "error": type(exc).__name__}}})
        return job["id"], outcome
    with ctx.pool.tx() as tx:
        finish(tx, job["id"], result)
    return job["id"], "done"


def counts(tx):
    """{state: n} over every job, for /metrics."""
    rows = tx.all("SELECT state, count(*) AS n FROM oap.jobs GROUP BY state")
    out = {s: 0 for s in ("queued", "running", "done", "failed", "dead")}
    out.update({r["state"]: int(r["n"]) for r in rows})
    return out


STATES = ("queued", "running", "done", "failed", "dead")
SITE_PAGE = 50
SITE_MOST = 500


def site_view(tx, state=None, kind=None, limit=SITE_PAGE):
    """What a site administrator reads of the background work (GET /api/v2/oap/jobs): every job by state, the
    schedules, and the newest jobs. A job's payload is never answered: it can hold what a handler was given."""
    sched = tx.all("SELECT s.name, s.cron, s.job_kind, s.enabled, s.last_run_at, s.next_run_at, s.last_job_id, "
                   "j.state AS last_job_state FROM oap.job_schedules s LEFT JOIN oap.jobs j ON j.id = s.last_job_id "
                   "ORDER BY s.name")
    rows = tx.all("SELECT id, kind, state, priority, attempts, max_attempts, run_at, created_at, finished_at, last_error "
                  "FROM oap.jobs WHERE (CAST(:s AS text) IS NULL OR state = :s) AND (CAST(:k AS text) IS NULL OR kind = :k) "
                  "ORDER BY id DESC LIMIT :n", s=state, k=kind, n=int(limit))
    return {"counts": counts(tx), "schedules": [dict(r) for r in sched], "jobs": [dict(r) for r in rows]}


RETRYABLE = ("failed", "dead")
REASON_MOST = 500


def retry(tx, actor, job_id, reason):
    """Run a failed or dead job again (POST /api/v2/oap/jobs/{id}/retry; decided 2026-11-10: "Yes, site admins,
    audited"). The caller has already been checked to be a site administrator with a key that may write. The job is
    queued now with its attempts counted from nothing, and one audit event job.retry names who, the state it left, and
    why (detail.reason), with the job's kind and its last error. Refused in plain words: no reason, no such job, a job
    that is not failed or dead, or the same work already queued under the job's dedupe key."""
    reason = str(reason or "").strip()
    if not reason:
        raise errors.bad("Say why in reason: a failed or dead job is run again only with a reason, which the audit "
                         "log keeps.")
    if len(reason) > REASON_MOST:
        raise errors.bad("The reason is longer than %d characters." % REASON_MOST)
    job = tx.one("SELECT id, kind, state, attempts, max_attempts, dedupe_key, last_error FROM oap.jobs "
                 "WHERE id = :id FOR UPDATE", id=job_id)
    if job is None:
        raise errors.not_found("No job with that id")
    if job["state"] not in RETRYABLE:
        raise errors.conflict("Job %d is %s, not failed or dead: only a failed or dead job can be run again."
                              % (job["id"], job["state"]))
    if job["dedupe_key"]:
        other = tx.val("SELECT id FROM oap.jobs WHERE dedupe_key = :d AND state IN ('queued','running') AND id <> :id",
                       d=job["dedupe_key"], id=job["id"])
        if other:
            raise errors.conflict("The same work is already queued as job %d, so job %d is not run again."
                                  % (other, job["id"]))
    row = tx.one("UPDATE oap.jobs SET state = 'queued', attempts = 0, run_at = now(), finished_at = NULL, "
                 "locked_by = NULL, locked_at = NULL WHERE id = :id "
                 "RETURNING id, kind, state, priority, attempts, max_attempts, run_at, created_at, finished_at, "
                 "last_error", id=job["id"])
    audit.write(tx, actor, "job.retry", target="state", old=job["state"], new="queued",
                detail={"job_id": job["id"], "kind": job["kind"], "reason": reason,
                        "attempts_before": int(job["attempts"]), "last_error": job["last_error"]})
    return dict(row)


def utcnow():
    return dt.datetime.now(dt.timezone.utc)
