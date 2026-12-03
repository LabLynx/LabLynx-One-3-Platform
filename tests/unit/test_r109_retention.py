# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R109, RETENTION. The product sets no fixed deletion time for client records and does not delete temporary
exports or sent email text by itself. A search of the source finds no job, schedule or setting that does; a planted
job that does is found; run for years later, every scheduled job leaves them; and the guides say retention is the
client's own policy (A114)."""
import os
import re

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OAP = os.path.join(REPO, "oap")

# the stores of temporary exports, sent email text and the notification text a mail is made from
PROTECTED = r"(?:oap\.|occ\.)?(?:exports|email_outbox|notifications)\b"
REMOVES = [re.compile(r"DELETE\s+FROM\s+" + PROTECTED, re.I), re.compile(r"TRUNCATE\s+(?:TABLE\s+)?" + PROTECTED, re.I),
           re.compile(r"DROP\s+TABLE\s+" + PROTECTED, re.I)]
# a column that holds the text, set empty or to NULL by an UPDATE
BLANKS = re.compile(r"UPDATE\s+" + PROTECTED + r"\s+SET\s+(?:body_text|body_html|subject|real_name|sha256)\s*=", re.I)
SETTING = re.compile(r"(retention|purge|keep_days|delete_after|expire_exports|expire_mail|export_ttl|mail_ttl)", re.I)


def _sources(root=OAP):
    for d, _dirs, files in os.walk(root):
        if "migrations" in d.split(os.sep):
            continue
        for f in files:
            if f.endswith(".py"):
                p = os.path.join(d, f)
                yield os.path.relpath(p, REPO), open(p, encoding="utf-8").read()


def removals(text):
    """The lines of a source text that delete or blank an export or sent email text."""
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        if any(r.search(line) for r in REMOVES) or BLANKS.search(line):
            out.append(i)
    return out


def test_only_a_persons_own_delete_of_an_export_removes_one_and_nothing_removes_email_text():
    found = {}
    for path, text in _sources():
        lines = removals(text)
        if lines:
            found[path] = lines
    assert set(found) == {"oap/exports/queue.py"}, found                    # nothing else, and nothing in the worker
    assert len(found["oap/exports/queue.py"]) == 1


def test_that_one_removal_is_a_route_a_person_calls_never_a_job():
    callers = [path for path, text in _sources() if re.search(r"queue\.delete\(|exports_queue\.delete\(|Q\.delete\(", text)
               or re.search(r"\bexport_queue\.delete\(", text)]
    assert callers, "the export delete route is not found"
    assert all(p.startswith("oap/api/") for p in callers), callers
    import oap.exports.queue as q
    from oap.worker import handlers, jobs, schedules
    assert "delete" not in "".join(sorted(k for k in jobs.HANDLERS if "export" in k and "delete" in k))
    for kind in jobs.HANDLERS:
        import inspect
        assert not removals(inspect.getsource(jobs.HANDLERS[kind])), kind
    assert q.delete and handlers and schedules


def test_no_setting_or_schedule_sets_a_deletion_time_for_them():
    from oap import settings as S
    from oap.worker import schedules
    names = [f for f in S.Settings.__dataclass_fields__] + list(S._MAP)
    assert not [n for n in names if SETTING.search(n)], [n for n in names if SETTING.search(n)]
    for name, _cron, kind in schedules.SCHEDULES:
        assert not re.search(r"export|mail|email", name + kind) or kind in ("outbox", "notify-email"), (name, kind)
    # the two that touch mail only send it and mark it sent
    import inspect
    from oap.worker import handlers
    for fn in (handlers.outbox, handlers.notify_email):
        assert not removals(inspect.getsource(fn))


def test_every_scheduled_job_run_years_later_leaves_exports_and_sent_mail(pool, cfg, world):
    from oap.worker import handlers, runner, schedules
    with pool.tx() as tx:
        user = world.users["alice"]
        team = tx.val("SELECT team_id FROM oap.users_teams WHERE user_id = :u LIMIT 1", u=user) if tx.val(
            "SELECT to_regclass('oap.users_teams') IS NOT NULL") else tx.val("SELECT id FROM oap.teams LIMIT 1")
        ex = tx.val("INSERT INTO oap.exports (requester_id, team_id, state, format, real_name, created_at, modified_at) "
                    "VALUES (:u, :t, 3, 'csv', 'old.csv', now() - interval '10 years', now() - interval '10 years') "
                    "RETURNING id", u=user, t=team)
        mail = tx.val("INSERT INTO oap.email_outbox (to_address, subject, body_text, created_at, send_after, sent_at, attempts) "
                      "VALUES ('x@example.org', 'old', 'old text', now() - interval '10 years', now() - interval '10 years', "
                      "now() - interval '10 years', 1) RETURNING id")
    ctx = runner.make_ctx(cfg, pool=pool)
    ran = []
    for _name, _cron, kind in schedules.SCHEDULES:
        try:
            handlers.jobs.HANDLERS[kind](ctx, {"kind": kind, "payload": {}})
            ran.append(kind)
        except Exception:      # noqa: BLE001 - a job that needs something this test has not got proves nothing either way
            pass
    assert {"sessions-cleanup", "files-sweep", "revisions-prune", "blob-verify", "outbox"} <= set(ran), ran
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT real_name FROM oap.exports WHERE id = :i", i=ex) == "old.csv"
        assert tx.val("SELECT body_text FROM oap.email_outbox WHERE id = :i", i=mail) == "old text"


def test_a_planted_job_that_deletes_them_is_found():
    for plant in ('tx.run("DELETE FROM oap.email_outbox WHERE sent_at < now() - interval \'30 days\'")',
                  'tx.run("delete from oap.exports where created_at < :c", c=cut)',
                  'tx.run("TRUNCATE oap.email_outbox")',
                  'tx.run("UPDATE oap.email_outbox SET body_text = \'\' WHERE sent_at IS NOT NULL")'):
        assert removals("def job(ctx, job):\n    " + plant + "\n") == [2], plant
    assert removals('tx.run("UPDATE oap.email_outbox SET sent_at = now() WHERE id = :id")') == []


@pytest.mark.parametrize("guide", ["admin-guide.md", "install-guide.md"])
def test_the_guides_say_retention_is_the_clients_own_policy(guide):
    text = " ".join(open(os.path.join(REPO, "docs", guide), encoding="utf-8").read().split())
    assert "no fixed deletion time" in text.lower() or "deletes no client records on a timer" in text.lower()
    assert "your own policy" in text
    assert "temporary exports" in text and "sent email" in text
