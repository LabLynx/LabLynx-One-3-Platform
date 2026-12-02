# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The outside copy of audit checkpoints (#103 R72, R86 to R89), against the in-process storage stand-in.

Each test gets its own scratch database, so the checkpoints one test makes or tampers with are not another's."""
import base64
import datetime as dt
import hashlib
import json
import logging
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from audit_copy_stand_in import Storage, place as stand_in_place  # noqa: E402
from oap import cli, db, settings as settings_mod  # noqa: E402
from oap.audit import compare, copier, outside as O, verify as V  # noqa: E402
from oap.auth import apikeys  # noqa: E402
from oap.db import scratch  # noqa: E402
from oap.worker import handlers, jobs, runner, schedules  # noqa: E402

_N = iter(range(1, 10 ** 6))


class Fresh:
    def __init__(self, base_params, tmp_path):
        self.name = None
        self._cm = scratch.scratch(base_params, suffix="oc%d_%d" % (os.getpid(), next(_N)))
        self.name = self._cm.__enter__()
        self.cfg = settings_mod.Settings(database_url="postgresql:///%s" % self.name,
                                         api_key_pepper_file=str(tmp_path / "pepper"), files_root=str(tmp_path / "files"),
                                         base_url="http://testserver", pool_size=2, rate_burst=0)
        self.pool = db.Pool(self.cfg.db_params(), size=2)
        self.storage = Storage()
        self.place = stand_in_place(self.storage)

    def events(self, n):
        with self.pool.tx() as tx:
            for i in range(n):
                tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))", p=db.jsonb({
                    "actor_kind": "system", "category": "test.event", "target": "t", "new_value": str(i)}))

    def checkpoint(self, token=None):
        with self.pool.tx(readonly=True) as tx:
            res = V.verify(tx)
        with self.pool.tx() as tx:
            return V.checkpoint(tx, res, tsa_token=token)

    def owner(self, sql, **kw):
        """The database owner, past the append-only triggers."""
        with self.pool.tx() as tx:
            tx.run("ALTER TABLE oap.audit_checkpoints DISABLE TRIGGER USER")
            tx.run(sql, **kw)
            tx.run("ALTER TABLE oap.audit_checkpoints ENABLE TRIGGER USER")

    def close(self):
        self.pool.close()
        self._cm.__exit__(None, None, None)


@pytest.fixture
def fresh(base_params, tmp_path):
    f = Fresh(base_params, tmp_path)
    try:
        yield f
    finally:
        f.close()


def _base(f):
    return "%s/" % f.place.identity


# ----------------------------------------------------------------------------------------- R86: the object
ROW = {"id": 7, "upto_id": 1234, "upto_hash": bytes(range(32)), "verified_ok": True, "tsa_token": b"\x30\x03\x02\x01\x00"}


def test_a_copy_is_the_same_bytes_every_time_and_holds_only_the_row_and_the_identity():
    a = O.copy_bytes("abcdefghijklmnop", ROW)
    assert a == O.copy_bytes("abcdefghijklmnop", dict(ROW))
    assert json.loads(a) == {"format": 1, "copy_identity": "abcdefghijklmnop", "checkpoint_id": 7, "upto_id": 1234,
                             "hash": bytes(range(32)).hex(), "passed": True,
                             "tsa_token": base64.b64encode(ROW["tsa_token"]).decode()}
    failed = O.copy_bytes("abcdefghijklmnop", dict(ROW, upto_id=-55, verified_ok=False, tsa_token=None))
    assert json.loads(failed)["upto_id"] == -55 and json.loads(failed)["tsa_token"] is None
    assert json.loads(failed)["passed"] is False


@pytest.mark.parametrize("change", [{"upto_id": 1235}, {"upto_hash": bytes(32)}, {"verified_ok": False},
                                    {"tsa_token": None}, {"id": 8}])
def test_any_change_to_the_row_changes_the_name(change):
    a = O.copy_bytes("abcdefghijklmnop", ROW)
    b = O.copy_bytes("abcdefghijklmnop", dict(ROW, **change))
    assert O.checkpoint_name(ROW["id"], a) != O.checkpoint_name(dict(ROW, **change)["id"], b)


def test_the_name_holds_the_id_and_the_sha256_of_the_bytes():
    data = O.copy_bytes("abcdefghijklmnop", ROW)
    name = O.checkpoint_name(7, data)
    assert name == "checkpoint/000000000007-" + hashlib.sha256(data).hexdigest()
    assert O.parse_name(name) == ("checkpoint", 7, hashlib.sha256(data).hexdigest())
    for bad in ("checkpoint/7-" + "0" * 64, "checkpoint/000000000007-" + "0" * 63, "other/x", "../checkpoint/1"):
        assert O.parse_name(bad) is None


# --------------------------------------------------------------------------------------- R86: the settings
GOOD = {"OAP_AUDIT_COPY_ENDPOINT": "https://copy.example.org", "OAP_AUDIT_COPY_BUCKET": "audit-copies",
        "OAP_AUDIT_COPY_IDENTITY": "Zq3k9V0b2mXy7Lw1", "OAP_AUDIT_COPY_ADD_KEY_FILE": "/etc/oap/a",
        "OAP_AUDIT_COPY_VERIFY_KEY_FILE": "/etc/oap/v"}


class _Cfg:
    def __init__(self, extra):
        self.extra = extra


def test_no_place_set_means_no_outside_copy():
    assert O.settings_from(_Cfg({})) is None and O.open_place(_Cfg({})) is None


@pytest.mark.parametrize("change,word", [
    ({"OAP_AUDIT_COPY_ENDPOINT": "http://copy.example.org"}, "https"),
    ({"OAP_AUDIT_COPY_ENDPOINT": "https://u:p@copy.example.org"}, "https"),
    ({"OAP_AUDIT_COPY_IDENTITY": "acme-labs"}, "random"),
    ({"OAP_AUDIT_COPY_VERIFY_KEY_FILE": "/etc/oap/a"}, "different"),
    ({"OAP_S3_CREDENTIALS_FILE": "/etc/oap/a"}, "file store"),
    ({"OAP_S3_ENDPOINT": "https://copy.example.org", "OAP_S3_BUCKET": "audit-copies"}, "file store"),
    ({"OAP_AUDIT_COPY_BUCKET": ""}, "needs"),
])
def test_a_place_that_breaks_a_rule_is_refused(change, word):
    with pytest.raises(ValueError) as e:
        O.settings_from(_Cfg(dict(GOOD, **change)))
    assert word in str(e.value)


def test_a_good_place_is_read_from_process_settings_only():
    s = O.settings_from(_Cfg(dict(GOOD)))
    assert s.endpoint == "https://copy.example.org" and O.base_of(s) == "Zq3k9V0b2mXy7Lw1/"


def test_the_two_keys_must_be_different_keys_and_not_the_file_stores(tmp_path):
    a, v, fs = tmp_path / "a", tmp_path / "v", tmp_path / "fs"
    a.write_text("AKADD\nsecret-add-value\n")
    v.write_text("AKADD\nsecret-verify-value\n")
    fs.write_text("AKFILES\nsecret-files\n")
    s = O.settings_from(_Cfg(dict(GOOD, OAP_AUDIT_COPY_ADD_KEY_FILE=str(a), OAP_AUDIT_COPY_VERIFY_KEY_FILE=str(v))))
    with pytest.raises(ValueError, match="different keys"):
        O.check_keys_apart(s, {})
    v.write_text("AKFILES\nsecret-verify-value\n")
    with pytest.raises(ValueError, match="file store"):
        O.check_keys_apart(s, {"OAP_S3_CREDENTIALS_FILE": str(fs)})
    v.write_text("AKVER\nsecret-verify-value\n")
    O.check_keys_apart(s, {"OAP_S3_CREDENTIALS_FILE": str(fs)})


def test_the_link_is_https_only_and_never_shows_a_key():
    with pytest.raises(ValueError):
        O._Link("http://copy.example.org", "b", "us-east-1", "x/", "AKID", "very-secret")
    link = O._Link("https://copy.example.org", "b", "us-east-1", "x/", "AKID", "very-secret")
    assert "very-secret" not in repr(link) and "AKID" not in repr(link)
    assert link._conn().__class__.__name__ == "HTTPSConnection"
    import ssl
    ctx = link._conn()._context
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def test_a_redirect_is_never_followed_and_its_answer_is_refused():
    """R86 (6): a 3xx from the place is refused, not followed, and the error holds no key."""
    import http.server
    import threading

    hits = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(301)
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
            self.end_headers()
        do_PUT = do_GET

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        link = O._Link("http://127.0.0.1:%d" % srv.server_port, "b", "us-east-1", "id0000000000000a/", "AKID", "very-secret",
                       _plain_http_for_tests=True)
        with pytest.raises(O.Unreachable) as e:
            O.Verifier(link).listing()
        assert "301" in str(e.value) and "very-secret" not in str(e.value)
        data = O.copy_bytes("id0000000000000a", ROW)
        with pytest.raises(O.Unreachable):
            O.AddOnly(link).add(O.checkpoint_name(7, data), data)
        assert all("elsewhere" not in h for h in hits) and len(hits) == 2
    finally:
        srv.shutdown()


def test_the_add_only_side_adds_nothing_but_its_own_named_objects():
    link = O._Link("https://copy.example.org", "b", "us-east-1", "x/", "AKID", "s")
    side = O.AddOnly(link)
    assert not hasattr(side, "listing") and not hasattr(side, "read") and not hasattr(side, "delete")
    data = O.copy_bytes("abcdefghijklmnop", ROW)
    with pytest.raises(ValueError):
        side.add(O.checkpoint_name(8, data).replace("-", "-0", 1)[:-1], data)
    with pytest.raises(ValueError):
        side.add("restore/20260101T000000Z-" + hashlib.sha256(data).hexdigest(), data)
    v = O.Verifier(link)
    assert not hasattr(v, "add") and not hasattr(v, "delete")


# ----------------------------------------------------------------------------------------- R88: copying
def test_existing_checkpoints_are_copied_oldest_first_exactly_as_they_are(fresh):
    fresh.events(3)
    fresh.checkpoint()
    fresh.events(2)
    fresh.checkpoint()
    fresh.owner("INSERT INTO oap.audit_checkpoints (upto_id, upto_hash, verified_ok, verify_note) "
                "VALUES (-2, :h, false, 'FAILED at id 2: test')", h=bytes(32))
    out = copier.copy_pending(fresh.pool, fresh.place)
    assert out["worked"] and out["copied"] == 3
    with fresh.pool.tx(readonly=True) as tx:
        rows = tx.all("SELECT id, upto_id, upto_hash, verified_ok, tsa_token FROM oap.audit_checkpoints ORDER BY id")
    adds = [k for k in fresh.storage.objects]
    assert adds == [_base(fresh) + O.checkpoint_name(r["id"], O.copy_bytes(fresh.place.identity, r)) for r in rows]
    stored = [json.loads(v[0]["data"]) for v in fresh.storage.objects.values()]
    assert [s["passed"] for s in stored] == [True, True, False]       # a failed run's checkpoint is copied too


def test_copying_again_adds_nothing_and_a_stopped_run_is_finished_by_the_next(fresh):
    fresh.events(2)
    fresh.checkpoint()
    copier.copy_pending(fresh.pool, fresh.place)
    before = {k: list(v) for k, v in fresh.storage.objects.items()}
    again = copier.copy_pending(fresh.pool, fresh.place)
    assert again["worked"] and again["copied"] == 0 and fresh.storage.objects == before
    # a run that added but stopped before reading back: the next one finds it listed and adds no second copy
    fresh.events(1)
    fresh.checkpoint()
    real = fresh.place.verifier.read
    fresh.place.verifier.read = lambda name: (_ for _ in ()).throw(O.Unreachable("stopped"))
    stopped = copier.copy_pending(fresh.pool, fresh.place)
    fresh.place.verifier.read = real
    assert not stopped["worked"] and len(fresh.storage.objects) == 2
    nxt = copier.copy_pending(fresh.pool, fresh.place)
    assert nxt["worked"] and nxt["copied"] == 0 and len(fresh.storage.objects) == 2
    assert all(len(v) == 1 for v in fresh.storage.objects.values())


def test_when_storage_is_down_people_keep_working_and_the_checkpoint_waits(fresh):
    fresh.events(2)
    fresh.storage.down = True
    fresh.checkpoint()
    out = copier.copy_pending(fresh.pool, fresh.place)
    assert out["worked"] is False and "reached" in out["reason"] and out["copied"] == 0
    fresh.events(1)                                       # work goes on
    with fresh.pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_checkpoints") == 1
    fresh.storage.down = False
    assert copier.copy_pending(fresh.pool, fresh.place)["copied"] == 1


def test_a_copy_that_does_not_read_back_locked_does_not_count(fresh):
    fresh.events(2)
    fresh.checkpoint()
    real = fresh.place.verifier.lock
    fresh.place.verifier.lock = lambda name: O.Lock(mode="GOVERNANCE", until=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3650))
    out = copier.copy_pending(fresh.pool, fresh.place)
    fresh.place.verifier.lock = real
    assert out["worked"] is False and out["pending"] and "locked" in out["problems"][0]["problem"]


def test_a_copy_job_never_raises_and_always_finishes(fresh, monkeypatch):
    ctx = runner.WorkerCtx(pool=fresh.pool, settings=fresh.cfg, store=None, log=logging.getLogger("t"))
    fresh.events(1)
    fresh.checkpoint()
    for _ in range(7):                                     # more failures than a job's five attempts
        with fresh.pool.tx() as tx:
            jid = jobs.enqueue(tx, "audit-copy", {}, dedupe_key="audit-copy")
        assert jobs.run_one(ctx, "w", ["audit-copy"]) == (jid, "done")
    with fresh.pool.tx(readonly=True) as tx:
        r = tx.one("SELECT payload FROM oap.jobs WHERE id = :i", i=jid)
    assert r["payload"]["result"]["worked"] is False and "not set up" in r["payload"]["result"]["reason"]
    fresh.cfg.audit_copy_place = fresh.place
    monkeypatch.setattr(copier, "copy_pending", lambda *a, **k: 1 / 0)
    with fresh.pool.tx() as tx:
        jid = jobs.enqueue(tx, "audit-copy", {}, dedupe_key="audit-copy")
    assert jobs.run_one(ctx, "w", ["audit-copy"]) == (jid, "done")


def test_the_copy_job_runs_every_fifteen_minutes():
    rows = {n: (c, k) for n, c, k in schedules.SCHEDULES}
    assert rows["audit-copy"] == ("*/15 * * * *", "audit-copy")
    assert "audit-copy" in jobs.HANDLERS


# ------------------------------------------------------------------------------------- R89: verification
def _copied(fresh, events=3):
    fresh.events(events)
    fresh.checkpoint()
    copier.copy_pending(fresh.pool, fresh.place)


def test_with_no_place_the_answer_is_incomplete_never_pass(fresh):
    _copied(fresh)
    ans = compare.whole(fresh.pool, None)
    assert ans["result"] == "INCOMPLETE" and ans["ok"] is False and ans["anchored_upto_id"] is None
    assert ans["checks"]["chain"] == "pass" and ans["checks"]["copies_match"] == "incomplete"
    assert compare.exit_code(ans) == 2


def test_a_clean_copied_chain_passes_and_says_nothing_anchors_it_without_ts_cert(fresh):
    _copied(fresh)
    ans = compare.whole(fresh.pool, fresh.place)
    assert ans["result"] == "PASS" and ans["ok"] is True and compare.exit_code(ans) == 0
    assert set(ans["checks"].values()) == {"pass"}
    assert ans["anchored_upto_id"] is None and "Nothing anchors" in ans["anchor_note"]
    oc = ans["outside_copy"]
    assert oc["newest_copy"]["checkpoint_id"] == 1 and oc["uncopied_checkpoint_ids"] == [] and oc["copying_began_at"]
    assert "can't show what changed before" in oc["note"]
    for k in ("checked", "first_bad_id", "reason", "last_id", "retired_upto_ids", "last_checkpoint"):
        assert k in ans                                    # nothing X-03 answered before is removed


def test_the_database_owner_removing_the_newest_checkpoint_is_found(fresh):
    _copied(fresh)
    fresh.events(2)
    fresh.checkpoint()
    copier.copy_pending(fresh.pool, fresh.place)
    fresh.owner("DELETE FROM oap.audit_checkpoints WHERE id = (SELECT max(id) FROM oap.audit_checkpoints)")
    ans = compare.whole(fresh.pool, fresh.place)
    assert ans["result"] == "FAIL" and ans["ok"] is False and compare.exit_code(ans) == 1
    assert ans["checks"]["copies_match"] == "fail" and "no longer holds checkpoint 2" in ans["reason"]


def test_the_database_owner_changing_a_checkpoint_is_found(fresh):
    _copied(fresh)
    fresh.owner("UPDATE oap.audit_checkpoints SET verify_note = 'x', upto_hash = :h WHERE id = 1", h=bytes(32))
    ans = compare.whole(fresh.pool, fresh.place)
    assert ans["result"] == "FAIL" and ans["checks"]["copies_match"] == "fail"


def test_cutting_rows_a_copied_checkpoint_covers_is_found(fresh):
    _copied(fresh, events=4)
    with fresh.pool.tx() as tx:
        tx.run("ALTER TABLE oap.audit_events DISABLE TRIGGER USER")
        tx.run("DELETE FROM oap.audit_events WHERE id = (SELECT max(id) FROM oap.audit_events)")
        tx.run("ALTER TABLE oap.audit_events ENABLE TRIGGER USER")
    ans = compare.whole(fresh.pool, fresh.place)
    assert ans["result"] == "FAIL" and ans["checks"]["checkpoints_in_chain"] == "fail"


@pytest.mark.parametrize("tamper", ["second_version", "delete_marker", "foreign_name", "lock_gone"])
def test_the_storage_side_tampering_is_found(fresh, tamper):
    _copied(fresh)
    full = next(iter(fresh.storage.objects))
    if tamper == "second_version":
        fresh.storage.storage_new_version(full, b"{}")
    elif tamper == "delete_marker":
        fresh.storage.storage_delete_marker(full)
    elif tamper == "foreign_name":
        fresh.storage.storage_put_raw(_base(fresh) + "notes.txt", b"hello")
    else:
        fresh.storage.storage_break_lock(full, mode="GOVERNANCE", until=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
    ans = compare.whole(fresh.pool, fresh.place)
    assert ans["result"] == "FAIL" and ans["ok"] is False


def test_a_checkpoint_with_no_copy_yet_is_incomplete(fresh):
    _copied(fresh)
    fresh.events(1)
    fresh.checkpoint()
    ans = compare.whole(fresh.pool, fresh.place)
    assert ans["result"] == "INCOMPLETE" and ans["outside_copy"]["uncopied_checkpoint_ids"] == [2]
    assert ans["anchored_upto_id"] is None and compare.exit_code(ans) == 2


@pytest.mark.parametrize("outage", ["down", "short_list"])
def test_a_place_that_cannot_be_read_in_full_is_incomplete_never_pass(fresh, outage):
    _copied(fresh)
    setattr(fresh.storage, outage, True)
    ans = compare.whole(fresh.pool, fresh.place)
    assert ans["result"] == "INCOMPLETE" and ans["ok"] is False


def test_part_failed_and_part_unchecked_is_fail(fresh):
    _copied(fresh)
    fresh.owner("UPDATE oap.audit_checkpoints SET upto_hash = :h WHERE id = 1", h=bytes(32))
    fresh.events(1)
    fresh.checkpoint()                                      # no copy yet: incomplete; and checkpoint 1 changed: fail
    ans = compare.whole(fresh.pool, fresh.place)
    assert ans["result"] == "FAIL"


def test_a_checkpoint_copied_during_the_run_is_not_mistaken_for_tampering(fresh):
    _copied(fresh)
    fresh.events(1)
    real_tx = fresh.pool.tx
    done = []

    class P:
        def tx(self, readonly=False, repeatable=False):
            if repeatable and not done:          # after the list, before the database read: a checkpoint is saved
                done.append(1)
                fresh.checkpoint()
                copier.copy_pending(fresh.pool, fresh.place)
            return real_tx(readonly=readonly, repeatable=repeatable)
    ans = compare.whole(P(), fresh.place)
    assert done and ans["result"] == "PASS", ans["reason"]


def test_a_partial_walk_compares_nothing_and_never_anchors(fresh):
    _copied(fresh)
    ans = compare.whole(fresh.pool, fresh.place, from_id=2)
    assert ans["result"] == "PARTIAL" and ans["ok"] is False and ans["anchored_upto_id"] is None
    assert ans["outside_copy"] is None


# --------------------------------------------------------------------------- callers: X-03, the CLI, the job
def _sys_key(fresh, tmp_path):
    apikeys.make_pepper_file(fresh.cfg.api_key_pepper_file)
    pepper = apikeys.read_pepper(fresh.cfg.api_key_pepper_file)
    with fresh.pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                     "VALUES ('sys@example.com', 'Sys', 'Admin', true, true) RETURNING id")
        tid = tx.val("INSERT INTO oap.teams (name) VALUES ('T') RETURNING id")
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=tid)
        _k, key = apikeys.create(tx, pepper, uid, tid, "sys", can_write=False)
    return key


def test_x03_answers_the_comparison(fresh, tmp_path):
    from fastapi.testclient import TestClient
    from oap.main import create_app
    key = _sys_key(fresh, tmp_path)
    _copied(fresh)
    with TestClient(create_app(fresh.cfg)) as client:
        a = client.get("/api/v2/oap/audit/verify", headers={"Authorization": key}).json()
        assert a["result"] == "INCOMPLETE" and a["ok"] is False and a["outside_copy"]["set_up"] is False
        fresh.cfg.audit_copy_place = fresh.place
        copier.copy_pending(fresh.pool, fresh.place)
        b = client.get("/api/v2/oap/audit/verify", headers={"Authorization": key}).json()
        assert b["result"] == "PASS" and b["ok"] is True and "copies_match" in b["checks"]
        c = client.get("/api/v2/oap/audit/verify?from=2", headers={"Authorization": key}).json()
        assert c["result"] == "PARTIAL" and c["ok"] is False


def test_the_command_exits_0_pass_1_fail_2_incomplete_and_leaves_copying_to_the_worker(fresh, capsys):
    fresh.events(2)
    fresh.cfg.audit_copy_place = fresh.place
    assert cli.audit_verify(fresh.cfg, write_checkpoint=True) == 0        # compared before its own checkpoint existed
    out = json.loads(capsys.readouterr().out)
    assert out["checkpoint_id"] and out["copy_job_id"] and fresh.storage.objects == {}
    assert cli.audit_verify(fresh.cfg) == 2                               # that checkpoint has no copy yet
    capsys.readouterr()
    with fresh.pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.jobs WHERE kind = 'audit-copy' AND state = 'queued'") == 1
    copier.copy_pending(fresh.pool, fresh.place)
    assert cli.audit_verify(fresh.cfg) == 0
    capsys.readouterr()
    fresh.owner("DELETE FROM oap.audit_checkpoints")
    assert cli.audit_verify(fresh.cfg) == 1


def test_the_nightly_job_saves_and_copies_at_once_and_notes_an_incomplete_run(fresh):
    ctx = runner.WorkerCtx(pool=fresh.pool, settings=fresh.cfg, store=None, log=logging.getLogger("t"))
    fresh.events(2)
    r = handlers.audit_verify(ctx, {})
    assert r["result"] == "INCOMPLETE" and r["copy"]["worked"] is False and "not set up" in r["copy"]["reason"]
    with fresh.pool.tx(readonly=True) as tx:
        cp = tx.one("SELECT verified_ok, verify_note FROM oap.audit_checkpoints ORDER BY id DESC LIMIT 1")
    assert cp["verified_ok"] is True and "outside comparison was not complete" in cp["verify_note"]
    fresh.cfg.audit_copy_place = fresh.place
    fresh.events(1)
    r = handlers.audit_verify(ctx, {})
    assert r["copy"]["worked"] and r["copy"]["copied"] == 2           # the earlier checkpoint and this one
    assert compare.whole(fresh.pool, fresh.place)["result"] == "PASS"


def test_a_run_that_fails_on_the_copy_is_recorded_as_failed(fresh):
    ctx = runner.WorkerCtx(pool=fresh.pool, settings=fresh.cfg, store=None, log=logging.getLogger("t"))
    fresh.cfg.audit_copy_place = fresh.place
    fresh.events(2)
    handlers.audit_verify(ctx, {})
    fresh.owner("UPDATE oap.audit_checkpoints SET upto_hash = :h", h=bytes(32))
    fresh.events(1)
    r = handlers.audit_verify(ctx, {})
    assert r["result"] == "FAIL" and r["ok"] is False
    with fresh.pool.tx(readonly=True) as tx:
        cp = tx.one("SELECT upto_id, verified_ok FROM oap.audit_checkpoints ORDER BY id DESC LIMIT 1")
    assert cp["verified_ok"] is False and cp["upto_id"] < 0


# ----------------------------------------------------------------------------------- R87 (9): the setup test
from oap.audit import copycheck  # noqa: E402


def test_the_setup_test_passes_on_storage_that_keeps_every_rule(fresh, capsys):
    res = copycheck.run(fresh.place)
    assert res["passed"] and set(res["checks"].values()) == {"pass"} and res["where"] == fresh.place.where
    assert O.parse_name(res["name"])[0] == "setup-test"
    copycheck.record(fresh.pool, res)
    with fresh.pool.tx(readonly=True) as tx:
        row = tx.one("SELECT new_value, detail FROM oap.audit_events WHERE category = 'audit_copy.setup_test'")
    assert row["new_value"] == "passed" and row["detail"]["checks"] == res["checks"]
    # the test object is never counted as a checkpoint: a whole-chain verification still passes
    _copied(fresh)
    assert compare.whole(fresh.pool, fresh.place)["result"] == "PASS"


from audit_copy_stand_in import ALL, CORRECT  # noqa: E402

# Every permission a key must not hold, and the check that must then fail (R87 (4), (5)).
EXTRA = [("add", "list", "add_only_key_cannot_list"), ("add", "read", "add_only_key_cannot_read"),
         ("add", "read-lock", "add_only_key_cannot_read_a_lock"),
         ("add", "overwrite", "add_only_key_cannot_overwrite"), ("add", "delete", "add_only_key_cannot_delete"),
         ("add", "add:restore", "add_only_key_cannot_add_a_restore_record"),
         ("add", "add:elsewhere", "add_only_key_cannot_add_outside_its_place"),
         ("verify", "add:setup-test", "verification_key_cannot_add"),
         ("verify", "add:checkpoint", "verification_key_cannot_add_a_checkpoint"),
         ("verify", "add:restore", "verification_key_cannot_add_a_restore_record"),
         ("verify", "add:elsewhere", "verification_key_cannot_add_outside_its_place"),
         ("verify", "delete", "verification_key_cannot_delete")]
# Permissions that change nothing on their own: no key can shorten a compliance lock (the storage refuses it whatever
# the key holds), and an overwrite needs an add permission the verification key doesn't have. The setup test still
# tries them, and passes.
HARMLESS_ALONE = [("add", "change-lock"), ("verify", "change-lock"), ("verify", "overwrite")]
# Every permission a key must hold, and the check that must then fail.
MISSING = [("add", "add:setup-test", "add_only_key_adds"), ("verify", "list", "verification_key_lists"),
           ("verify", "read", "verification_key_reads"), ("verify", "read-lock", "locked_ten_years")]


def test_the_setup_test_passes_on_storage_whose_keys_hold_exactly_what_r87_allows(fresh):
    assert fresh.storage.keys == CORRECT
    res = copycheck.run(fresh.place)
    assert res["passed"], res["reason"]


def test_every_permission_a_key_could_hold_is_either_required_or_tried():
    """So no permission can be granted wrongly without one of the cases below covering it."""
    for role in ("add", "verify"):
        named = {p for r, p, _c in EXTRA if r == role} | {p for r, p in HARMLESS_ALONE if r == role} | CORRECT[role]
        assert named == ALL, (role, ALL - named)


@pytest.mark.parametrize("role,permission,check", EXTRA)
def test_the_setup_test_fails_on_each_permission_a_key_must_not_hold(fresh, role, permission, check):
    fresh.storage.grant(role, permission)
    res = copycheck.run(fresh.place)
    assert res["passed"] is False and res["checks"][check] == "fail", res


@pytest.mark.parametrize("role,permission", HARMLESS_ALONE)
def test_a_permission_that_changes_nothing_alone_still_leaves_the_storage_safe(fresh, role, permission):
    fresh.storage.grant(role, permission)
    res = copycheck.run(fresh.place)
    assert res["passed"], res["reason"]


def test_overwrite_with_an_add_permission_on_the_verification_key_is_caught(fresh):
    fresh.storage.grant("verify", "overwrite")
    fresh.storage.grant("verify", "add:setup-test")
    res = copycheck.run(fresh.place)
    assert res["passed"] is False and res["checks"]["verification_key_cannot_overwrite"] == "fail"
    assert res["checks"]["test_object_unchanged"] == "fail"


@pytest.mark.parametrize("role,permission,check", MISSING)
def test_the_setup_test_fails_on_each_permission_a_key_lacks(fresh, role, permission, check):
    fresh.storage.revoke(role, permission)
    res = copycheck.run(fresh.place)
    assert res["passed"] is False and res["checks"][check] != "pass", res


def test_the_setup_test_fails_when_the_lock_is_short(fresh):
    real = fresh.place.verifier.lock
    fresh.place.verifier.lock = lambda name: O.Lock(mode="COMPLIANCE", until=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
    res = copycheck.run(fresh.place)
    fresh.place.verifier.lock = real
    assert res["passed"] is False and res["checks"]["locked_ten_years"] == "fail"


def test_the_setup_test_with_storage_down_or_no_place_never_passes(fresh, capsys):
    fresh.storage.down = True
    res = copycheck.run(fresh.place)
    assert res["passed"] is False and "unknown" in res["checks"].values() and "reached" in res["reason"]
    assert copycheck.run(None)["passed"] is False
    fresh.cfg.audit_copy_place = None
    assert cli.audit_copy_check(fresh.cfg) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["passed"] is False and "not set up" in out["reason"]
    fresh.storage.down = False
    fresh.cfg.audit_copy_place = fresh.place
    assert cli.audit_copy_check(fresh.cfg) == 0


def test_the_s3_probe_judges_the_storages_answers(monkeypatch):
    link = O._Link("https://copy.example.org", "b", "us-east-1", "id0000000000000a/", "AKID", "very-secret")
    answers = iter([403, 200, 412, 204, 500])
    monkeypatch.setattr(link, "request", lambda *a, **k: (next(answers), {}, b""))
    p = O.Probe(link)
    assert p.list() is True and p.read("x") is False and p.overwrite("x", b"d") is True and p.delete("x") is False
    with pytest.raises(O.Unreachable):
        p.shorten_lock("x")


# ------------------------------------------------------------------------------------------ R88 (6): /metrics
def _metrics(fresh):
    with fresh.pool.tx(readonly=True) as tx:
        text = copier.metrics_text(tx)
    return {ln.split()[0]: float(ln.split()[1]) for ln in text.splitlines() if ln and not ln.startswith("#")}


def test_metrics_show_the_result_the_waiting_checkpoints_the_newest_copy_and_the_last_try(fresh):
    ctx = runner.WorkerCtx(pool=fresh.pool, settings=fresh.cfg, store=None, log=logging.getLogger("t"))
    fresh.events(2)
    fresh.checkpoint()
    m = _metrics(fresh)
    assert m["oap_audit_checkpoints_uncopied"] == 1 and "oap_audit_whole_chain_result" not in m   # missing, not 0
    assert "oap_audit_copy_last_try_ok" not in m and m["oap_audit_checkpoint_oldest_wait_seconds"] >= 0
    fresh.cfg.audit_copy_place = fresh.place
    with fresh.pool.tx() as tx:
        jid = jobs.enqueue(tx, "audit-verify", {})
    assert jobs.run_one(ctx, "w", ["audit-verify"]) == (jid, "done")
    m = _metrics(fresh)
    assert m["oap_audit_whole_chain_result"] == 2                          # compared before its own copy existed
    assert m["oap_audit_checkpoints_uncopied"] == 0 and m["oap_audit_copy_last_try_ok"] == 1
    assert abs(m["oap_audit_copy_newest_seconds"] - dt.datetime.now(dt.timezone.utc).timestamp()) < 120
    assert "oap_audit_checkpoint_oldest_wait_seconds" not in m
    fresh.storage.down = True
    fresh.events(1)
    fresh.checkpoint()
    with fresh.pool.tx() as tx:
        jid = jobs.enqueue(tx, "audit-copy", {}, dedupe_key="audit-copy")
    assert jobs.run_one(ctx, "w", ["audit-copy"]) == (jid, "done")
    m = _metrics(fresh)
    with fresh.pool.tx(readonly=True) as tx:
        total = tx.val("SELECT count(*) FROM oap.audit_checkpoints")
    assert total == 2 and m["oap_audit_copy_last_try_ok"] == 0
    assert m["oap_audit_checkpoints_uncopied"] == total                    # the list couldn't be read: all of them
    fresh.storage.down = False
    for _ in range(2):                                 # the first run copies what waited; the second compares it all
        with fresh.pool.tx() as tx:
            jid = jobs.enqueue(tx, "audit-verify", {})
        jobs.run_one(ctx, "w", ["audit-verify"])
    m = _metrics(fresh)
    assert m["oap_audit_whole_chain_result"] == 0 and m["oap_audit_checkpoints_uncopied"] == 0


def test_metrics_route_carries_the_outside_copy_lines(client):
    text = client.get("/metrics").text
    assert "oap_audit_checkpoints_uncopied " in text


# ------------------------------------------------------------------- R90 (c), (d): backups and restore records
from audit_copy_stand_in import restorer  # noqa: E402
from oap.audit import restore  # noqa: E402


def _older_database(fresh):
    """What restoring an older database leaves: the newest checkpoints (and the rows after the kept one) gone."""
    fresh.owner("DELETE FROM oap.audit_checkpoints WHERE id > 1")


def test_putting_an_older_database_back_fails_until_a_restore_record_is_added(fresh):
    _copied(fresh)
    for _ in range(2):
        fresh.events(1)
        fresh.checkpoint()
    copier.copy_pending(fresh.pool, fresh.place)
    assert compare.whole(fresh.pool, fresh.place)["result"] == "PASS"
    _older_database(fresh)
    ans = compare.whole(fresh.pool, fresh.place)
    assert ans["result"] == "FAIL"                                        # an older database looks like tampering
    name, data, rec = restore.prepare(fresh.pool, fresh.place, "disk failure; change CR-12", "Approver A", "Operator B")
    assert rec["kept_checkpoint_id"] == 1 and len(rec["set_aside"]) == 2
    with pytest.raises((ValueError, O.CopyError)):
        fresh.place.adder.add(name, data)                                 # the add-only key never adds one
    assert restore.add(fresh.pool, restorer(fresh.storage), name, data, rec) == "added"
    ans = compare.whole(fresh.pool, fresh.place)
    assert ans["result"] in ("PASS", "INCOMPLETE") and ans["result"] != "FAIL", ans["reason"]
    rr = ans["outside_copy"]["restore_records"]
    assert len(rr) == 1 and rr[0]["set_aside"] == 2 and rr[0]["approved_by"] == "Approver A"
    with fresh.pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'audit_copy.restore_record'") == 1


def test_a_restore_record_never_excuses_a_changed_checkpoint_or_a_missing_copy(fresh):
    _copied(fresh)
    fresh.events(1)
    fresh.checkpoint()
    copier.copy_pending(fresh.pool, fresh.place)
    _older_database(fresh)
    name, data, rec = restore.prepare(fresh.pool, fresh.place, "r", "A", "B")
    restore.add(fresh.pool, restorer(fresh.storage), name, data, rec)
    fresh.owner("UPDATE oap.audit_checkpoints SET upto_hash = :h WHERE id = 1", h=bytes(32))
    assert compare.whole(fresh.pool, fresh.place)["result"] == "FAIL"


def test_a_restore_record_that_sets_aside_a_kept_checkpoint_fails_verification(fresh):
    _copied(fresh)
    fresh.events(1)
    fresh.checkpoint()
    copier.copy_pending(fresh.pool, fresh.place)
    listing = fresh.place.verifier.listing()
    first = sorted(n for n in listing if n.startswith("checkpoint/"))[0]
    now = dt.datetime.now(dt.timezone.utc)
    data = O.restore_record_bytes(fresh.place.identity, now, "r", "A", "B", 1, [first])     # names checkpoint 1 itself
    restorer(fresh.storage).add(O.stamped_name(O.RESTORE, data, now), data)
    ans = compare.whole(fresh.pool, fresh.place)
    assert ans["result"] == "FAIL" and "may not set aside" in ans["reason"]


def test_a_restore_record_needs_two_named_people():
    with pytest.raises(ValueError):
        restore.prepare(None, None, "r", "Same Person", "same person")
    with pytest.raises(ValueError):
        restore.prepare(None, None, "", "A", "B")


def test_a_backup_check_says_backup_lists_newer_copies_and_writes_nothing(fresh, capsys):
    _copied(fresh)
    for _ in range(2):
        fresh.events(1)
        fresh.checkpoint()
    copier.copy_pending(fresh.pool, fresh.place)
    _older_database(fresh)                                               # the backup holds checkpoint 1 only
    with fresh.pool.tx(readonly=True) as tx:
        before = (tx.val("SELECT count(*) FROM oap.audit_events"), tx.val("SELECT count(*) FROM oap.audit_checkpoints"))
    ans = compare.whole(fresh.pool, fresh.place, backup=True)
    assert ans["result"] == "BACKUP" and ans["backup_result"] == "MATCH" and ans["ok"] is False
    assert ans["outside_copy"]["newer_copies"] == [2, 3] and ans["anchored_upto_id"] is None
    assert "not the running installation" in ans["backup_note"]
    fresh.cfg.audit_copy_place = fresh.place
    assert cli.audit_verify_backup(fresh.cfg) == 0
    with fresh.pool.tx(readonly=True) as tx:
        assert (tx.val("SELECT count(*) FROM oap.audit_events"), tx.val("SELECT count(*) FROM oap.audit_checkpoints")) == before
    fresh.owner("UPDATE oap.audit_checkpoints SET upto_hash = :h WHERE id = 1", h=bytes(32))
    ans = compare.whole(fresh.pool, fresh.place, backup=True)
    assert ans["result"] == "BACKUP" and ans["backup_result"] == "FAIL" and compare.exit_code(ans) == 1
    assert cli.main(["--database", fresh.name, "audit-verify", "--backup", "--checkpoint"]) == 1


def test_the_restore_command_takes_the_key_for_one_use_and_never_an_installation_key(fresh, tmp_path, capsys):
    for f, text in (("a", "AKADD\nsa\n"), ("v", "AKVER\nsv\n"), ("r", "AKRESTORE\nsr\n")):
        (tmp_path / f).write_text(text)
    fresh.cfg.extra.update(dict(GOOD, OAP_AUDIT_COPY_ADD_KEY_FILE=str(tmp_path / "a"),
                                OAP_AUDIT_COPY_VERIFY_KEY_FILE=str(tmp_path / "v")))
    with pytest.raises(ValueError, match="never one of the installation's own keys"):
        restore.adder_from_key_file(fresh.cfg, str(tmp_path / "a"))
    (tmp_path / "x").write_text("AKVER\nother\n")
    with pytest.raises(ValueError, match="never one of the installation's own keys"):
        restore.adder_from_key_file(fresh.cfg, str(tmp_path / "x"))
    side = restore.adder_from_key_file(fresh.cfg, str(tmp_path / "r"))
    assert isinstance(side, O.RestoreAdder) and "sr" not in repr(side._link)


# ----------------------------------------------------------------------------- R88 (5): telling administrators
from oap.audit import alerts  # noqa: E402


def _admins_and_ctx(fresh):
    with fresh.pool.tx() as tx:
        for who, sysadmin, validated in (("one", True, True), ("two", True, True), ("plain", False, True),
                                         ("unvalidated", True, False)):
            tx.run("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                   "VALUES (:e, 'X', 'Y', :v, :s)", e=who + "@example.com", v=validated, s=sysadmin)
    return runner.WorkerCtx(pool=fresh.pool, settings=fresh.cfg, store=None, log=logging.getLogger("t"))


def _outbox(fresh):
    with fresh.pool.tx(readonly=True) as tx:
        return [(r["to_address"], r["subject"]) for r in tx.all("SELECT to_address, subject FROM oap.email_outbox ORDER BY id")]


def _job(fresh, ctx, kind):
    with fresh.pool.tx() as tx:
        jid = jobs.enqueue(tx, kind, {})
    assert jobs.run_one(ctx, "w", [kind]) == (jid, "done")
    with fresh.pool.tx(readonly=True) as tx:
        return tx.val("SELECT payload->'result' FROM oap.jobs WHERE id = :i", i=jid)


def test_administrators_are_told_at_the_first_finding_daily_and_once_fixed(fresh):
    ctx = _admins_and_ctx(fresh)
    fresh.cfg.audit_copy_place = fresh.place
    fresh.events(2)
    fresh.storage.down = True
    assert _job(fresh, ctx, "audit-verify")["result"] == "INCOMPLETE"
    first = _outbox(fresh)
    assert sorted(t for t, _s in first) == ["one@example.com", "two@example.com"]
    assert all(s == alerts.SUBJECT_PROBLEM for _t, s in first)
    _job(fresh, ctx, "audit-copy")                                        # 15 minutes later, still down: no repeat
    assert _outbox(fresh) == first
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=25)
    assert alerts.check(fresh.pool, ctx.log, now=later) == "problem"      # a day later: again
    assert len(_outbox(fresh)) == 4
    fresh.storage.down = False
    assert _job(fresh, ctx, "audit-copy")["worked"] is True
    assert len(_outbox(fresh)) == 4                     # copies made, but the last whole-chain run wasn't a PASS yet
    assert _job(fresh, ctx, "audit-verify")["result"] == "PASS"
    fixed = _outbox(fresh)[4:]
    assert len(fixed) == 2 and all(s == alerts.SUBJECT_FIXED for _t, s in fixed)
    _job(fresh, ctx, "audit-verify")
    assert len(_outbox(fresh)) == 6                                       # fixed is said once


def test_a_mail_failure_never_fails_the_job(fresh, monkeypatch):
    ctx = _admins_and_ctx(fresh)
    fresh.events(1)
    monkeypatch.setattr(alerts, "check", lambda *a, **k: 1 / 0)
    r = handlers.audit_verify(ctx, {})
    assert r["result"] == "INCOMPLETE"
    assert handlers.audit_copy(ctx, {})["worked"] is False


# --------------------------------------------------------------------------------------- R90 (e): updates
from oap import platform_step  # noqa: E402


def test_from_an_updates_backup_until_it_ends_no_checkpoint_is_saved_or_copied(fresh, tmp_path, capsys):
    ctx = runner.WorkerCtx(pool=fresh.pool, settings=fresh.cfg, store=None, log=logging.getLogger("t"))
    fresh.cfg.audit_copy_place = fresh.place
    fresh.events(2)
    params = fresh.cfg.db_params()
    shared, keep = tmp_path / "shared", tmp_path / "keep"
    shared.mkdir()
    platform_step.read_only(params, True)
    platform_step.run(params, "backup:before-update", str(shared), str(keep))
    with fresh.pool.tx(readonly=True) as tx:
        assert platform_step.update_hold(tx)
    assert _job(fresh, ctx, "audit-verify")["result"] == "HELD"
    assert _metrics(fresh)["oap_audit_update_hold"] == 1
    assert _job(fresh, ctx, "audit-copy")["reason"] == "an update is in progress"
    assert cli.audit_verify(fresh.cfg, write_checkpoint=True) in (0, 2)
    assert json.loads(capsys.readouterr().out)["checkpoint_id"] is None
    with fresh.pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_checkpoints") == 0
    assert fresh.storage.objects == {}
    # the update is undone: the backup comes back (and still holds), then read-only-off ends the hold
    platform_step.run(params, "restore:before-update", str(shared), str(keep))
    with fresh.pool.tx(readonly=True) as tx:
        assert platform_step.update_hold(tx)
    platform_step.read_only(params, False)
    with fresh.pool.tx(readonly=True) as tx:
        assert platform_step.update_hold(tx) is None
        assert tx.val("SELECT count(*) FROM oap.jobs WHERE kind = 'audit-verify' AND state = 'queued' "
                      "AND dedupe_key = 'update:audit-verify'") == 1                  # verification runs when it ends
    assert jobs.run_one(ctx, "w", ["audit-verify"])[1] == "done"
    with fresh.pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_checkpoints") == 1
    assert len(fresh.storage.objects) == 1


# ------------------------------------------------------------------- X-25 and the Admin screens (R72, R88 (5))
def test_x25_shows_the_copy_state_and_it_never_changes_health(fresh, tmp_path):
    from fastapi.testclient import TestClient
    from oap.main import create_app
    key = _sys_key(fresh, tmp_path)
    ctx = runner.WorkerCtx(pool=fresh.pool, settings=fresh.cfg, store=None, log=logging.getLogger("t"))
    fresh.cfg.audit_copy_place = fresh.place
    fresh.events(2)
    fresh.storage.down = True
    _job(fresh, ctx, "audit-verify")
    with TestClient(create_app(fresh.cfg)) as client:
        a = client.get("/api/v2/oap/health", headers={"Authorization": key}).json()
        assert a["audit_copy"]["last_result"] == "INCOMPLETE" and a["audit_copy"]["uncopied_checkpoints"] == 1
        assert a["audit_copy"]["last_copy_try_ok"] is False and "audit_copy" not in a["checks"]
        fresh.storage.down = False
        _job(fresh, ctx, "audit-copy")
        _job(fresh, ctx, "audit-verify")
        b = client.get("/api/v2/oap/health", headers={"Authorization": key}).json()
        assert b["audit_copy"]["last_result"] == "PASS" and b["audit_copy"]["uncopied_checkpoints"] == 0
        assert b["ok"] == a["ok"]                                 # the copy's state never changes health


def test_the_admin_audit_screen_never_calls_an_incomplete_run_altered():
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(here, "admin", "js", "audit.js"), encoding="utf-8") as fh:
        text = fh.read()
    assert "r.result === 'PASS'" in text and "r.result === 'FAIL'" in text and "Incomplete" in text
    assert "if (r.ok)" not in text
    with open(os.path.join(here, "admin", "js", "overview.js"), encoding="utf-8") as fh:
        ov = fh.read()
    assert "audit_copy" in ov and "restore_records" in ov and "update_hold" in ov


# ------------------------------------------------------------------------------------ R89 (8): time limits
def test_five_thousand_checkpoints_add_little_to_a_verification(fresh):
    """On the stand-in, which has no network: what the comparison itself costs. The release server's run with real
    storage is the release's own check."""
    import time
    with fresh.pool.tx() as tx:
        tx.run("SELECT oap.audit_append(CAST(:p AS jsonb)) FROM generate_series(1, 5000)", p=db.jsonb({
            "actor_kind": "system", "category": "test.event", "target": "t", "new_value": "x"}))
        tx.run("INSERT INTO oap.audit_checkpoints (upto_id, upto_hash, verified_ok, verify_note) "
               "SELECT id, hash, true, 'load test' FROM oap.audit_events ORDER BY id")
    out = copier.copy_pending(fresh.pool, fresh.place)
    assert out["worked"] and out["copied"] == 5000
    t0 = time.monotonic()
    with fresh.pool.tx(readonly=True) as tx:
        V.verify(tx)
    chain_only = time.monotonic() - t0
    t0 = time.monotonic()
    ans = compare.whole(fresh.pool, fresh.place)
    whole_s = time.monotonic() - t0
    assert ans["result"] == "PASS", ans["reason"]
    assert whole_s - chain_only < 30, (whole_s, chain_only)


def test_every_storage_call_has_a_time_limit():
    link = O._Link("https://copy.example.org", "b", "us-east-1", "x/", "AKID", "s")
    assert link.timeout == O.TIMEOUT_S and 0 < O.TIMEOUT_S <= 60
    assert link._conn().timeout == O.TIMEOUT_S
