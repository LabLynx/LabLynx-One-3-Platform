# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""One-use request numbers on record creates and copies (#103 R37)."""
import os
import threading
import uuid

import pytest

from oap.people import config as CFG

H = "X-OAP-Request-Number"


@pytest.fixture(scope="module", autouse=True)
def secret(cfg, tmp_path_factory):
    path = str(tmp_path_factory.mktemp("secret") / "secret.key")
    CFG.make_secret_key(path)
    old, cfg.secret_key_file = cfg.secret_key_file, path
    yield path
    cfg.secret_key_file = old


def _h(world, who, number=None):
    h = dict(world.h(who))
    if number is not None:
        h[H] = number
    return h


def _count(pool, title):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.records WHERE title = :t", t=title)


def test_a_repeat_makes_nothing_and_returns_the_first_answer(client, world, pool):
    n = str(uuid.uuid4())
    a = client.post("/api/v2/experiments", json={"title": "RN once"}, headers=_h(world, "alice", n))
    b = client.post("/api/v2/experiments", json={"title": "RN once"}, headers=_h(world, "alice", n))
    assert a.status_code == b.status_code == 201 and a.headers["location"] == b.headers["location"]
    assert _count(pool, "RN once") == 1


def test_without_a_number_every_request_makes_its_own(client, world, pool):
    for _ in range(2):
        assert client.post("/api/v2/experiments", json={"title": "RN none"}, headers=_h(world, "alice")).status_code == 201
    assert _count(pool, "RN none") == 2


def test_the_same_number_for_different_content_is_refused_and_makes_nothing(client, world, pool):
    n = str(uuid.uuid4())
    assert client.post("/api/v2/experiments", json={"title": "RN first"}, headers=_h(world, "alice", n)).status_code == 201
    r = client.post("/api/v2/experiments", json={"title": "RN second"}, headers=_h(world, "alice", n))
    assert r.status_code == 409 and _count(pool, "RN second") == 0
    r = client.post("/api/v2/items", json={"title": "RN first"}, headers=_h(world, "alice", n))     # another route
    assert r.status_code == 409


def test_the_same_number_from_someone_else_is_a_separate_number(client, world, pool):
    n = str(uuid.uuid4())
    a = client.post("/api/v2/experiments", json={"title": "RN shared"}, headers=_h(world, "alice", n))
    b = client.post("/api/v2/experiments", json={"title": "RN shared"}, headers=_h(world, "bob", n))
    assert a.status_code == b.status_code == 201 and a.headers["location"] != b.headers["location"]
    assert _count(pool, "RN shared") == 2


def test_a_badly_formed_number_is_refused_after_the_checks(client, world, pool):
    r = client.post("/api/v2/experiments", json={"title": "RN bad"}, headers=_h(world, "alice", "not-a-uuid"))
    assert r.status_code == 400 and "X-OAP-Request-Number" in r.text and _count(pool, "RN bad") == 0
    r = client.post("/api/v2/experiments", json={"title": "RN bad"}, headers=_h(world, "alice_ro", "not-a-uuid"))
    assert r.status_code == 403                                     # the checks answer first: a read-only key


def test_a_repeat_runs_every_check_first(client, world, pool):
    n = str(uuid.uuid4())
    assert client.post("/api/v2/experiments", json={"title": "RN checks"}, headers=_h(world, "alice", n)).status_code == 201
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        r = client.post("/api/v2/experiments", json={"title": "RN checks"}, headers=_h(world, "alice", n))
        assert r.status_code == 403                                  # read_only answers, not the saved result
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")
    assert _count(pool, "RN checks") == 1


def test_a_repeat_returns_the_first_result_only_if_the_person_can_still_open_it(client, world, pool):
    n = str(uuid.uuid4())
    a = client.post("/api/v2/experiments", json={"title": "RN gone"}, headers=_h(world, "alice", n))
    rid = int(a.headers["location"].rsplit("/", 1)[1])
    assert client.delete("/api/v2/experiments/%d" % rid, headers=_h(world, "alice")).status_code == 204
    r = client.post("/api/v2/experiments", json={"title": "RN gone"}, headers=_h(world, "alice", n))
    assert r.status_code == 404 and _count(pool, "RN gone") == 1


def test_a_repeat_writes_no_audit_rows_and_a_refused_create_keeps_no_number(client, world, pool):
    n = str(uuid.uuid4())
    client.post("/api/v2/experiments", json={"title": "RN audit"}, headers=_h(world, "alice", n))
    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT count(*) FROM oap.audit_events")
    client.post("/api/v2/experiments", json={"title": "RN audit"}, headers=_h(world, "alice", n))
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events") == before
    m = str(uuid.uuid4())
    assert client.post("/api/v2/experiments", json={"title": "RN refused"}, headers=_h(world, "alice_ro", m)).status_code == 403
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.request_numbers WHERE number = CAST(:n AS uuid)", n=m) == 0


def test_a_copy_takes_a_number_too(client, world, pool):
    a = client.post("/api/v2/experiments", json={"title": "RN source"}, headers=_h(world, "alice"))
    rid = int(a.headers["location"].rsplit("/", 1)[1])
    n = str(uuid.uuid4())
    c1 = client.post("/api/v2/experiments/%d" % rid, json={"action": "duplicate"}, headers=_h(world, "alice", n))
    c2 = client.post("/api/v2/experiments/%d" % rid, json={"action": "duplicate"}, headers=_h(world, "alice", n))
    assert c1.status_code == c2.status_code == 201 and c1.headers["location"] == c2.headers["location"]


def test_numbers_are_kept_and_never_in_an_answer(client, world, pool):
    n = str(uuid.uuid4())
    r = client.post("/api/v2/experiments", json={"title": "RN kept"}, headers=_h(world, "alice", n))
    assert n not in r.text and n not in str(r.headers)
    with pytest.raises(Exception, match="never removed"):
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.request_numbers WHERE number = CAST(:n AS uuid)", n=n)
    with pool.tx(readonly=True) as tx:
        row = tx.one("SELECT owner, result FROM oap.request_numbers WHERE number = CAST(:n AS uuid)", n=n)
    assert row["owner"] == "u:%d" % world.users["alice"] and set(row["result"]) == {"status", "kind", "id"}


def test_a_changed_server_secret_cant_compare_and_makes_nothing(client, world, pool, cfg, tmp_path):
    n = str(uuid.uuid4())
    assert client.post("/api/v2/experiments", json={"title": "RN secret"}, headers=_h(world, "alice", n)).status_code == 201
    old = cfg.secret_key_file
    cfg.secret_key_file = str(tmp_path / "other.key")
    CFG.make_secret_key(cfg.secret_key_file)
    try:
        r = client.post("/api/v2/experiments", json={"title": "RN secret"}, headers=_h(world, "alice", n))
        assert r.status_code == 409 and "another server secret" in r.text
    finally:
        cfg.secret_key_file = old
    assert _count(pool, "RN secret") == 1


def test_two_at_once_make_one(client, world, pool):
    n = str(uuid.uuid4())
    codes, locs = [], []

    def go():
        r = client.post("/api/v2/experiments", json={"title": "RN race"}, headers=_h(world, "alice", n))
        codes.append(r.status_code)
        locs.append(r.headers.get("location"))
    ts = [threading.Thread(target=go) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert _count(pool, "RN race") == 1
    assert all(c in (201, 409) for c in codes) and len({x for x, c in zip(locs, codes) if c == 201}) == 1


@pytest.mark.parametrize("sub,body", [("steps", {"body": "RN step"}), ("comments", {"comment": "RN comment"})])
def test_a_step_or_comment_takes_a_number(client, world, pool, sub, body):
    a = client.post("/api/v2/experiments", json={"title": "RN parent " + sub}, headers=_h(world, "alice"))
    rid = int(a.headers["location"].rsplit("/", 1)[1])
    n = str(uuid.uuid4())
    r1 = client.post("/api/v2/experiments/%d/%s" % (rid, sub), json=body, headers=_h(world, "alice", n))
    r2 = client.post("/api/v2/experiments/%d/%s" % (rid, sub), json=body, headers=_h(world, "alice", n))
    assert r1.status_code == r2.status_code == 201 and r1.headers["location"] == r2.headers["location"]
    listed = client.get("/api/v2/experiments/%d/%s" % (rid, sub), headers=_h(world, "alice")).json()
    assert len(listed) == 1
    sid = int(r1.headers["location"].rsplit("/", 1)[1])
    assert client.delete("/api/v2/experiments/%d/%s/%d" % (rid, sub, sid), headers=_h(world, "alice")).status_code == 204
    assert client.post("/api/v2/experiments/%d/%s" % (rid, sub), json=body,
                       headers=_h(world, "alice", n)).status_code == 404               # it can't be opened any more


# ------------------------------------------------------------------------- other create routes (#103 R37)
import datetime as dt  # noqa: E402


def _twice(client, world, path, body, who="alice"):
    n = str(uuid.uuid4())
    a = client.post(path, json=body, headers=_h(world, who, n))
    b = client.post(path, json=body, headers=_h(world, who, n))
    assert a.status_code == b.status_code == 201, (a.text, b.text)
    assert a.headers["location"] == b.headers["location"]
    c = client.post(path, json=dict(body, **{"x_other": 1}) if "content" not in body else dict(body, content="other"),
                    headers=_h(world, who, n))
    assert c.status_code in (400, 409)                               # never makes a second one under the number
    return a.headers["location"]


def test_a_todo_takes_a_number(client, world, pool):
    _twice(client, world, "/api/v2/todolist", {"content": "RN todo"})
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.todo_items WHERE body = 'RN todo'") == 1


def test_a_compound_takes_a_number(client, world, pool):
    _twice(client, world, "/api/v2/compounds", {"name": "RN compound"})
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.compounds WHERE name = 'RN compound'") == 1


def test_a_group_takes_a_number(client, world, pool):
    _twice(client, world, "/api/v2/teams/%d/teamgroups" % world.teams["A"], {"name": "RN group"}, who="admin")
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.team_groups WHERE name = 'RN group'") == 1


def test_a_booking_takes_a_number(client, world, pool):
    r = client.post("/api/v2/items", json={"title": "RN bookable"}, headers=_h(world, "admin"))
    iid = int(r.headers["location"].rsplit("/", 1)[1])
    assert client.patch("/api/v2/items/%d" % iid, json={"is_bookable": 1}, headers=_h(world, "admin")).status_code == 200
    d = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3)).replace(minute=0, second=0, microsecond=0)
    body = {"start": d.replace(hour=10).isoformat(), "end": d.replace(hour=11).isoformat(), "title": "RN booking"}
    n = str(uuid.uuid4())
    a = client.post("/api/v2/events/%d" % iid, json=body, headers=_h(world, "alice", n))
    b = client.post("/api/v2/events/%d" % iid, json=body, headers=_h(world, "alice", n))
    assert a.status_code == b.status_code == 201, (a.text, b.text) and a.headers["location"] == b.headers["location"]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.events WHERE title = 'RN booking'") == 1


def test_a_team_and_a_user_take_a_number(client, world, pool):
    _twice(client, world, "/api/v2/teams", {"name": "RN team"}, who="sys")
    _twice(client, world, "/api/v2/users", {"firstname": "Rn", "lastname": "Person", "email": "rn.person@example.com"},
           who="sys")
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.teams WHERE name = 'RN team'") == 1
        assert tx.val("SELECT count(*) FROM oap.users WHERE email = 'rn.person@example.com'") == 1


def test_a_storage_unit_and_a_request_action_take_a_number(client, world, pool):
    _twice(client, world, "/api/v2/storage_units", {"name": "RN shelf"}, who="admin")
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.storage_units WHERE name = 'RN shelf'") == 1
    a = client.post("/api/v2/experiments", json={"title": "RN asks"}, headers=_h(world, "alice"))
    rid = int(a.headers["location"].rsplit("/", 1)[1])
    _twice(client, world, "/api/v2/experiments/%d/request_actions" % rid,
           {"target_userid": world.users["bob"], "target_action": 10})
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.request_actions WHERE target_user_id = :u AND state = 1",
                      u=world.users["bob"]) == 1


# ------------------------------------------------------------------------------ files and imports (#103 R37)
def test_an_upload_and_a_replacement_take_a_number(client, world, pool):
    a = client.post("/api/v2/experiments", json={"title": "RN files"}, headers=_h(world, "alice"))
    rid = int(a.headers["location"].rsplit("/", 1)[1])
    n = str(uuid.uuid4())
    path = "/api/v2/experiments/%d/uploads" % rid
    r1 = client.post(path, files={"file": ("a.txt", b"rn bytes")}, headers=_h(world, "alice", n))
    r2 = client.post(path, files={"file": ("a.txt", b"rn bytes")}, headers=_h(world, "alice", n))
    assert r1.status_code == r2.status_code == 201 and r1.headers["location"] == r2.headers["location"]
    r3 = client.post(path, files={"file": ("a.txt", b"other bytes")}, headers=_h(world, "alice", n))
    assert r3.status_code == 409                                       # the file is part of the content
    assert len(client.get(path, headers=_h(world, "alice")).json()) == 1
    up = int(r1.headers["location"].rsplit("/", 1)[1])
    m = str(uuid.uuid4())
    v1 = client.post("%s/%d" % (path, up), files={"file": ("a.txt", b"v2")}, data={"action": "replace"},
                     headers=_h(world, "alice", m))
    v2 = client.post("%s/%d" % (path, up), files={"file": ("a.txt", b"v2")}, data={"action": "replace"},
                     headers=_h(world, "alice", m))
    assert v1.status_code == v2.status_code == 201 and v1.headers["location"] == v2.headers["location"]


def test_an_import_makes_its_records_once_and_a_repeat_counts_only_what_can_still_be_opened(client, world, pool):
    text = b"Title\nRN import one\nRN import two\n"
    n = str(uuid.uuid4())
    r1 = client.post("/api/v2/import", files={"file": ("in.csv", text)}, data={"entity_type": "items"},
                     headers=_h(world, "alice", n))
    r2 = client.post("/api/v2/import", files={"file": ("in.csv", text)}, data={"entity_type": "items"},
                     headers=_h(world, "alice", n))
    assert r1.status_code == r2.status_code == 201 and r1.headers["location"].endswith("/import/2")
    assert r2.headers["location"].endswith("/import/2")
    assert _count(pool, "RN import one") == 1 and _count(pool, "RN import two") == 1
    with pool.tx(readonly=True) as tx:
        one = tx.val("SELECT id FROM oap.records WHERE title = 'RN import one'")
    assert client.delete("/api/v2/items/%d" % one, headers=_h(world, "alice")).status_code == 204
    r3 = client.post("/api/v2/import", files={"file": ("in.csv", text)}, data={"entity_type": "items"},
                     headers=_h(world, "alice", n))
    assert r3.status_code == 201 and r3.headers["location"].endswith("/import/1")
    r4 = client.post("/api/v2/import", files={"file": ("in.csv", b"Title\nRN other\n")}, data={"entity_type": "items"},
                     headers=_h(world, "alice", n))
    assert r4.status_code == 409 and _count(pool, "RN other") == 0


def test_a_history_note_takes_a_number(client, world, pool):
    a = client.post("/api/v2/experiments", json={"title": "RN noted"}, headers=_h(world, "alice"))
    rid = int(a.headers["location"].rsplit("/", 1)[1])
    n = str(uuid.uuid4())
    path = "/api/v2/oap/entries/%d/notes" % rid
    r1 = client.post(path, json={"text": "RN note"}, headers=_h(world, "alice", n))
    r2 = client.post(path, json={"text": "RN note"}, headers=_h(world, "alice", n))
    assert r1.status_code == r2.status_code == 201 and r1.headers["location"] == r2.headers["location"]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'record.note' AND new_value = 'RN note'") == 1
    from oap.audit import verify as V
    with pool.tx(readonly=True) as tx:
        assert V.verify(tx)["ok"]                        # the undone check run leaves the chain whole


def test_every_numbered_route_makes_its_items_in_one_transaction_and_starts_no_job():
    """SEVERAL ITEMS (#103 R37): a numbered request never spans transactions or a job here, so its number, fingerprint
    and every item are saved together, and a repeat can't start a second job. A route that changes that fails here."""
    import ast
    import os
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    found = 0
    for rel in ("oap/api/v2/records.py", "oap/api/v2/files.py", "oap/api/v2/people.py", "oap/api/v2/events.py",
                "oap/api/v2/teams.py", "oap/api/v2/site_admin.py", "oap/api/platform/additions.py",
                "oap/api/platform/ops.py"):
        src = open(os.path.join(repo, rel), encoding="utf-8").read()
        for fn in ast.parse(src).body:
            if not isinstance(fn, ast.FunctionDef):
                continue
            text = ast.get_source_segment(src, fn)
            if "RN.run(" not in text and "RN.create_once(" not in text:
                continue
            found += 1
            assert text.count("c.pool.tx()") == 1, (rel, fn.name)
            assert "enqueue(" not in text, (rel, fn.name)
    assert found >= 17                                # every route the guide lists


def test_queued_mail_takes_a_number(client, world, pool):
    n = str(uuid.uuid4())
    body = {"to": "rn@example.com", "subject": "RN mail", "text": "once"}
    r1 = client.post("/api/v2/oap/mail", json=body, headers=_h(world, "sys", n))
    r2 = client.post("/api/v2/oap/mail", json=body, headers=_h(world, "sys", n))
    assert r1.status_code == r2.status_code == 202 and r1.json() == r2.json()
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.email_outbox WHERE subject = 'RN mail'") == 1


def test_numbers_come_back_with_their_items_from_a_backup(base_params, tmp_path):
    """KEEPING THEM (#103 R37): numbers are backed up and restored with the records, so an item and its number always
    come back together. On a scratch database of its own, through the platform's own backup and restore steps."""
    import sys as _sys
    _sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from test_audit_outside_copy import Fresh
    from fastapi.testclient import TestClient
    from oap import platform_step
    from oap.auth import apikeys
    from oap.main import create_app
    f = Fresh(base_params, tmp_path)
    try:
        apikeys.make_pepper_file(f.cfg.api_key_pepper_file)
        f.cfg.secret_key_file = str(tmp_path / "secret.key")
        CFG.make_secret_key(f.cfg.secret_key_file)
        from conftest import open_write_lock
        f.cfg.write_lock_record_file = str(tmp_path / "write-lock-record.json")
        open_write_lock(f.cfg)                                  # #103 R115: the installation is open for this test
        with f.pool.tx() as tx:
            uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES ('k@example.com', 'K', 'K', "
                         "true) RETURNING id")
            tid = tx.val("INSERT INTO oap.teams (name) VALUES ('K') RETURNING id")
            tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=tid)
            tx.run("INSERT INTO oap.site_config (name, value) VALUES ('read_only', '0') ON CONFLICT DO NOTHING")
            _k, key = apikeys.create(tx, apikeys.read_pepper(f.cfg.api_key_pepper_file), uid, tid, "k", can_write=True)
        h = {"Authorization": key}
        params = f.cfg.db_params()
        shared, keep = tmp_path / "shared", tmp_path / "keep"
        shared.mkdir()
        with TestClient(create_app(f.cfg)) as client:
            kept, later = str(uuid.uuid4()), str(uuid.uuid4())
            assert client.post("/api/v2/experiments", json={"title": "RN kept"}, headers=dict(h, **{H: kept})).status_code == 201
            platform_step.run(params, "backup:rn", str(shared), str(keep))
            assert client.post("/api/v2/experiments", json={"title": "RN later"},
                               headers=dict(h, **{H: later})).status_code == 201
            platform_step.run(params, "restore:rn", str(shared), str(keep))
            platform_step.read_only(params, False)
            with f.pool.tx(readonly=True) as tx:
                assert tx.val("SELECT count(*) FROM oap.records WHERE title = 'RN kept'") == 1
                assert tx.val("SELECT count(*) FROM oap.request_numbers WHERE number = CAST(:n AS uuid)", n=kept) == 1
                assert tx.val("SELECT count(*) FROM oap.records WHERE title = 'RN later'") == 0
                assert tx.val("SELECT count(*) FROM oap.request_numbers WHERE number = CAST(:n AS uuid)", n=later) == 0
            again = client.post("/api/v2/experiments", json={"title": "RN kept"}, headers=dict(h, **{H: kept}))
            assert again.status_code == 201
            with f.pool.tx(readonly=True) as tx:
                assert tx.val("SELECT count(*) FROM oap.records WHERE title = 'RN kept'") == 1
    finally:
        f.close()
