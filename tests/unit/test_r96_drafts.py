# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R96 (2): unsaved work kept on the server. Private to the person and the record, no record version, never
someone else's edit, a conflict shown, removed on save or discard, a retention setting with no automatic end, and
back only to the same person while they can open the record. Runs against this file's own scratch database; touches no
live system."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap.auth import apikeys, sessions  # noqa: E402
from oap.worker import handlers  # noqa: E402

TEXT = "patient 4471 unsaved note SECRET-DRAFT-TEXT"


def _entry(client, world, who="alice", title="A record with a draft"):
    r = client.post("/api/v2/experiments", json={"title": title}, headers=world.h(who))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rstrip("/").rsplit("/", 1)[-1])


def _path(rec):
    return "/api/v2/oap/entries/%d/draft" % rec


def _put(client, world, rec, who="alice", content=None, **extra):
    return client.put(_path(rec), json=dict({"content": content or {"body": TEXT}}, **extra), headers=world.h(who))


def _rows(pool):
    with pool.tx() as tx:
        return tx.val("SELECT count(*) FROM oap.drafts")


def test_a_person_keeps_reads_and_discards_their_own_draft(client, world, pool):
    rec = _entry(client, world)
    r = _put(client, world, rec)
    assert r.status_code == 200, r.text
    assert set(r.json()) == {"kind", "id", "saved_at", "started_at", "base_modified_at", "conflict"}
    assert r.json()["conflict"] is False and r.json()["id"] == rec
    got = client.get(_path(rec), headers=world.h("alice"))
    assert got.status_code == 200 and got.json()["content"] == {"body": TEXT}
    assert _put(client, world, rec, content={"body": "second"}).status_code == 200
    assert client.get(_path(rec), headers=world.h("alice")).json()["content"] == {"body": "second"}
    assert _rows(pool) == 1                               # one draft for a person and a record
    assert client.delete(_path(rec), headers=world.h("alice")).json() == {"discarded": 1}
    assert client.delete(_path(rec), headers=world.h("alice")).json() == {"discarded": 0}
    assert client.get(_path(rec), headers=world.h("alice")).status_code == 404


def test_a_draft_is_private_to_the_person_and_never_in_a_record_read_or_search(client, world, pool):
    rec = _entry(client, world, title="Plain title")
    assert _put(client, world, rec).status_code == 200
    # someone who can read the record: no draft of their own, and no way to see or touch alice's
    assert client.get(_path(rec), headers=world.h("bob")).status_code == 404
    assert client.delete(_path(rec), headers=world.h("bob")).json() == {"discarded": 0}
    assert client.get(_path(rec), headers=world.h("alice")).status_code == 200      # bob's delete took nothing
    assert _put(client, world, rec, who="bob").status_code == 403                    # no right to change it
    # reading and searching anywhere never carries the text
    for who in ("alice", "bob", "admin", "sys"):
        for url in ("/api/v2/experiments/%d" % rec, "/api/v2/experiments?q=SECRET-DRAFT-TEXT", "/api/v2/experiments",
                    "/api/v2/oap/entries/%d/changelog" % rec, "/api/v2/experiments/%d/revisions" % rec):
            r = client.get(url, headers=world.h(who))
            assert "SECRET-DRAFT-TEXT" not in r.text, (who, url)
    q = client.post("/api/v2/oap/query", json={"from": "experiments", "select": ["id", "title"]}, headers=world.h("alice"))
    assert "SECRET-DRAFT-TEXT" not in q.text


def test_saving_a_draft_makes_no_version_no_change_and_does_not_move_the_session(client, world, pool, cfg):
    rec = _entry(client, world)
    before = client.get("/api/v2/experiments/%d" % rec, headers=world.h("alice")).json()
    with pool.tx() as tx:
        audit_top = tx.val("SELECT coalesce(max(id), 0) FROM oap.audit_events")
        revs = tx.val("SELECT count(*) FROM oap.revisions")
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users["alice"], world.teams["A"])
    jar = {sessions.cookie_name(cfg): cookie}
    tok = client.get("/api/v2/oap/session", cookies=jar).json()["csrf_token"]
    with pool.tx() as tx:
        idle = tx.val("SELECT expires_at FROM oap.sessions WHERE id_hash = :h", h=sessions.hash_cookie(cookie))
    r = client.put(_path(rec), json={"content": {"body": "x" * 5000}}, cookies=jar, headers={"X-CSRF-Token": tok})
    assert r.status_code == 200, r.text
    after = client.get("/api/v2/experiments/%d" % rec, headers=world.h("alice")).json()
    assert after["modified_at"] == before["modified_at"] and after["body"] == before["body"]
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.revisions") == revs
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE id > :i AND record_id = :r AND category LIKE 'record.%%'",
                      i=audit_top, r=rec) == 0
        assert tx.val("SELECT expires_at FROM oap.sessions WHERE id_hash = :h", h=sessions.hash_cookie(cookie)) == idle


def test_a_change_by_someone_else_shows_as_a_conflict_and_nothing_is_overwritten(client, world, pool):
    rec = _entry(client, world)
    perm = json.dumps({"base": 20, "teams": [], "users": [world.users["bob"]], "teamgroups": []})
    assert client.patch("/api/v2/experiments/%d" % rec, json={"canwrite": perm}, headers=world.h("alice")).status_code == 200
    assert _put(client, world, rec, who="alice", content={"body": "alice's draft"}).json()["conflict"] is False
    assert client.patch("/api/v2/experiments/%d" % rec, json={"body": "<p>bob's edit</p>"},
                        headers=world.h("bob")).status_code == 200
    got = client.get(_path(rec), headers=world.h("alice")).json()
    assert got["conflict"] is True and got["content"] == {"body": "alice's draft"}      # her text kept as she left it
    assert "bob's edit" in client.get("/api/v2/experiments/%d" % rec, headers=world.h("alice")).json()["body"]
    listed = client.get("/api/v2/oap/drafts", headers=world.h("alice")).json()
    assert [(d["id"], d["conflict"]) for d in listed if d["id"] == rec] == [(rec, True)]
    # bob's own draft is separate from alice's
    assert _put(client, world, rec, who="bob", content={"body": "bob's draft"}).status_code == 200
    assert client.get(_path(rec), headers=world.h("alice")).json()["content"] == {"body": "alice's draft"}


def test_a_draft_is_removed_when_the_record_is_saved_and_only_that_persons(client, world, pool):
    rec = _entry(client, world)
    perm = json.dumps({"base": 20, "teams": [], "users": [world.users["bob"]], "teamgroups": []})
    client.patch("/api/v2/experiments/%d" % rec, json={"canwrite": perm}, headers=world.h("alice"))
    _put(client, world, rec, who="alice")
    _put(client, world, rec, who="bob", content={"body": "b"})
    assert client.patch("/api/v2/experiments/%d" % rec, json={"title": "Saved"}, headers=world.h("alice")).status_code == 200
    assert client.get(_path(rec), headers=world.h("alice")).status_code == 404
    assert client.get(_path(rec), headers=world.h("bob")).status_code == 200


def test_it_returns_only_to_the_same_person_while_they_can_open_the_record(client, world, pool):
    rec = _entry(client, world, who="bob")
    both = json.dumps({"base": 20, "teams": [], "users": [world.users["alice"]], "teamgroups": []})
    only_bob = json.dumps({"base": 10, "teams": [], "users": [], "teamgroups": []})
    assert client.patch("/api/v2/experiments/%d" % rec, json={"canread": both, "canwrite": both},
                        headers=world.h("bob")).status_code == 200
    assert _put(client, world, rec, who="alice").status_code == 200
    assert client.get("/api/v2/oap/drafts", headers=world.h("alice")).json()[0]["id"] == rec
    assert client.patch("/api/v2/experiments/%d" % rec, json={"canread": only_bob, "canwrite": only_bob},
                        headers=world.h("bob")).status_code == 200
    assert client.get(_path(rec), headers=world.h("alice")).status_code == 404
    assert rec not in [d["id"] for d in client.get("/api/v2/oap/drafts", headers=world.h("alice")).json()]
    assert rec not in [d["id"] for d in client.get("/api/v2/oap/drafts", headers=world.h("bob")).json()]
    assert client.patch("/api/v2/experiments/%d" % rec, json={"canread": both, "canwrite": both},
                        headers=world.h("bob")).status_code == 200
    assert client.get(_path(rec), headers=world.h("alice")).json()["content"] == {"body": TEXT}   # still there for her


def test_an_unusable_draft_is_refused_and_an_acting_application_may_not_keep_one(client, world, pool):
    rec = _entry(client, world)
    for bad in ({}, {"content": "text"}, {"content": {}}, {"content": {"body": "x" * 2000001}}, {"content": [1]}):
        assert client.put(_path(rec), json=bad, headers=world.h("alice")).status_code == 400, str(bad)[:40]
    assert client.put(_path(rec), json={"content": {"a": 1}, "base_modified_at": "not a time"},
                      headers=world.h("alice")).status_code == 400
    assert client.get("/api/v2/oap/nothing/1/draft", headers=world.h("alice")).status_code in (400, 404)
    assert client.put(_path(9999999), json={"content": {"a": 1}}, headers=world.h("alice")).status_code == 404


def _purge(pool, cfg):
    class Ctx:
        pass
    ctx = Ctx()
    ctx.pool = pool
    return handlers.sessions_cleanup(ctx, None)["drafts_removed"]


def _age(pool, days):
    with pool.tx() as tx:
        tx.run("UPDATE oap.drafts SET updated_at = now() - make_interval(days => :d)", d=days)


def _setting(client, world, value):
    r = client.patch("/api/v2/config", json={"draft_retention_days": value}, headers=world.h("sys"))
    assert r.status_code == 200, r.text


def test_abandoned_drafts_have_no_automatic_end_until_the_lab_sets_one(client, world, pool, cfg):
    rec = _entry(client, world)
    _put(client, world, rec)
    _age(pool, 4000)
    assert client.get("/api/v2/config", headers=world.h("sys")).json()["draft_retention_days"] == "0"
    assert _purge(pool, cfg) == 0 and _rows(pool) >= 1           # no setting: kept however old
    assert client.patch("/api/v2/config", json={"draft_retention_days": "soon"}, headers=world.h("sys")).status_code == 400
    _setting(client, world, "30")
    try:
        _age(pool, 29)
        assert _purge(pool, cfg) == 0
        _age(pool, 31)
        assert _purge(pool, cfg) >= 1
        assert client.get(_path(rec), headers=world.h("alice")).status_code == 404
    finally:
        _setting(client, world, "0")
