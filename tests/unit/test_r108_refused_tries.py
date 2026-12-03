# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Refused tries are recorded, separately and safely (#103 R108).

(1) A refused key or session, a closed route, a record the person can't open and a read refused because R107 (4) could not
record it each leave a try in oap.refused_tries. (2) A row holds the credential's number, the route template, the kind, the
time and the team, never a secret, search words or contents, and a record that does not exist and one the person can't open
are kept the same. (3) Batches are grouped and counted, counts add up across batches, new groups per minute are capped with
one counted overflow group, and a group that can't be saved still leaves the request refused with an alarm. (4) A refused try
adds nothing to oap.audit_events or R107's entries. (5) The platform's account can only add; the protected role removes, and
only what is older than the client's chosen time; keeping has no automatic end.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import datetime as dt
import os

import pytest

from oap.audit import access, refused
from oap.api import deps

from test_access_recording import ENTRIES, _fail, sealed  # noqa: F401  (sealed is a fixture)
from test_charter_v11_gaps import _top
from test_write_lock import PATH, _core, _lock_now, locked  # noqa: F401  (locked is a fixture)

UTC = dt.timezone.utc


def _all(pool):
    with pool.tx() as tx:
        return [dict(r) for r in tx.all("SELECT * FROM oap.refused_tries ORDER BY id")]


def _mine(pool, top):
    return [r for r in _all(pool) if r["id"] > top]


def _top_id(pool):
    with pool.tx() as tx:
        return tx.val("SELECT coalesce(max(id), 0) FROM oap.refused_tries")


def _audit_top(pool):
    return _top(pool)


def test_an_unknown_key_is_a_refused_try_by_source_and_never_holds_the_key(client, pool):
    top, atop = _top_id(pool), _audit_top(pool)
    secret = "NOT-A-KEY-x9q8z7-secret"
    r = client.get("/api/v2/teams", headers={"Authorization": secret})
    assert r.status_code == 401
    rows = _mine(pool, top)
    assert len(rows) == 1
    row = rows[0]
    assert (row["who_kind"], row["kind"], row["route"], row["n"]) == ("source", refused.KIND_UNKNOWN_CREDENTIAL, "GET /api/v2/teams", 1)
    assert secret not in " ".join(str(v) for v in row.values())
    assert _audit_top(pool) == atop            # (4) nothing in the audit chain


def test_a_refused_signed_in_person_is_kept_by_their_number_and_route_template(sealed, pool, world):
    top = _top_id(pool)
    r = sealed.client.get("%s/%d" % (ENTRIES, sealed.entry), headers=world.h("bea"))
    assert r.status_code in (403, 404)
    rows = _mine(pool, top)
    assert len(rows) == 1 and rows[0]["kind"] == refused.KIND_NOT_OPENABLE
    key_id = rows[0]["who_ref"]
    assert rows[0]["who_kind"] == "key" and key_id.isdigit()
    assert str(sealed.entry) not in rows[0]["route"] and rows[0]["route"].startswith("GET /api/v2/")


def test_no_such_record_and_cant_open_it_are_kept_the_same(sealed, pool, world):
    top = _top_id(pool)
    one = sealed.client.get("%s/%d" % (ENTRIES, sealed.entry), headers=world.h("bea"))
    two = sealed.client.get("%s/%d" % (ENTRIES, 987654), headers=world.h("bea"))
    assert one.status_code in (403, 404) and two.status_code in (403, 404)      # how R65 answers is R65's own check
    rows = _mine(pool, top)
    assert {(r["who_ref"], r["route"], r["kind"]) for r in rows} == {(rows[0]["who_ref"], rows[0]["route"], refused.KIND_NOT_OPENABLE)}
    assert sum(r["n"] for r in rows) == 2                # two batches, one group: the counts add when read


def test_a_closed_route_is_a_refused_try(sealed, pool, world, monkeypatch):
    monkeypatch.delitem(access.ROUTES, "GET /api/v2/{kind}/{rec_id}")
    top = _top_id(pool)
    r = sealed.client.get("%s/%d" % (ENTRIES, sealed.entry), headers=world.h("alice"))
    assert r.status_code == 403 and r.json()["message"] == deps.CLOSED_UNRECORDED
    assert [x["kind"] for x in _mine(pool, top)] == [refused.KIND_CLOSED_ROUTE]


def test_a_read_refused_because_it_could_not_be_recorded_is_a_refused_try(sealed, pool, world, monkeypatch):
    top = _top_id(pool)
    _fail(monkeypatch)
    assert sealed.client.get("%s/%d" % (ENTRIES, sealed.entry), headers=world.h("alice")).status_code == 503
    rows = _mine(pool, top)
    assert [x["kind"] for x in rows] == [refused.KIND_NOT_RECORDED] and rows[0]["who_kind"] == "key"


def test_a_good_read_and_a_refused_one_leave_the_right_stores(sealed, pool, world):
    top, atop = _top_id(pool), _audit_top(pool)
    assert sealed.client.get("%s/%d" % (ENTRIES, sealed.entry), headers=world.h("alice")).status_code == 200
    assert _mine(pool, top) == []                                # a read that worked is not a refused try
    assert _audit_top(pool) > atop                               # it is an R107 entry


def test_groups_add_up_across_batches_and_overflow_is_one_counted_group(pool, cfg):
    cfg.refused_groups_per_minute = 2
    now = dt.datetime(2031, 1, 1, 12, 30, 5, tzinfo=UTC)
    try:
        for i, route in enumerate(("GET /a", "GET /b", "GET /a", "GET /c", "GET /d", "GET /a", "GET /c")):
            assert refused.record(pool, cfg, who_kind="key", who_ref=7, route=route, kind=refused.KIND_NOT_OPENABLE,
                                  now=now + dt.timedelta(seconds=i))
        with pool.tx() as tx:
            got = {(g["route"], g["overflow"]): g for g in refused.groups(tx, since=now.replace(second=0))}
        assert got[("GET /a", False)]["n"] == 3                         # three batches, one group, counts added
        assert got[("GET /a", False)]["first_at"] == now and got[("GET /a", False)]["last_at"] == now + dt.timedelta(seconds=5)
        assert got[("GET /b", False)]["n"] == 1
        assert ("GET /c", False) not in got and ("GET /d", False) not in got      # past the cap of two new groups
        assert got[("overflow", True)]["n"] == 3                        # c, d and c again: none lost without a count
    finally:
        cfg.refused_groups_per_minute = 200


def test_a_group_that_cant_be_saved_still_refuses_and_raises_the_alarm(client, pool, monkeypatch):
    before = refused.not_saved
    real = refused._save

    def broken(*a, **k):
        raise RuntimeError("the store is not writable")
    monkeypatch.setattr(refused, "_save", broken)
    r = client.get("/api/v2/teams", headers={"Authorization": "nope-1"})
    assert r.status_code == 401 and refused.not_saved == before + 1        # still refused, and counted
    assert "oap_refused_not_saved_total %d" % (before + 1) in client.get("/metrics").text
    monkeypatch.setattr(refused, "_save", real)
    top = _top_id(pool)
    assert client.get("/api/v2/teams", headers={"Authorization": "nope-2"}).status_code == 401
    assert sum(r["n"] for r in _mine(pool, top)) == 2                      # the one that failed rides with the next save
    assert refused._unsaved == []


def test_the_platforms_account_can_only_add(pool):
    refused.record(pool, None, who_kind="source", who_ref="203.0.113.9", route="GET /x", kind=refused.KIND_PERMISSION)
    for sql in ("UPDATE oap.refused_tries SET n = 99", "DELETE FROM oap.refused_tries", "TRUNCATE oap.refused_tries"):
        with pytest.raises(Exception, match="add-only"):
            with pool.tx() as tx:
                tx.run(sql)
    assert _all(pool)


def test_only_the_protected_role_removes_and_only_after_the_chosen_time(pool, cfg, base_params):
    import dataclasses
    from oap import cli, db
    now = dt.datetime.now(UTC)
    refused.record(pool, cfg, who_kind="source", who_ref="198.51.100.1", route="GET /keep", kind=refused.KIND_PERMISSION)
    count = len(_all(pool))
    assert count >= 1
    assert cli.refused_remove(cfg, pool=pool, now=now) == {"removed": 0, "kept_why": "no end chosen"}   # no time chosen: never
    cfg.refused_keep_days = 1
    try:
        with pytest.raises(Exception, match="add-only"):
            cli.refused_remove(cfg, pool=pool, now=now + dt.timedelta(days=5))     # the platform's own account can't remove
        assert len(_all(pool)) == count
        # the protected role, made for this test in this test's own cluster
        admin = db.connect(dict(base_params, database=cfg.db_params()["database"]))
        try:
            admin.run("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'oap_refused_remover') THEN "
                      "CREATE ROLE oap_refused_remover LOGIN; END IF; END $$")
            admin.run("GRANT USAGE ON SCHEMA oap TO oap_refused_remover")
            admin.run("GRANT SELECT, DELETE ON oap.refused_tries TO oap_refused_remover")
        finally:
            admin.close()
        url = cfg.database_url.replace("postgresql:///", "postgresql://oap_refused_remover@/")
        if "?" not in url:
            url += "?host=" + os.path.dirname(cfg.db_params()["unix_sock"])
        cfg.refused_remover_url = url
        assert cli.refused_remove(cfg, now=now) == {"removed": 0}                   # nothing is older than a day yet
        out = cli.refused_remove(cfg, now=now + dt.timedelta(days=5))               # five days on, everything is
        assert out["removed"] == count and _all(pool) == []
    finally:
        cfg.refused_keep_days = 0
        cfg.refused_remover_url = ""


def test_a_request_the_write_lock_refuses_is_a_refused_try_for_every_credential(client, pool, world, locked):
    top = _top_id(pool)
    r = client.post("/api/v2/experiments", headers=world.h("alice"), json={"title": "locked?"})
    assert r.status_code == 403
    rows = _mine(pool, top)
    assert [x["kind"] for x in rows] == [refused.KIND_WRITE_LOCK] and rows[0]["who_kind"] == "key"
    assert rows[0]["route"] == "POST /api/v2/{kind:kind}"


def test_a_refused_set_of_the_write_lock_is_a_refused_try(client, pool, cfg, world):
    from conftest import open_write_lock
    top = _top_id(pool)
    r = client.put(PATH, headers=_core(cfg), json={"writes_until": "now", "number": "an old number"})
    assert r.status_code == 403
    assert [x["kind"] for x in _mine(pool, top)] == [refused.KIND_WRITE_LOCK_SET]
    open_write_lock(cfg)
