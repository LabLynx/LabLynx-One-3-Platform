# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""X-28 while the installation write lock is on (#103 R115 (3) (i), (ii); the 1.x promise's listed change "X-28's
answer with no key for R115 (3)'s replacement", R91 (3)).

While the lock is on, POST /api/v2/oap/application-keys does one thing only: a site administrator, in their own
signed-in session, replaces Core's or Entries' application key after the Host's latest report since that key says
it is missing or refused. In one transaction every earlier key of the application ends, one key is made with the same
scope, the audit entry is saved and the key is sealed on the wanted row, so only the Host gets it. The answer is {id}
alone: no key. Every other use answers the lock's 403, is a refused try and changes nothing.

Whether an application is Core or Entries at a version the two sealed records list comes from the Host's checked
list of those records (#111 R67 (1) (c), PKG-37): until the Host reports one, record.sealed_listed lists nothing, and a
test here pins that. The tests of the replacement itself stand in for that list with monkeypatch;
tests/unit/test_d4118_checked_list.py proves the replacement with a real reported list.

Runs against this file's own scratch database; touches no live system."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conftest import open_write_lock  # noqa: E402
from oap.api import deps  # noqa: E402
from oap.packages import record  # noqa: E402

from test_packages_api import REPORTS, approve, host_key, uploaded, want, wanted_row  # noqa: E402,F401  (host_key is a fixture)
from test_write_lock import _as, _lock_now, _refused, _session  # noqa: E402

X28 = "/api/v2/oap/application-keys"


def _ready(client, world, host_key, app):
    """An application approved and wanted, its first key taken by the Host and reported, then reported as refused."""
    pkg = uploaded(client, world, app, "1.0.0", ("api:entries.read",))
    assert approve(client, world, pkg).status_code == 200
    assert want(client, world, app, pkg).status_code == 200
    row = wanted_row(client, {"Authorization": host_key}, app)
    first = row["app_key"]
    base = {"app": app, "version": "1.0.0", "sha256": pkg["sha256"], "left_behind": []}
    r = client.post(REPORTS, headers={"Authorization": host_key},
                    json=dict(base, action="install", result="ok", step="open", reason="", app_key_ref=row["app_key_ref"]))
    assert r.status_code == 201, r.text
    assert not wanted_row(client, {"Authorization": host_key}, app).get("app_key")
    return pkg, first, base


def _key_gone(client, host_key, base, result="refused"):
    r = client.post(REPORTS, headers={"Authorization": host_key},
                    json=dict(base, action="update", result=result, step="key", reason="the application's key is missing"))
    assert r.status_code == 201, r.text


def _live(pool, app):
    with pool.tx(readonly=True) as tx:
        return [r["id"] for r in tx.all(
            "SELECT k.id FROM oap.api_keys k JOIN oap.users u ON u.id = k.user_id WHERE u.email = :e AND k.revoked_at IS NULL",
            e="app-%s@oap-service.invalid" % app)]


@pytest.fixture
def listed(monkeypatch):
    """The two sealed records list every application here (the Host's checked list isn't reported yet)."""
    monkeypatch.setattr(record, "sealed_listed", lambda tx, app, version: True)


def test_the_replacement_answers_its_id_alone_and_only_the_host_gets_the_key(client, pool, cfg, world, host_key, listed):
    _pkg, first, base = _ready(client, world, host_key, "repl-core")
    old = _live(pool, "repl-core")
    assert len(old) == 1
    _key_gone(client, host_key, base)
    _lock_now(client, cfg)
    try:
        s = _session(client, pool, cfg, world, "sys", "C")
        r = _as(client, s, "POST", X28, {"app": "repl-core", "name": "Core's key, replaced"})
        assert r.status_code == 201, r.text
        assert r.json() == {"id": r.json()["id"]} and "key" not in r.json()      # {id} alone: no key in the answer
        assert r.headers.get("cache-control") == "no-store"
        kid = r.json()["id"]
        # Every earlier key ended; one live key, the new one.
        assert _live(pool, "repl-core") == [kid] and kid not in old
        assert client.get("/api/v2/oap/session", headers={"Authorization": first}).status_code == 401
        # Only the Host gets it: sealed on the wanted row, read by the Host's key, never in a site administrator's read.
        new = wanted_row(client, {"Authorization": host_key}, "repl-core")["app_key"]
        assert new and new != first and new.startswith("oap_%d_" % kid)
        assert not wanted_row(client, world.h("sys"), "repl-core").get("app_key")
        assert client.get("/api/v2/oap/session", headers={"Authorization": new}).status_code != 401
        with pool.tx(readonly=True) as tx:
            rows = tx.all("SELECT category, detail::text AS d FROM oap.audit_events WHERE category = 'apikey.replace'")
            everything = tx.val("SELECT string_agg(coalesce(detail::text, '') || coalesce(new_value, ''), ' ') FROM oap.audit_events")
        assert len(rows) == 1 and '"ended": [%d]' % old[0] in rows[0]["d"] and '"api_key_id": %d' % kid in rows[0]["d"]
        assert new not in (everything or "") and new not in r.text
        # Each replacement needs its own report: the same one doesn't count twice.
        again = _as(client, s, "POST", X28, {"app": "repl-core", "name": "again"})
        assert _refused(again) and "missing or refused" in again.json()["description"], again.text
        assert _live(pool, "repl-core") == [kid]
        # A newer report does, and the scope stays the earlier key's.
        _key_gone(client, host_key, base, result="failed")
        r2 = _as(client, s, "POST", X28, {"app": "repl-core", "name": "again"})
        assert r2.status_code == 201 and set(r2.json()) == {"id"}, r2.text
        assert _live(pool, "repl-core") == [r2.json()["id"]]
    finally:
        open_write_lock(cfg)


def test_the_new_key_keeps_the_earlier_scope_and_a_changed_scope_is_refused(client, pool, cfg, world, host_key, listed):
    _pkg, _first, base = _ready(client, world, host_key, "repl-scope")
    with pool.tx() as tx:
        tx.run("UPDATE oap.key_limits SET act_for_scope = 'team' WHERE app = 'repl-scope' AND role = 'application'")
    _key_gone(client, host_key, base)
    _lock_now(client, cfg)
    try:
        s = _session(client, pool, cfg, world, "sys", "C")
        before = _live(pool, "repl-scope")
        r = _as(client, s, "POST", X28, {"app": "repl-scope", "name": "n", "scope": "site"})
        assert _refused(r) and "scope" in r.json()["description"], r.text
        assert _live(pool, "repl-scope") == before
        r = _as(client, s, "POST", X28, {"app": "repl-scope", "name": "n", "scope": "team"})
        assert r.status_code == 201, r.text
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT act_for_scope FROM oap.key_limits WHERE api_key_id = :k", k=r.json()["id"]) == "team"
    finally:
        open_write_lock(cfg)


@pytest.mark.parametrize("case", ["api key", "site key", "not a site administrator", "permissions", "other field",
                                  "not on the record", "no report", "report then ok"])
def test_every_other_use_while_locked_answers_the_lock_and_changes_nothing(client, pool, cfg, world, host_key, listed, case):
    app = "repl-no-" + case.replace(" ", "-")
    _pkg, _first, base = _ready(client, world, host_key, app)
    if case != "no report":
        _key_gone(client, host_key, base)
    if case == "report then ok":
        r = client.post(REPORTS, headers={"Authorization": host_key},
                        json=dict(base, action="update", result="ok", step="key", reason="it holds its key"))
        assert r.status_code == 201
    before = _live(pool, app)
    body = {"app": app, "name": "n"}
    _lock_now(client, cfg)
    try:
        with pool.tx(readonly=True) as tx:
            tries = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'write_lock.refused'")
        if case == "api key":
            r = client.post(X28, headers=world.h("sys"), json=body)
        elif case == "site key":
            r = client.post(X28, headers=world.h("sys_site"), json=body)
        elif case == "not a site administrator":
            r = _as(client, _session(client, pool, cfg, world, "admin", "A"), "POST", X28, body)
        else:
            s = _session(client, pool, cfg, world, "sys", "C")
            if case == "permissions":
                body["permissions"] = []
            elif case == "other field":
                body["can_write"] = True
            elif case == "not on the record":
                body["app"] = "nobody-wanted-this"
            r = _as(client, s, "POST", X28, body)
        assert _refused(r), (case, r.status_code, r.text)
        why = {"permissions": "approved permissions", "other field": "app, name and scope only", "no report": "missing or refused",
               "report then ok": "missing or refused", "not on the record": "isn't approved on the record"}.get(case, "own signed-in session")
        assert why in r.json()["description"], (case, r.json()["description"])
        assert "key" not in r.json() or r.json().get("key") is None
        assert _live(pool, app) == before
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'write_lock.refused'") == tries + 1
            assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'apikey.replace' AND detail->>'app' = :a",
                          a=app) == 0
    finally:
        open_write_lock(cfg)


def test_until_the_host_reports_the_sealed_records_list_no_replacement_passes(client, pool, cfg, world, host_key):
    """record.sealed_listed lists nothing until the Host's checked list exists (#111 R67 (1) (c)), so the lock stays
    closed to X-28 even for a request that is otherwise a replacement."""
    with pool.tx(readonly=True) as tx:
        assert record.sealed_listed(tx, "repl-unlisted", "1.0.0") is False
    _pkg, _first, base = _ready(client, world, host_key, "repl-unlisted")
    _key_gone(client, host_key, base)
    before = _live(pool, "repl-unlisted")
    _lock_now(client, cfg)
    try:
        r = _as(client, _session(client, pool, cfg, world, "sys", "C"), "POST", X28, {"app": "repl-unlisted", "name": "n"})
        assert _refused(r) and "sealed records" in r.json()["description"], r.text
        assert _live(pool, "repl-unlisted") == before
    finally:
        open_write_lock(cfg)


def test_with_the_lock_off_x28_is_unchanged(client, pool, world, host_key, listed):
    """No replacement while the lock is off: a second key answers 409, and a first key's text is answered once."""
    _pkg, _first, base = _ready(client, world, host_key, "repl-open")
    _key_gone(client, host_key, base)
    r = client.post(X28, headers=world.h("sys"), json={"app": "repl-open", "scope": "team", "name": "n"})
    assert r.status_code == 409, r.text
    r = client.post(X28, headers=world.h("sys"), json={"app": "repl-free", "scope": "team", "name": "n"})
    assert r.status_code == 201 and set(r.json()) == {"id", "key"}, r.text


def test_the_gate_hands_only_a_locked_request_to_the_replacement():
    allowed, _why = deps.KEY_REPLACEMENT_UNDER_LOCK

    class Req:
        class state:
            pass
    assert allowed(Req) is True and Req.state.key_replacement is True
