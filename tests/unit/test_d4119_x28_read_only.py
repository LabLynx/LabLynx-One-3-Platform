# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""X-28 while read_only is on (work list D.4119; #103 R44, R115 (3) (i), (ii)).

R44: while read_only is on, LabLynx OAP refuses every write for a person who isn't write_exempt, except named routes,
among them "X-28 only to replace Core's or Entries' own key as R115 (3) says". Proved here, with the write lock off:

  * a site administrator who isn't write_exempt replaces Core's key while read_only is on, with every limit of R115 (3):
    own signed-in session, an application approved at a version the two sealed records list, the Host's latest report
    since the last key saying it is missing or refused; the answer is {id} alone;
  * every other use of X-28 while read_only is on answers read_only's own 403 and changes nothing: a plain new key, an
    API key, a request with permissions, an application the records don't list, one with no such report;
  * a write_exempt account isn't refused by read_only, so its X-28 is the ordinary one;
  * with read_only off, X-28 is unchanged;
  * the read_only gate hands only a request made while read_only is on to the replacement.

Runs against this file's own scratch database; touches no live system."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap.api import deps  # noqa: E402
from oap.audit import writer as audit  # noqa: E402
from oap.packages import sealed_records as SRec  # noqa: E402

from test_packages_api import REPORTS, approve, host_key, uploaded, want, wanted_row  # noqa: E402,F401
from test_write_lock import _as, _session  # noqa: E402

X28 = "/api/v2/oap/application-keys"
LIST = "/api/v2/oap/sealed-records/checked-list"
READ_ONLY = "This is a read-only preview of LabLynx.One 3.x."
OAP_FP, STACK_FP = "1" * 64, "2" * 64


def _live(pool, app):
    with pool.tx(readonly=True) as tx:
        return [r["id"] for r in tx.all(
            "SELECT k.id FROM oap.api_keys k JOIN oap.users u ON u.id = k.user_id WHERE u.email = :e AND k.revoked_at IS NULL",
            e="app-%s@oap-service.invalid" % app)]


def _ready(client, world, host_key, app, gone=True):
    pkg = uploaded(client, world, app, "1.0.0", ("api:entries.read",))
    assert approve(client, world, pkg).status_code == 200
    assert want(client, world, app, pkg).status_code == 200
    row = wanted_row(client, {"Authorization": host_key}, app)
    base = {"app": app, "version": "1.0.0", "sha256": pkg["sha256"], "left_behind": []}
    r = client.post(REPORTS, headers={"Authorization": host_key},
                    json=dict(base, action="install", result="ok", step="open", reason="", app_key_ref=row["app_key_ref"]))
    assert r.status_code == 201, r.text
    if gone:
        r = client.post(REPORTS, headers={"Authorization": host_key},
                        json=dict(base, action="update", result="refused", step="key", reason="the key is missing"))
        assert r.status_code == 201, r.text
    return pkg


@pytest.fixture(scope="module")
def listed_apps(client, pool, host_key):
    """The Host's checked list names ro-core and ro-noreport at 1.0.0 (and never ro-unlisted)."""
    with pool.tx() as tx:
        audit.write(tx, audit.Actor(kind="system"), SRec.FIRST_RECORDS_AUDIT, target="setup_record",
                    detail={"oap_fingerprint": OAP_FP, "stack_fingerprint": STACK_FP, "approved_by": "checker",
                            "approved_at": "2026-12-08T00:00:00Z"})
    body = {"records": {"oap": OAP_FP, "stack": STACK_FP},
            "list": [{"app": "lablynx-oap", "version": "1.0.0", "manifest_fingerprint": None, "permissions": []},
                     {"app": "ro-core", "version": "1.0.0", "manifest_fingerprint": "3" * 64, "permissions": ["api:entries.read"]},
                     {"app": "ro-noreport", "version": "1.0.0", "manifest_fingerprint": "4" * 64,
                      "permissions": ["api:entries.read"]}]}
    r = client.put(LIST, headers={"Authorization": host_key}, json=body)
    assert r.status_code == 200, r.text


@pytest.fixture
def read_only(pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        yield
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


def _read_only_refused(r):
    return r.status_code == 403 and r.json().get("message") == READ_ONLY


def test_the_key_replacement_passes_while_read_only_is_on(client, pool, cfg, world, host_key, listed_apps):
    _ready(client, world, host_key, "ro-core")
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        _replace_under_read_only(client, pool, cfg, world, host_key)
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


def _replace_under_read_only(client, pool, cfg, world, host_key):
    old = _live(pool, "ro-core")
    s = _session(client, pool, cfg, world, "sys", "C")
    r = _as(client, s, "POST", X28, {"app": "ro-core", "name": "Core's key, replaced under read_only"})
    assert r.status_code == 201 and set(r.json()) == {"id"}, r.json().get("description")   # {id} alone: no key
    kid = r.json()["id"]
    assert _live(pool, "ro-core") == [kid] and kid not in old
    new = wanted_row(client, {"Authorization": host_key}, "ro-core")["app_key"]
    assert new and new.startswith("oap_%d_" % kid) and new not in r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'apikey.replace' AND detail->>'app' = 'ro-core'") == 1
    # the same report doesn't count twice
    again = _as(client, s, "POST", X28, {"app": "ro-core", "name": "again"})
    assert _read_only_refused(again) and "missing or refused" in again.json()["description"], again.text
    assert _live(pool, "ro-core") == [kid]


@pytest.mark.parametrize("case", ["a plain new key", "api key", "permissions", "unlisted", "no report"])
def test_every_other_use_while_read_only_answers_read_only_and_changes_nothing(client, pool, cfg, world, host_key,
                                                                                listed_apps, case):
    app = {"unlisted": "ro-unlisted", "no report": "ro-noreport"}.get(case, "ro-other-" + case.replace(" ", "-"))
    if case != "a plain new key":
        _ready(client, world, host_key, app, gone=case != "no report")
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        before = _live(pool, app)
        q = ("SELECT count(*) FROM oap.audit_events WHERE category IN ('apikey.create', 'apikey.replace') "
             "AND detail->>'app' = :a")
        with pool.tx(readonly=True) as tx:
            n = tx.val(q, a=app)
        body = {"app": app, "name": "n"}
        if case == "a plain new key":
            body["scope"] = "team"
        if case == "permissions":
            body["permissions"] = ["api:entries.read"]
        if case == "api key":
            r = client.post(X28, headers=world.h("sys"), json=body)
        else:
            r = _as(client, _session(client, pool, cfg, world, "sys", "C"), "POST", X28, body)
        assert _read_only_refused(r), (case, r.status_code, r.text)
        assert "key" not in r.json()
        assert _live(pool, app) == before
        with pool.tx(readonly=True) as tx:
            assert tx.val(q, a=app) == n
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


def test_a_write_exempt_account_makes_an_ordinary_key_while_read_only_is_on(client, pool, world, read_only):
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET write_exempt = true WHERE id = :u", u=world.users["sys"])
    try:
        r = client.post(X28, headers=world.h("sys"), json={"app": "ro-exempt", "scope": "team", "name": "n"})
        assert r.status_code == 201 and set(r.json()) == {"id", "key"}, r.text
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET write_exempt = false WHERE id = :u", u=world.users["sys"])


def test_with_read_only_off_x28_is_unchanged(client, world):
    r = client.post(X28, headers=world.h("sys"), json={"app": "ro-free", "scope": "team", "name": "n"})
    assert r.status_code == 201 and set(r.json()) == {"id", "key"}, r.text


def test_the_read_only_gate_marks_the_request_for_the_replacement_and_only_x28_carries_it(client):
    allowed, why = deps.KEY_REPLACEMENT_UNDER_READ_ONLY

    class Req:
        class state:
            pass
    assert allowed(Req) is True and Req.state.key_replacement is True and "R44" in why
    from test_write_lock import _served
    served = _served(client)
    marked = sorted(k for k, ep in served.items() if getattr(ep, "oap_read_only_only", None) is not None)
    # X-28 is the only route with the key replacement's one-use mark; the package routes carry their own (D.4150), and
    # so does the Host-report route (D.4178)
    assert [k for k in marked if served[k].oap_read_only_only == deps.KEY_REPLACEMENT_UNDER_READ_ONLY] == [("POST", X28)]
    assert all(served[k].oap_read_only_only in (deps.KEY_REPLACEMENT_UNDER_READ_ONLY, deps.PACKAGES_UNDER_READ_ONLY,
                                                deps.REPORTS_UNDER_READ_ONLY)
               for k in marked)
