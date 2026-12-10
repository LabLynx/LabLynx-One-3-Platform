# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""Read-only mode refuses EVERY write route, not only the ones a test names: each POST, PATCH, PUT and
DELETE route the application answers under /api/v2, read from its own route table, answers 403 with
the read-only message for a person who is not write-exempt, and nothing is written (the audit log,
which every accepted write adds to, does not grow). The routes that are not writes of data are the
stated exceptions: the session (sign out, switch team) and the two routes marked as reads.
A write-exempt person is not refused by the read-only rule on the same routes."""
import re

import pytest

READ_ONLY = "This is a read-only preview of LabLynx.One 3.x."
WRITES = ("POST", "PATCH", "PUT", "DELETE")
NOT_DATA_WRITES = {"/api/v2/oap/session", "/api/v2/oap/session/activity",   # the signal moves only the idle clock (#103 R42)
                   "/api/v2/oap/installation-write-lock",   # Core's credential alone; read_only allows it (#103 R115 (8))
                   # ending a session works on a read-only installation, for a person and for a site administrator
                   # (#103 R96 (1)); tests/unit/test_r96_admin_sessions.py proves it
                   "/api/v2/oap/sessions", "/api/v2/oap/sessions/{handle}", "/api/v2/oap/users/{user}/sessions",
                   "/api/v2/oap/users/{user}/sessions/{handle}",
                   # the two sealed records' route (R44, R115 (3)): each checks its own permission and changes no customer
                   # record; tests/unit/test_sealed_records.py proves each works under read_only and refuses everyone else
                   "/api/v2/oap/sealed-records", "/api/v2/oap/sealed-records/{record_id}/approval",
                   "/api/v2/oap/sealed-records/{record_id}/check",
                   # and the Host's checked list of them (#111 R67 (1) (c)); tests/unit/test_d4118_checked_list.py proves it
                   "/api/v2/oap/sealed-records/checked-list"}
# X-28 (POST /api/v2/oap/application-keys) is NOT an exception: R44 allows it only to replace Core's or Entries' own key as
# R115 (3) says, so the plain request this file sends is still refused with read_only's answer and writes nothing, and
# tests/unit/test_d4119_x28_read_only.py proves the one use it allows.
# the access-grant routes work on a read-only installation (#103 R44, R114 (8)); tests/unit/test_access_grants.py proves it
NOT_DATA_WRITES = NOT_DATA_WRITES | {"/api/v2/oap/access-grants", "/api/v2/oap/access-grants/{grant_id}/approval",
                                     "/api/v2/oap/access-grants/{grant_id}/end"}
# The package routes R115 (3) marks 'open' (#103 R44, work list D.4150): read_only lets them reach their own checks, which
# allow only the sealed packages the two sealed records list; tests/unit/test_d4150_packages_read_only.py proves the one use
# they allow. The plain request this file sends from a person who is no site administrator is still refused (403, by the
# route's own permission) and writes nothing.
OWN_CHECK_UNDER_READ_ONLY = {("POST", "/api/v2/oap/packages"), ("POST", "/api/v2/oap/packages/{package_id}/approve"),
                             ("PUT", "/api/v2/oap/wanted/{app}"), ("PUT", "/api/v2/oap/outside-addresses/{app}"),
                             # and the Host-report route, only for reports about those packages (D.4178);
                             # tests/unit/test_d4178_reports_read_only.py proves it, and only the Host's key reports
                             ("POST", "/api/v2/oap/reports")}
SAMPLE = {"kind": "experiments", "lookup": "experiments_status", "links": "experiments_links",
          "ownkind": "entries", "ownlookup": "entries_status"}     # by convertor, else by name


def _routes(routes):
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:
            yield from _routes(inner.routes)
        else:
            yield r


def _write_routes(app):
    out = []
    for r in _routes(app.routes):
        path = getattr(r, "path", "") or ""
        if not path.startswith("/api/v2"):
            continue
        if path in NOT_DATA_WRITES or getattr(getattr(r, "endpoint", None), "oap_reads_only", False):
            continue
        for m in sorted(getattr(r, "methods", None) or ()):
            if m in WRITES:
                out.append((m, path))
    return out


def _concrete(path, rid):
    def sub(match):
        name = match.group(2) or match.group(1)
        return SAMPLE.get(name, str(rid))
    return re.sub(r"\{(\w+)(?::(\w+))?\}", sub, path)


@pytest.fixture(scope="module")
def rec(client, world):
    r = client.post("/api/v2/experiments", json={"title": "every write route"}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


@pytest.fixture
def read_only(pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        yield
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


def test_there_are_many_write_routes_to_check(client):
    assert len(_write_routes(client.app)) > 80


def test_every_write_route_is_refused_under_read_only_and_writes_nothing(client, world, pool, rec, read_only):
    with pool.tx() as tx:
        before = tx.val("SELECT count(*) FROM oap.audit_events")
    wrong = []
    for method, path in _write_routes(client.app):
        r = client.request(method, _concrete(path, rec), json={}, headers=world.h("alice"))
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        if (method, path) in OWN_CHECK_UNDER_READ_ONLY:
            if r.status_code != 403:
                wrong.append((method, path, r.status_code, r.text[:120]))
        elif r.status_code != 403 or body.get("message") != READ_ONLY:
            wrong.append((method, path, r.status_code, r.text[:120]))
    assert not wrong, wrong
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events") == before


def test_a_write_exempt_person_is_not_refused_by_the_read_only_rule(client, world, pool, rec, read_only):
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET write_exempt = true WHERE id = :u", u=world.users["alice"])
    try:
        refused = []
        for method, path in _write_routes(client.app):
            r = client.request(method, _concrete(path, rec), json={}, headers=world.h("alice"))
            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            if r.status_code == 403 and body.get("message") == READ_ONLY:
                refused.append((method, path))
        assert not refused, refused
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET write_exempt = false WHERE id = :u", u=world.users["alice"])
