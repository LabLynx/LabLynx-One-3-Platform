# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Host's checked list of the two sealed records (work list D.4118; #111 R4, R67 (1) (c), R73 (4); #103 R115 (3)).

The Host reports the fingerprints of the installation's two sealed records and the exact list of the active state they
give (PUT /api/v2/oap/sealed-records/checked-list, PKG-37); LabLynx OAP uses only that list. Proved here:

  * only the Host's key reports it, only with both fingerprints approved here (the setup record's first records, R93
    (12), or a later record accepted through PKG-33 to PKG-36), and a malformed list is refused and changes nothing;
  * each report is one audit entry and replaces the list; no site setting route shows or changes it;
  * X-28's key replacement under the write lock now passes for Core or Entries at a listed version, with its approved
    permissions among those listed, and is refused for any other version or a permission the list doesn't allow;
  * the package routes under the write lock (upload, approve, want, outside address) go on for a listed package and are
    refused with the lock's answer for an unlisted version or an unlisted permission;
  * the route works while the write lock and read_only are on (R115 (3), R44).

Runs against this file's own scratch database; touches no live system."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conftest import open_write_lock  # noqa: E402
from oap.audit import writer as audit  # noqa: E402
from oap.packages import record, sealed_records as SRec  # noqa: E402

from test_packages_api import (PACKAGES, REPORTS, WANTED, approve, host_key, package, upload,  # noqa: E402,F401
                               uploaded, want, wanted_row)
from test_write_lock import _as, _lock_now, _refused, _session  # noqa: E402

LIST = "/api/v2/oap/sealed-records/checked-list"
X28 = "/api/v2/oap/application-keys"
OAP_FP, STACK_FP = "a" * 64, "b" * 64
CORE, ENTRIES = "lxcore", "lxentries"
CORE_PERMS = ["api:entries.read", "api:entries.write"]


def _approve_first_records(pool, oap=OAP_FP, stack=STACK_FP):
    """The setup record's approval of the first records, as the first start writes it once (#103 R93 (12))."""
    with pool.tx() as tx:
        audit.write(tx, audit.Actor(kind="system"), SRec.FIRST_RECORDS_AUDIT, target="setup_record",
                    detail={"oap_fingerprint": oap, "stack_fingerprint": stack, "approved_by": "checker",
                            "approved_at": "2026-12-08T00:00:00Z"})


def _body(core="1.0.0", entries="1.0.0", oap="1.0.0", core_perms=CORE_PERMS, records=None):
    return {"records": records or {"oap": OAP_FP, "stack": STACK_FP},
            "list": [{"app": "lablynx-oap", "version": oap, "manifest_fingerprint": None, "permissions": []},
                     {"app": CORE, "version": core, "manifest_fingerprint": "c" * 64, "permissions": list(core_perms)},
                     {"app": ENTRIES, "version": entries, "manifest_fingerprint": "d" * 64, "permissions": ["api:entries.read"]}]}


def _kept(pool):
    with pool.tx(readonly=True) as tx:
        return SRec.checked_list(tx)


@pytest.fixture(scope="module")
def host(host_key):
    return {"Authorization": host_key}


@pytest.fixture(scope="module")
def approved(pool):
    _approve_first_records(pool)


@pytest.fixture
def reported(client, host, approved):
    r = client.put(LIST, headers=host, json=_body())
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------------------------------------------ the report itself
def test_the_host_reports_the_list_and_it_is_kept_and_audited(client, pool, host, approved):
    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'sealed_record.checked_list'")
    r = client.put(LIST, headers=host, json=_body())
    assert r.status_code == 200, r.text
    assert r.json()["records"] == {"oap": OAP_FP, "stack": STACK_FP}
    assert [e["app"] for e in r.json()["list"]] == sorted([CORE, ENTRIES, "lablynx-oap"])
    assert _kept(pool) == r.json()
    with pool.tx(readonly=True) as tx:
        rows = tx.all("SELECT detail FROM oap.audit_events WHERE category = 'sealed_record.checked_list' ORDER BY id")
        assert len(rows) == before + 1
        d = rows[-1]["detail"]
        assert d["records"] == {"oap": OAP_FP, "stack": STACK_FP} and len(d["list"]) == 3
        assert SRec.listed(tx, CORE, "1.0.0")["permissions"] == CORE_PERMS
        assert SRec.listed(tx, CORE, "1.0.1") is None
    # a second report replaces the first and names what it replaced
    r = client.put(LIST, headers=host, json=_body(core="1.0.1"))
    assert r.status_code == 200, r.text
    with pool.tx(readonly=True) as tx:
        assert SRec.listed(tx, CORE, "1.0.0") is None and SRec.listed(tx, CORE, "1.0.1") is not None
        last = tx.all("SELECT detail FROM oap.audit_events WHERE category = 'sealed_record.checked_list' ORDER BY id DESC LIMIT 1")
        assert last[0]["detail"]["previous"] == {"oap": OAP_FP, "stack": STACK_FP}
    assert client.put(LIST, headers=host, json=_body()).status_code == 200


@pytest.mark.parametrize("who", ["sys", "sys_site", "admin", "alice"])
def test_no_one_but_the_host_reports_it(client, pool, world, approved, who):
    was = _kept(pool)
    r = client.put(LIST, headers=world.h(who), json=_body(core="9.9.9"))
    assert r.status_code == 403, r.text
    assert _kept(pool) == was


def test_a_site_administrators_own_session_cant_report_it(client, pool, cfg, world, approved):
    was = _kept(pool)
    r = _as(client, _session(client, pool, cfg, world, "sys", "C"), "PUT", LIST, _body(core="9.9.9"))
    assert r.status_code == 403, r.text
    assert _kept(pool) == was


def test_a_record_not_approved_here_lists_nothing(client, pool, host, approved):
    was = _kept(pool)
    for recs in ({"oap": "e" * 64, "stack": STACK_FP}, {"oap": OAP_FP, "stack": "e" * 64}):
        r = client.put(LIST, headers=host, json=_body(records=recs))
        assert r.status_code == 409 and "isn't approved" in r.json()["message"], r.text
    assert _kept(pool) == was


def test_a_later_record_accepted_through_the_route_counts_as_approved(client, pool, cfg, world, host, approved):
    """A later 3 stack record approved by one site administrator, handed in by another, and checked by the Host (PKG-33
    to PKG-36) may be reported; until the Host's check, it may not."""
    import base64
    import hashlib
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                     "VALUES ('d4118-sys2@example.com', 'Sys2', 'Test', true, true) RETURNING id")
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, false)", u=uid, t=world.teams["C"])
    world.users["d4118_sys2"] = uid
    data = json.dumps({"kind": "lablynx-one-3-stack-record", "version": "1.0.1", "note": "made up"}).encode()
    fp = hashlib.sha256(data).hexdigest()
    a, b = _session(client, pool, cfg, world, "sys", "C"), _session(client, pool, cfg, world, "d4118_sys2", "C")
    r = _as(client, a, "POST", "/api/v2/oap/sealed-records", {"kind": "stack", "record": base64.b64encode(data).decode(),
                                                            "seal": base64.b64encode(b'{"format": 2}').decode()})
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    assert _as(client, b, "POST", "/api/v2/oap/sealed-records/%d/approval" % rid, {"fingerprint": fp}).status_code == 200
    r = client.put(LIST, headers=host, json=_body(records={"oap": OAP_FP, "stack": fp}))
    assert r.status_code == 409, r.text                                      # approved, not yet checked by the Host
    r = client.post("/api/v2/oap/sealed-records/%d/check" % rid, headers=host, json={"fingerprint": fp, "result": "checked"})
    assert r.status_code == 200, r.text
    r = client.put(LIST, headers=host, json=_body(records={"oap": OAP_FP, "stack": fp}))
    assert r.status_code == 200, r.text
    assert client.put(LIST, headers=host, json=_body()).status_code == 200


BAD = {
    "extra key": lambda b: dict(b, more=1),
    "no list": lambda b: {"records": b["records"]},
    "short fingerprint": lambda b: dict(b, records={"oap": "a" * 63, "stack": STACK_FP}),
    "same fingerprint twice": lambda b: dict(b, records={"oap": OAP_FP, "stack": OAP_FP}),
    "empty list": lambda b: dict(b, list=[]),
    "no LabLynx OAP": lambda b: dict(b, list=b["list"][1:]),
    "a package twice": lambda b: dict(b, list=b["list"] + [b["list"][1]]),
    "unsorted permissions": lambda b: dict(b, list=[b["list"][0], dict(b["list"][1], permissions=CORE_PERMS[::-1]), b["list"][2]]),
    "a bad permission": lambda b: dict(b, list=[b["list"][0], dict(b["list"][1], permissions=["root"]), b["list"][2]]),
    "no package fingerprint": lambda b: dict(b, list=[b["list"][0], dict(b["list"][1], manifest_fingerprint=None), b["list"][2]]),
    "OAP with permissions": lambda b: dict(b, list=[dict(b["list"][0], permissions=["api:entries.read"])] + b["list"][1:]),
    "a loose version": lambda b: dict(b, list=[b["list"][0], dict(b["list"][1], version=">=1.0"), b["list"][2]]),
    "an entry key more": lambda b: dict(b, list=[b["list"][0], dict(b["list"][1], extra=1), b["list"][2]]),
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_a_malformed_list_is_refused_and_changes_nothing(client, pool, host, approved, case):
    was = _kept(pool)
    r = client.put(LIST, headers=host, json=BAD[case](_body()))
    assert r.status_code == 400, (case, r.text)
    assert _kept(pool) == was


def test_no_site_setting_route_shows_or_changes_it(client, pool, world, reported):
    r = client.get("/api/v2/config", headers=world.h("sys"))
    if r.status_code == 200:
        assert SRec.LIST_SETTING not in r.json()
    r = client.patch("/api/v2/config", headers=world.h("sys"), json={SRec.LIST_SETTING: "{}"})
    assert r.status_code in (400, 404, 405), r.text
    assert _kept(pool) == reported


@pytest.mark.parametrize("on", ["locked", "read_only"])
def test_the_host_reports_while_locked_and_while_read_only(client, pool, cfg, host, approved, on):
    if on == "locked":
        _lock_now(client, cfg)
    else:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        r = client.put(LIST, headers=host, json=_body())
        assert r.status_code == 200, r.text
    finally:
        open_write_lock(cfg)
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


# ---------------------------------------------------------------------------- what the list opens: X-28 (R115 (3))
def _ready(client, world, host_key, app, version="1.0.0", permissions=("api:entries.read",)):
    pkg = uploaded(client, world, app, version, permissions)
    assert approve(client, world, pkg).status_code == 200
    assert want(client, world, app, pkg).status_code == 200
    row = wanted_row(client, {"Authorization": host_key}, app)
    base = {"app": app, "version": version, "sha256": pkg["sha256"], "left_behind": []}
    r = client.post(REPORTS, headers={"Authorization": host_key},
                    json=dict(base, action="install", result="ok", step="open", reason="", app_key_ref=row["app_key_ref"]))
    assert r.status_code == 201, r.text
    r = client.post(REPORTS, headers={"Authorization": host_key},
                    json=dict(base, action="update", result="refused", step="key", reason="the key is missing"))
    assert r.status_code == 201, r.text
    return pkg


def test_the_key_replacement_passes_for_a_listed_version_with_listed_permissions(client, pool, cfg, world, host, host_key,
                                                                                  approved):
    core = _ready(client, world, host_key, CORE, "1.0.0", tuple(CORE_PERMS))
    _ready(client, world, host_key, ENTRIES, "2.0.0")                     # Entries runs a version the list doesn't name
    assert client.put(LIST, headers=host, json=_body()).status_code == 200
    with pool.tx(readonly=True) as tx:
        assert record.sealed_listed(tx, CORE, "1.0.0") is True
        assert record.sealed_listed(tx, ENTRIES, "2.0.0") is False
        assert record.sealed_listed(tx, "lablynx-oap", "1.0.0") is False  # LabLynx OAP is never an application here
    _lock_now(client, cfg)
    try:
        s = _session(client, pool, cfg, world, "sys", "C")
        r = _as(client, s, "POST", X28, {"app": CORE, "name": "Core's key, replaced"})
        assert r.status_code == 201 and set(r.json()) == {"id"}, r.text
        r = _as(client, s, "POST", X28, {"app": ENTRIES, "name": "n"})
        assert _refused(r) and "sealed records list" in r.json()["description"], r.text
        # the list now allows Core fewer permissions than were approved: no replacement
        narrower = _body(core_perms=["api:entries.read"])
        assert client.put(LIST, headers=host, json=narrower).status_code == 200
        r = client.post(REPORTS, headers=host, json={"app": CORE, "version": "1.0.0", "sha256": core["sha256"], "left_behind": [],
                                                    "action": "update", "result": "refused", "step": "key", "reason": "again"})
        assert r.status_code == 201, r.text
        r = _as(client, s, "POST", X28, {"app": CORE, "name": "n"})
        assert _refused(r), r.text
    finally:
        open_write_lock(cfg)
        assert client.put(LIST, headers=host, json=_body()).status_code == 200


# ------------------------------------------------------------------- what the list opens: the package routes (R115 (3))
def test_the_package_routes_under_the_lock_go_on_only_for_listed_packages(client, pool, cfg, world, host, approved):
    assert client.put(LIST, headers=host, json=_body(core="3.0.0")).status_code == 200
    _lock_now(client, cfg)
    try:
        # upload: a listed version with listed permissions goes on; another version, or a permission more, doesn't
        r = upload(client, world, package(CORE, "3.0.0", tuple(CORE_PERMS)))
        assert r.status_code == 201, r.text
        listed = r.json()
        r = upload(client, world, package(CORE, "3.0.1", tuple(CORE_PERMS)))
        assert _refused(r) and "isn't a version the two sealed records list" in r.json()["description"], r.text
        r = upload(client, world, package(CORE, "3.0.0", ("api:entries.read", "api:entries.write", "api:users.read"),
                                          files={"server/x.py": b"x\n"}))
        assert _refused(r) and "api:users.read" in r.json()["description"], r.text
        r = upload(client, world, package("someone-else", "1.0.0"))
        assert _refused(r), r.text
        # approve and want: the listed package goes on
        assert approve(client, world, listed).status_code == 200
        assert want(client, world, CORE, listed).status_code == 200
        # an outside address for an application not on the record is refused
        r = client.put("/api/v2/oap/outside-addresses/not-on-record", headers=world.h("sys"),
                       json={"address": "https://example.com"})
        assert _refused(r), r.text
    finally:
        open_write_lock(cfg)
    # unlisted packages stored before the lock: approving or wanting them while locked is refused
    other = uploaded(client, world, CORE, "3.0.2", tuple(CORE_PERMS))
    _lock_now(client, cfg)
    try:
        assert _refused(approve(client, world, other))
        assert _refused(want(client, world, CORE, other))
    finally:
        open_write_lock(cfg)


def test_with_no_list_every_package_route_is_refused_under_the_lock(client, pool, cfg, world):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=SRec.LIST_SETTING)
    _lock_now(client, cfg)
    try:
        assert _refused(upload(client, world, package(CORE, "1.0.0", tuple(CORE_PERMS))))
    finally:
        open_write_lock(cfg)


def test_the_lock_off_leaves_the_package_routes_as_they_were(client, world):
    r = upload(client, world, package("free-app", "1.0.0"))
    assert r.status_code == 201, r.text
