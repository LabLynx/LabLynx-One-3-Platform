# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Host's report route while read_only is on (work list D.4178; #103 R44, R115 (3)).

R44: while read_only is on, LabLynx OAP refuses every write for an account that isn't write_exempt, except named routes,
among them "the package and Host-report routes that R115 (3) marks 'open', only for sealed Core, Entries and LabLynx OAP
packages and the two sealed records, with every limit and approval there, so that Core can be installed on a new locked,
read-only LabLynx OAP". R115 (3) marks the Host's reports 'open'. Proved here, with read_only on, the write lock off and
the Host's key (a limited key, which is never write_exempt: oap/auth/apikeys.py):

  * the Host's report about a package and version the Host's checked list of the two sealed records names is taken;
  * a report about another version, an application the list doesn't name, or with no checked list at all answers
    read_only's own 403, says why, and keeps nothing (the Host keeps it until writes reopen, as before);
  * the route's own check still holds: no one but the Host's key reports;
  * with read_only off the route is as it was.

Runs against this file's own scratch database; touches no live system."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap.api import deps  # noqa: E402
from oap.api.platform import applications  # noqa: E402
from oap.packages import sealed_records as SRec  # noqa: E402

from test_packages_api import REPORTS, host_key, ready  # noqa: E402,F401
from test_d4118_checked_list import CORE, LIST, _approve_first_records, _body  # noqa: E402

READ_ONLY = "This is a read-only preview of LabLynx.One 3.x."


def _ro_refused(r):
    return r.status_code == 403 and r.json().get("message") == READ_ONLY


def _set(pool, on):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = :v WHERE name = 'read_only'", v="1" if on else "0")


def _reports(pool):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.host_reports")


def _report(client, key, app, version, **extra):
    body = {"app": app, "version": version, "sha256": "e" * 64, "action": "install", "result": "ok", "step": "open",
            "reason": "", "left_behind": []}
    body.update(extra)
    return client.post(REPORTS, json=body, headers={"Authorization": key})


@pytest.fixture(scope="module")
def listed(client, pool, host_key):
    _approve_first_records(pool)
    r = client.put(LIST, headers={"Authorization": host_key}, json=_body(core="3.0.0", oap="1.0.0"))
    assert r.status_code == 200, r.text


@pytest.fixture
def read_only(pool):
    _set(pool, True)
    try:
        yield
    finally:
        _set(pool, False)


def test_the_route_is_marked_for_r44(client):
    assert deps.route_lock(applications.report) == "open"
    only = getattr(applications.report, "oap_read_only_only", None)
    assert only is not None and "R44" in only[1]


@pytest.mark.parametrize("app, version", [(CORE, "3.0.0"), ("lablynx-oap", "1.0.0")])
def test_a_report_about_a_listed_package_is_taken(client, pool, host_key, listed, read_only, app, version):
    before = _reports(pool)
    r = _report(client, host_key, app, version)
    assert r.status_code == 201, r.text
    assert r.json()["app"] == app and r.json()["version"] == version
    assert _reports(pool) == before + 1


@pytest.mark.parametrize("app, version, words", [
    (CORE, "3.0.1", "isn't a version the two sealed records list"),
    ("someone-else", "1.0.0", "isn't a version the two sealed records list"),
    (CORE, None, "names the application and the version"),
])
def test_an_unlisted_report_answers_read_only_and_keeps_nothing(client, pool, host_key, listed, read_only, app, version, words):
    before = _reports(pool)
    r = _report(client, host_key, app, version)
    assert _ro_refused(r), r.text
    assert words in r.json()["description"] and "While read_only is on" in r.json()["description"], r.text
    assert _reports(pool) == before


def test_with_no_checked_list_every_report_is_refused(client, pool, host_key, listed):
    with pool.tx() as tx:
        kept = tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=SRec.LIST_SETTING)
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=SRec.LIST_SETTING)
    _set(pool, True)
    try:
        assert _ro_refused(_report(client, host_key, CORE, "3.0.0"))
    finally:
        _set(pool, False)
        with pool.tx() as tx:
            tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=SRec.LIST_SETTING, v=kept)


def test_no_one_but_the_host_reports(client, world, listed, read_only):
    r = client.post(REPORTS, json={"app": CORE, "version": "3.0.0", "action": "install", "result": "ok"},
                    headers=world.h("sys"))
    assert r.status_code == 403 and "Only LabLynx OAP Host reports" in r.text, r.text


def test_read_only_off_leaves_the_route_as_it_was(client, world, pool, host_key, listed):
    pkg = ready(client, world, "free-report-while-writable")
    before = _reports(pool)
    r = _report(client, host_key, "free-report-while-writable", pkg["version"])
    assert r.status_code == 201, r.text
    assert _reports(pool) == before + 1
