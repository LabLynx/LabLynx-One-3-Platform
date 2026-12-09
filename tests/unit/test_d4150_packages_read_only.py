# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The package routes while read_only is on (work list D.4150; #103 R44, R115 (3)).

R44: while read_only is on, LabLynx OAP refuses every write for a person who isn't write_exempt, except named routes,
among them "the package and Host-report routes that R115 (3) marks 'open', only for sealed Core, Notebook and LabLynx OAP
packages and the two sealed records, with every limit and approval there, so that Core can be installed on a new locked,
read-only LabLynx OAP". Proved here, with read_only on and the write lock off, for a site administrator who isn't
write_exempt:

  * upload, approve, want and the outside-address approval go on for a package and version the Host's checked list of
    the two sealed records names, with listed permissions;
  * another version, a permission the list doesn't allow, an application the list doesn't name, a stored package that
    isn't listed, and an outside address for an application with no package each answer read_only's own 403, say why,
    and change nothing;
  * with no checked list at all, every package write is refused with read_only's answer;
  * with read_only AND the lock on, an unlisted package gets the lock's answer, as before;
  * with read_only off, the routes are as they were (the ordinary checks only).

Runs against this file's own scratch database; touches no live system."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conftest import open_write_lock  # noqa: E402
from oap.packages import sealed_records as SRec  # noqa: E402

from test_packages_api import PACKAGES, approve, host_key, package, upload, uploaded, want  # noqa: E402,F401
from test_write_lock import _lock_now, _refused  # noqa: E402
from test_d4118_checked_list import CORE, CORE_PERMS, LIST, _approve_first_records, _body  # noqa: E402

READ_ONLY = "This is a read-only preview of LabLynx.One 3.x."


def _ro_refused(r):
    return r.status_code == 403 and r.json().get("message") == READ_ONLY


def _set(pool, on):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = :v WHERE name = 'read_only'", v="1" if on else "0")


def _count(pool):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.packages")


@pytest.fixture(scope="module")
def host(host_key):
    return {"Authorization": host_key}


@pytest.fixture(scope="module")
def approved(pool):
    _approve_first_records(pool)


@pytest.fixture
def listed(client, host, approved):
    """The Host's checked list: Core 3.0.0 with CORE_PERMS."""
    r = client.put(LIST, headers=host, json=_body(core="3.0.0"))
    assert r.status_code == 200, r.text


@pytest.fixture
def read_only(pool):
    _set(pool, True)
    try:
        yield
    finally:
        _set(pool, False)


def test_a_listed_package_goes_through_every_route(client, world, pool, listed, read_only):
    r = upload(client, world, package(CORE, "3.0.0", tuple(CORE_PERMS)))
    assert r.status_code == 201, r.text
    pkg = r.json()
    assert approve(client, world, pkg).status_code == 200
    assert want(client, world, CORE, pkg).status_code == 200
    r = client.put("/api/v2/oap/outside-addresses/%s" % CORE, headers=world.h("sys"),
                   json={"address": "https://example.com"})
    assert not _ro_refused(r), r.text      # past read_only: the route's own rules decide the address


@pytest.mark.parametrize("what, data, words", [
    ("another version", (CORE, "3.0.1", tuple(CORE_PERMS)), "isn't a version the two sealed records list"),
    ("a permission more", (CORE, "3.0.0", tuple(CORE_PERMS) + ("api:users.read",)), "api:users.read"),
    ("another application", ("someone-else", "1.0.0", ("api:entries.read",)), "sealed records list"),
])
def test_an_unlisted_upload_answers_read_only_and_keeps_nothing(client, world, pool, listed, read_only, what, data, words):
    before = _count(pool)
    name, version, perms = data
    r = upload(client, world, package(name, version, perms, files={"server/%s.py" % what.replace(" ", "_"): b"x\n"}))
    assert _ro_refused(r), r.text
    assert words in r.json()["description"] and "While read_only is on" in r.json()["description"], r.text
    assert _count(pool) == before


def test_a_stored_unlisted_package_cannot_be_approved_or_wanted(client, world, pool, listed):
    other = uploaded(client, world, CORE, "3.0.2", tuple(CORE_PERMS))
    _set(pool, True)
    try:
        assert _ro_refused(approve(client, world, other))
        assert _ro_refused(want(client, world, CORE, other))
        r = client.put("/api/v2/oap/wanted/%s" % CORE, headers=world.h("sys"), json={"package_id": "x"})
        assert _ro_refused(r) and "named by its id" in r.json()["description"], r.text
        r = client.put("/api/v2/oap/outside-addresses/not-on-record", headers=world.h("sys"),
                       json={"address": "https://example.com"})
        assert _ro_refused(r) and "no package is wanted" in r.json()["description"], r.text
    finally:
        _set(pool, False)


def test_with_no_checked_list_every_package_write_is_refused(client, world, pool, approved):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=SRec.LIST_SETTING)
    _set(pool, True)
    try:
        assert _ro_refused(upload(client, world, package(CORE, "3.0.0", tuple(CORE_PERMS), files={"server/n.py": b"n\n"})))
    finally:
        _set(pool, False)


def test_with_the_lock_on_too_the_lock_answers(client, world, pool, cfg, listed):
    _set(pool, True)
    _lock_now(client, cfg)
    try:
        r = upload(client, world, package(CORE, "3.0.9", tuple(CORE_PERMS)))
        assert _refused(r), r.text
    finally:
        open_write_lock(cfg)
        _set(pool, False)


def test_a_person_who_is_no_administrator_is_still_refused(client, world, listed, read_only):
    r = upload(client, world, package(CORE, "3.0.0", tuple(CORE_PERMS), files={"server/a.py": b"a\n"}), who="alice")
    assert r.status_code == 403 and "site administrator" in r.text, r.text


def test_read_only_off_leaves_the_routes_as_they_were(client, world, listed):
    r = upload(client, world, package("free-while-writable", "1.0.0"))
    assert r.status_code == 201, r.text
