# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An application's permanent ID and its brand name.

A manifest's name is the application's permanent ID. It alone sets the address, the data folder, the approvals and the seal.
A manifest may also carry brand, the name people see: text of 1 to 60 characters, every one printable, with no space at
either end. The platform (oap/packages/manifest.py) and the Host (oap_host/package.py) read it the same way, word for word.

  THE PLATFORM. An upload with a brand is kept, and its row and the application's record (GET /oap/wanted) carry it; a
  package with no brand shows brand null, so a screen shows the ID. A brand that is not such text is refused at upload,
  with the reason. An update whose only change is its brand asks for nothing new, so it needs no new approval, keeps every
  approved permission, and its package.want audit row holds the old and the new brand. A package with another name is a
  different application: it cannot be wanted as an update of this one.

  THE HOST. A sealed package with a brand passes the seal check; a brand that is not such text is refused before anything
  is unpacked. An update whose only change is its brand keeps the application's account, data folder, address and route.

The field is brand because that is the name the build of LabLynx.One writes into its sealed manifests. Scratch database and temporary folders only: nothing here
reaches a live installation.
"""
import os

import pytest

from host_stand_in import APP, Server
from oap_host import package as host_package
from oap_host.package import Refused
from oap.packages import manifest as platform_manifest
from test_packages_api import approve, package, upload, uploaded, want, wanted_row

GOOD = ("LabLynx.One", "Custom Labels", "Ünïcødé Lab", "x" * 60)
BAD = ("", " Leading space", "Trailing space ", "two\nlines", "tab\there", "x" * 61, 7, None, ["LabLynx.One"], {"name": "x"})
PER_VERSION = ("version", "instance", "port", "unit", "folder")     # a route names the version it serves; nothing else moves
WEB = {"apps_domain": "example.test", "host_prefix": "demo-"}


def _audit_wants(client, world, app):
    rows = client.get("/api/v2/oap/audit", params={"category": "package.want"}, headers=world.h("sys")).json()["events"]
    return [r for r in rows if str(r.get("new_value", "")).startswith(app + " ")]


# --------------------------------------------------------------------------------------- the two readers agree

def test_the_platform_and_the_host_read_brand_word_for_word():
    assert "brand" in platform_manifest.OPTIONAL_KEYS and "brand" in host_package.OPTIONAL_KEYS
    assert platform_manifest.OPTIONAL_KEYS == host_package.OPTIONAL_KEYS
    assert platform_manifest.BRAND_MOST == host_package.BRAND_MOST == 60
    for v in GOOD + BAD:
        assert platform_manifest.brand_ok(v) == host_package.brand_ok(v), repr(v)
        assert platform_manifest.brand_ok(v) == (v in GOOD), repr(v)


# --------------------------------------------------------------------------------------------------- the platform

def test_an_upload_with_a_brand_is_kept_and_its_row_shows_it(client, world):
    pkg = uploaded(client, world, "branded-app", extra={"brand": "Branded App"})
    assert (pkg["name"], pkg["brand"]) == ("branded-app", "Branded App")
    assert client.get("/api/v2/oap/packages/%d" % pkg["id"], headers=world.h("sys")).json()["brand"] == "Branded App"


def test_a_package_with_no_brand_shows_none_so_the_screen_shows_its_id(client, world):
    pkg = uploaded(client, world, "plain-app")
    assert pkg["brand"] is None and pkg["name"] == "plain-app"


@pytest.mark.parametrize("brand", BAD, ids=repr)
def test_a_brand_that_is_not_a_name_people_see_is_refused_at_upload(client, world, brand):
    r = upload(client, world, package("bad-brand-app", extra={"brand": brand}))
    assert r.status_code == 422, r.text
    assert "brand" in r.text
    assert not [p for p in client.get("/api/v2/oap/packages", headers=world.h("sys")).json() if p["name"] == "bad-brand-app"]


def test_an_update_that_only_renames_needs_no_new_approval_and_the_audit_holds_both_names(client, world):
    first = uploaded(client, world, "renamed-app", "1.0.0", extra={"brand": "Old Name"})
    assert approve(client, world, first).status_code == 200
    assert want(client, world, "renamed-app", first).status_code == 200
    row = wanted_row(client, world.h("sys"), "renamed-app")
    assert (row["app"], row["brand"]) == ("renamed-app", "Old Name")
    approved_before = row["approved_permissions"]

    second = uploaded(client, world, "renamed-app", "1.0.1", extra={"brand": "New Name"})
    assert second["asks"] == first["asks"] and second["permissions"] == first["permissions"]
    r = want(client, world, "renamed-app", second)                 # no approval of the second package
    assert r.status_code == 200, r.text
    row = wanted_row(client, world.h("sys"), "renamed-app")
    assert (row["app"], row["version"], row["brand"]) == ("renamed-app", "1.0.1", "New Name")
    assert row["approved_permissions"] == approved_before

    audit = _audit_wants(client, world, "renamed-app")
    renames = [a["detail"]["brand"] for a in audit if "brand" in (a.get("detail") or {})]
    assert renames == [{"old": "Old Name", "new": "New Name"}], audit
    assert client.get("/api/v2/oap/audit/verify", headers=world.h("sys")).json()["ok"] is True


def test_an_update_that_keeps_its_brand_writes_no_rename(client, world):
    first = uploaded(client, world, "steady-app", "1.0.0", extra={"brand": "Steady"})
    assert approve(client, world, first).status_code == 200 and want(client, world, "steady-app", first).status_code == 200
    second = uploaded(client, world, "steady-app", "1.0.1", extra={"brand": "Steady"})
    assert want(client, world, "steady-app", second).status_code == 200
    assert not [a for a in _audit_wants(client, world, "steady-app") if "brand" in (a.get("detail") or {})]


def test_a_package_with_another_name_is_not_an_update_of_this_application(client, world):
    first = uploaded(client, world, "kept-id", "1.0.0", extra={"brand": "Kept"})
    assert approve(client, world, first).status_code == 200 and want(client, world, "kept-id", first).status_code == 200
    other = uploaded(client, world, "kept-id-renamed", "1.0.1", extra={"brand": "Kept"})
    assert approve(client, world, other).status_code == 200
    r = want(client, world, "kept-id", other)
    assert r.status_code == 422, r.text
    assert wanted_row(client, world.h("sys"), "kept-id")["version"] == "1.0.0"


# ------------------------------------------------------------------------------------------------------- the Host

def test_the_host_installs_a_sealed_package_with_a_brand(tmp_path):
    server = Server(tmp_path)
    sealed = server.seal(brand="Sample App")
    h = server.install(sealed)
    assert [r["result"] for r in h.state["pending"]][-1] == "ok", h.state["pending"]


@pytest.mark.parametrize("brand", BAD, ids=repr)
def test_the_host_refuses_a_brand_that_is_not_a_name_people_see(tmp_path, brand):
    server = Server(tmp_path)
    h = server.install(server.seal(brand=brand))
    last = h.state["pending"][-1]
    assert last["result"] == "refused" and "brand" in last["reason"], last
    assert not os.path.exists(server.path("var/lib/oap-host/instances/sample-app--1.0.0")), "refused before anything is unpacked"
    with pytest.raises(Refused):
        h.permissions(server.entry(server.seal("1.0.1", brand=brand)), dict(server.seal("1.0.2", brand=brand).manifest))


def test_a_rename_on_the_host_keeps_the_account_folder_address_and_route(tmp_path):
    server = Server(tmp_path, web=WEB)
    one = server.seal("1.0.0", brand="Old Name")
    h = server.install(one)
    assert [r["result"] for r in h.state["pending"]][-1] == "ok", h.state["pending"]
    before = (h.account(APP), os.path.realpath(server.data()), h.address_of(APP), server.route())
    with open(os.path.join(server.data(), "kept.txt"), "w", encoding="utf-8") as fh:
        fh.write("written by 1.0.0")

    two = server.seal("1.0.1", brand="New Name")
    h = server.host()
    h.consider(server.entry(two, requested_at="2026-11-02"))
    assert [r["result"] for r in h.state["pending"]][-1] == "ok", h.state["pending"]
    route = server.route()
    assert (h.account(APP), os.path.realpath(server.data()), h.address_of(APP)) == before[:3]
    assert {k: v for k, v in route.items() if k not in PER_VERSION} == \
        {k: v for k, v in before[3].items() if k not in PER_VERSION}
    assert h.address_of(APP) == "https://demo-sample-app.example.test"
    with open(os.path.join(server.data(), "kept.txt"), encoding="utf-8") as fh:
        assert fh.read() == "written by 1.0.0"


def test_on_a_validated_installation_a_rename_needs_an_approval_of_exactly_that_package(tmp_path):
    """On an installation marked validated every change needs its approval, a rename too. The Host refuses
    a brand-only update approved only as the package before it, and takes it once that exact package is approved."""
    server = Server(tmp_path, validated=True)
    one = server.seal("1.0.0", brand="Old Name")
    h = server.install(one)
    assert [r["result"] for r in h.state["pending"]][-1] == "ok", h.state["pending"]

    two = server.seal("1.0.1", brand="New Name")
    h = server.host()
    stale = {"by": "A. Admin", "by_id": 1, "at": "2026-11-01", "sha256": one.sha}
    h.consider(server.entry(two, approval=stale, requested_at="2026-11-02"))
    last = h.state["pending"][-1]
    assert last["result"] == "refused" and "approval" in last["reason"], last
    assert h.state["apps"][APP]["version"] == "1.0.0"

    two = server.seal("1.0.1", brand="New Name")      # the refused package was cleared away; the same package, fetched again
    h = server.host()
    h.consider(server.entry(two, requested_at="2026-11-03"))
    assert [r["result"] for r in h.state["pending"]][-1] == "ok", h.state["pending"]
    assert h.state["apps"][APP]["version"] == "1.0.1"
