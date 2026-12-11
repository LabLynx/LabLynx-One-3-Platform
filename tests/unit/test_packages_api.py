# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The package and wanted-state routes written before the routes existed (Charter 17.5).

The shapes below are stated the way the endpoint catalog would state them. Whoever builds the routes
builds these, or changes this file and says why. oap/host/README.md and its guides state the rest.

  POST /api/v2/oap/packages             Site administrator. Multipart, one part named file: the archive.
                                        201 {id, name, version, kind, publisher, sha256, size, permissions,
                                        requires, depends, uploaded_by, uploaded_at}. 422 with a plain reason
                                        when the manifest is unreadable or asks for anything beyond API access.
                                        409 when that name and version exist with other bytes.
  GET  /api/v2/oap/packages             Site administrator or the Host's key. Those rows, as an array.
  GET  /api/v2/oap/packages/{id}        Site administrator or the Host's key. One row.
  GET  /api/v2/oap/packages/{id}/archive  Site administrator or the Host's key. The stored bytes.
  POST /api/v2/oap/packages/{id}/approve  Site administrator. {permissions: [...]}, exactly what the package asks.
                                        200 {approved_by, approved_at, sha256, permissions}.
  GET  /api/v2/oap/wanted               Site administrator or the Host's key. What should be running: an array of
                                        {app, package_id, version, sha256, action, permissions, approved_permissions,
                                        approval}. action is install or remove. approval is null, or
                                        {by, by_id, at, sha256}: an approval of exactly that package. The Host's read
                                        also carries app_key, the application's own API key, until it reports.
  PUT  /api/v2/oap/wanted/{app}         Site administrator. {package_id}. 200 the row. 409, naming each permission,
                                        when the package asks for one nobody has approved for that application.
  DELETE /api/v2/oap/wanted/{app}       Site administrator. {approve: true} is optional and records an approval of
                                        the removal. 200 the row, action remove. It stays until the Host reports.
                                        The name lablynx-oap is reserved: it is the platform's own update, and takes
                                        only a package of kind platform. Any other name refuses that kind, with 422.
  POST /api/v2/oap/host/keys            Site administrator. {name}. 201 {id, key}, shown once.
  POST /api/v2/oap/reports              The Host's key only. {app, version, sha256, action, result, step, reason,
                                        left_behind}. result is ok, refused, failed or rolled_back; action is
                                        install, update, remove or rollback. 201 the row.
  GET  /api/v2/oap/reported             Site administrator or the Host's key. The last report for each application.

What was assumed:
  * The platform reads the manifest as data, that one member, into memory, from the stored bytes, and
    writes nothing out. It does not check the seal: it holds no publisher keys, and the Host is what checks.
  * PUT /api/v2/oap/wanted/{app} answers 409, naming both versions, for a version older than the one the
    Host last reported running. Versions compare as numbers, part by part. NO API ROUTE APPROVES A ROLLBACK. The
    reason is a stolen administrator key, so the approval is a server command. The Host then reports action rollback with from_version, to_version and
    server_approval {by}, and the audit detail carries all three.
  * The key the record hands the Host is limited by the application's approved permissions, on every call.
    api:<kind>.read covers GET on that kind's records, and api:<kind>.write the other verbs. Today the routes are the
    Compatibility API's, so entries means /api/v2/experiments, and a route for them under any other name is covered
    the same way. Everything else is 403. A permission takes effect
    when an approval of it is on record for that application, and the key keeps its text across updates.
  * The validated mark is in the Host's own file. The platform holds no such setting.
  * A permission is a string beginning api: and nothing else is one. The manifest's keys are a closed list, so
    a package cannot ask for more under a key nobody thought to refuse.
  * The files of a package sit under server/, browser/ or docs/, and at least one is under server/ or browser/.
  * Refused means 403 for a signed-in caller who may not, and 401 with no credentials.
  * While the installation is read-only every write here is refused like any other, reports included. The
    Host keeps its reports and sends them when writes reopen, so
    test_read_only_every_write_route.py needs no new exception.
  * An approver comes from the platform's own record, never from what the Host says in a report.
  * The audit categories are package.install, package.update, package.remove and package.rollback, and
    each detail carries sha256, approved_by and result.

Scratch database only: one per file, from conftest. Nothing here reaches a live installation.
"""
import hashlib
import io
import json
import os
import re
import tarfile

import pytest

PACKAGES = "/api/v2/oap/packages"
WANTED = "/api/v2/oap/wanted"
REPORTS = "/api/v2/oap/reports"
REPORTED = "/api/v2/oap/reported"
HOST_KEYS = "/api/v2/oap/host/keys"
HOST_ROUTES = {("GET", PACKAGES), ("GET", PACKAGES + "/{package_id}"), ("GET", PACKAGES + "/{package_id}/archive"),
               ("GET", WANTED), ("POST", REPORTS), ("GET", REPORTED),
               # Reading what an administrator asked of LabLynx's package store, and answering it
               ("GET", "/api/v2/oap/store/requests"), ("POST", "/api/v2/oap/store/requests/{request_id}/listing"),
               ("POST", "/api/v2/oap/store/requests/{request_id}/refusal"), ("POST", "/api/v2/oap/store/requests/{request_id}/package"),
               # its own daily read of the store, and its fetch of a version LabLynx sent (#111 R74 (2))
               ("POST", "/api/v2/oap/store/host-requests"),
               # Reading a site administrator's request to check the installed files
               ("GET", "/api/v2/oap/files-check"),
               # A later sealed record: reading it and reporting the Host's check (#103 R115 (3), #111 R67 (1) (c))
               ("GET", "/api/v2/oap/sealed-records"), ("POST", "/api/v2/oap/sealed-records/{record_id}/check"),
               ("PUT", "/api/v2/oap/sealed-records/checked-list")}
NEW_ROUTES = HOST_ROUTES | {("POST", PACKAGES), ("POST", PACKAGES + "/{package_id}/approve"), ("PUT", WANTED + "/{app}"),
                            ("DELETE", WANTED + "/{app}"), ("POST", HOST_KEYS)}
UNITS_ROUTES = {("GET", "/api/v2/oap/units"), ("PUT", "/api/v2/oap/units/{unit_kind}/{name}"), ("DELETE", "/api/v2/oap/units/{unit_kind}/{name}")}
READ_ONLY_REFUSED = 403
OTHERS = ["admin", "alice", "alice_ro", "bea", "out"]
MANIFEST_KEYS = ("format", "kind", "name", "version", "publisher", "requires", "depends", "permissions", "health", "files")
ENTRIES, ITEMS = "/api/v2/experiments", "/api/v2/items"      # the Compatibility API's names: no plain /entries yet
TEAMS = "/api/v2/teams"
# oap-vocabulary: begin compatibility-api - the Compatibility API's path segments, the sample routes
SAMPLE = {"kind": "experiments", "lookup": "experiments_status", "links": "experiments_links",
          "ownkind": "entries", "ownlookup": "entries_status"}
# oap-vocabulary: end


# ------------------------------------------------------------------------------ making a package
def _member(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def package(name="sample-app", version="1.0.0", permissions=("api:entries.read",), extra=None, drop=(),
            files=None, with_manifest=True):
    """An archive as the contract states it. The seal is a placeholder: the platform never checks one."""
    files = {"server/app.py": b"print('hello')\n", "browser/index.html": b"<p>hello</p>\n"} if files is None else files
    manifest = {"format": 1, "kind": "application", "name": name, "version": version, "publisher": "Test Publisher",
                "requires": {"oap": ">=0.0.1"}, "depends": [], "permissions": list(permissions), "health": "/healthz",
                "files": {path: hashlib.sha256(data).hexdigest() for path, data in files.items()}}
    manifest.update(extra or {})
    for key in drop:
        manifest.pop(key)
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        if with_manifest:
            _member(tar, "manifest.json", json.dumps(manifest, sort_keys=True).encode())
        _member(tar, "seal.json", json.dumps({"format": 1, "publisher": "Test Publisher", "key_id": "0" * 16,
                                              "algorithm": "ed25519", "signature": "AAAA"}).encode())
        for path, data in files.items():
            _member(tar, "files/" + path, data)
    return out.getvalue()


def upload(client, world, data, who="sys"):
    return client.post(PACKAGES, files={"file": ("package.oappkg", data, "application/octet-stream")}, headers=world.h(who))


def uploaded(client, world, *args, **kw):
    r = upload(client, world, package(*args, **kw))
    assert r.status_code == 201, r.text
    return r.json()


def approve(client, world, pkg, who="sys"):
    return client.post("%s/%d/approve" % (PACKAGES, pkg["id"]), json={"permissions": pkg["permissions"], "asks": pkg.get("asks", [])},
                       headers=world.h(who))


def want(client, world, app, pkg, who="sys"):
    return client.put("%s/%s" % (WANTED, app), json={"package_id": pkg["id"]}, headers=world.h(who))


def wanted_row(client, headers, app):
    r = client.get(WANTED, headers=headers)
    assert r.status_code == 200, r.text
    return next((row for row in r.json() if row["app"] == app), None)


def ready(client, world, app, version="1.0.0", permissions=("api:entries.read",)):
    pkg = uploaded(client, world, app, version, permissions)
    assert approve(client, world, pkg).status_code == 200
    assert want(client, world, app, pkg).status_code == 200
    return pkg


def report(client, key, app, pkg, action="install", result="ok", **extra):
    body = {"app": app, "version": pkg["version"], "sha256": pkg["sha256"], "action": action, "result": result,
            "step": "open", "reason": "", "left_behind": []}
    body.update(extra)
    return client.post(REPORTS, json=body, headers={"Authorization": key})


@pytest.fixture(scope="module")
def host_key(client, world):
    r = client.post(HOST_KEYS, json={"name": "the check's Host"}, headers=world.h("sys"))
    assert r.status_code == 201, r.text
    return r.json()["key"]


@pytest.fixture
def read_only(pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        yield
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


# -------------------------------------------------------------------------------------- uploading
def test_an_upload_is_stored_and_described_from_its_manifest(client, world):
    data = package("described", "1.2.3", ("api:entries.read", "api:items.write"))
    r = upload(client, world, data)
    assert r.status_code == 201, r.text
    body = r.json()
    assert {"id", "name", "version", "kind", "publisher", "sha256", "size", "permissions", "requires", "depends",
            "uploaded_by", "uploaded_at"} <= set(body)
    assert (body["name"], body["version"], body["publisher"]) == ("described", "1.2.3", "Test Publisher")
    assert body["sha256"] == hashlib.sha256(data).hexdigest() and body["size"] == len(data)
    assert sorted(body["permissions"]) == ["api:entries.read", "api:items.write"]
    assert body["uploaded_by"] and body["uploaded_at"]


@pytest.mark.parametrize("who", OTHERS)
def test_an_upload_is_refused_for_anyone_else(client, world, who):
    assert upload(client, world, package("not-theirs-" + who.replace("_", "-")), who).status_code == 403


def test_an_upload_is_refused_with_no_credentials(client):
    r = client.post(PACKAGES, files={"file": ("p.oappkg", package("no-one"), "application/octet-stream")})
    assert r.status_code == 401


def test_an_upload_is_refused_on_a_read_only_installation(client, world, read_only):
    # #103 R44 (work list D.4150): read_only lets the package routes through only for the sealed packages the two sealed
    # records list (tests/unit/test_d4150_packages_read_only.py); any other package gets read_only's own answer
    r = upload(client, world, package("while-read-only"))
    assert r.status_code == READ_ONLY_REFUSED and "sealed records list" in r.json()["description"], r.text


BEYOND_API = ["database", "db:read", "filesystem", "file:/etc/oap/oap.env", "network", "network:*", "root", "shell", "exec",
              "host", "service", "API:entries.read", "apikey", "api", " api:entries.read", "x-api:entries.read"]


@pytest.mark.parametrize("asked", BEYOND_API)
def test_a_package_asking_beyond_api_access_is_refused_and_not_kept(client, world, asked):
    name = "beyond-" + hashlib.sha256(asked.encode()).hexdigest()[:8]
    r = upload(client, world, package(name, permissions=("api:entries.read", asked)))
    assert r.status_code == 422, r.text
    assert asked.strip() in r.text, "the reason must name what was refused"
    assert name not in client.get(PACKAGES, headers=world.h("sys")).text


@pytest.mark.parametrize("key, value", [("service", {"user": "root"}), ("hooks", {"postinstall": "bin/x"}), ("run_as", "root"),
                                        ("capabilities", ["CAP_SYS_ADMIN"]), ("database", True), ("paths", ["/etc"]),
                                        ("network", "*")])
def test_a_manifest_cannot_ask_for_more_under_another_key(client, world, key, value):
    name = "other-key-" + key.replace("_", "-")
    r = upload(client, world, package(name, extra={key: value}))
    assert r.status_code == 422, r.text
    assert key in r.text
    assert name not in client.get(PACKAGES, headers=world.h("sys")).text


@pytest.mark.parametrize("key", [k for k in MANIFEST_KEYS if k != "format"])
def test_a_manifest_missing_a_required_key_is_refused(client, world, key):
    r = upload(client, world, package("missing-" + key, drop=(key,)))
    assert r.status_code == 422, r.text
    assert key in r.text


def test_what_is_not_a_package_is_refused_in_plain_words(client, world):
    for data in (b"this is not an archive", package("no-manifest", with_manifest=False)):
        r = upload(client, world, data)
        assert r.status_code == 422, r.text
        assert r.json().get("description") or r.json().get("message"), r.text


def test_a_package_with_neither_server_code_nor_browser_files_is_refused(client, world):
    r = upload(client, world, package("documents-only", files={"docs/guide.md": b"# guide\n"}))
    assert r.status_code == 422, r.text


def test_files_outside_the_three_folders_are_refused(client, world):
    r = upload(client, world, package("other-folder", files={"server/app.py": b"x", "lib/other.py": b"y"}))
    assert r.status_code == 422, r.text
    assert "lib/other.py" in r.text


def test_a_package_of_each_shape_is_accepted(client, world):
    for name, files in (("server-only", {"server/app.py": b"x"}), ("browser-only", {"browser/index.html": b"y"}),
                        ("both", {"server/app.py": b"x", "browser/index.html": b"y", "docs/guide.md": b"z"})):
        assert upload(client, world, package(name, files=files)).status_code == 201, name


def test_a_version_cannot_be_replaced_by_other_bytes(client, world):
    pkg = uploaded(client, world, "no-swap", files={"server/app.py": b"one"})
    r = upload(client, world, package("no-swap", files={"server/app.py": b"two"}))
    assert r.status_code == 409, r.text
    answer = client.get("%s/%d/archive" % (PACKAGES, pkg["id"]), headers=world.h("sys"))
    assert hashlib.sha256(answer.content).hexdigest() == pkg["sha256"]


# ----------------------------------------------------------------------------------- stored as data
def test_the_stored_bytes_read_back_exactly(client, world):
    data = package("read-back")
    pkg = upload(client, world, data).json()
    r = client.get("%s/%d/archive" % (PACKAGES, pkg["id"]), headers=world.h("sys"))
    assert r.status_code == 200, r.text
    assert r.content == data


def test_the_list_and_one_row_read_back(client, world):
    pkg = uploaded(client, world, "listed")
    rows = client.get(PACKAGES, headers=world.h("sys")).json()
    assert pkg["id"] in [row["id"] for row in rows]
    one = client.get("%s/%d" % (PACKAGES, pkg["id"]), headers=world.h("sys")).json()
    assert one["sha256"] == pkg["sha256"] and one["name"] == "listed"


def test_an_upload_leaves_no_file_of_the_package_on_disk(client, world, cfg):
    marker = "written-out-%s.py" % os.urandom(4).hex()
    assert upload(client, world, package("not-unpacked", files={"server/" + marker: b"x"})).status_code == 201
    found = [f for _d, _s, names in os.walk(cfg.files_root) for f in names if f == marker]
    assert found == []


# The ways Python turns an archive into files or code. tarfile.open and extractfile are not here: reading the
# one manifest member into memory is how a refusal at upload is possible (see the top of this file).
FORBIDDEN_CODE = re.compile(r"\.extractall\(|\.extract\(|\.getmembers\(|extractfile\((?![^)]*[Mm]anifest)|unpack_archive|zipimport|importlib|__import__|runpy|"
                            r"\bexec\(|\beval\(|subprocess|os\.system|os\.popen|os\.exec|os\.spawn|systemctl")


def _platform_sources():
    root = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "oap")
    for folder, _dirs, names in os.walk(root):
        if "__pycache__" not in folder:
            for name in names:
                if name.endswith(".py"):
                    yield os.path.join(folder, name)


def test_nothing_that_handles_packages_can_unpack_or_start_one():
    """Any platform file that names packages or the wanted record. The other half is that such a file exists:
    test_the_routes_are_in_the_published_contract fails until the routes do."""
    bad = []
    for path in _platform_sources():
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        if re.search(r"oap/packages|oap/wanted|package_id", text):
            bad += ["%s: %s" % (path, m.group(0)) for m in FORBIDDEN_CODE.finditer(text)]
    assert bad == []


def test_the_routes_are_in_the_published_contract(client):
    paths = client.app.openapi()["paths"]
    for method, path in NEW_ROUTES:
        assert path in paths and method.lower() in paths[path], (method, path)


# ------------------------------------------------------------------------------- the wanted record
def test_a_package_nobody_approved_cannot_be_wanted(client, world):
    pkg = uploaded(client, world, "unapproved", permissions=("api:entries.read", "api:items.read"))
    r = want(client, world, "unapproved", pkg)
    assert r.status_code == 409, r.text
    assert "api:items.read" in r.text
    assert wanted_row(client, world.h("sys"), "unapproved") is None


def test_the_approved_record_reads_back_with_its_approver(client, world):
    pkg = uploaded(client, world, "approved-one")
    r = approve(client, world, pkg)
    assert r.status_code == 200, r.text
    assert r.json()["sha256"] == pkg["sha256"] and r.json()["approved_by"] and r.json()["approved_at"]
    assert want(client, world, "approved-one", pkg).status_code == 200
    row = wanted_row(client, world.h("sys"), "approved-one")
    assert row["action"] == "install" and row["package_id"] == pkg["id"] and row["sha256"] == pkg["sha256"]
    assert row["permissions"] == pkg["permissions"] and row["approved_permissions"] == pkg["permissions"]
    assert row["approval"]["sha256"] == pkg["sha256"] and row["approval"]["by_id"] == world.users["sys"]
    assert row["approval"]["by"] and row["approval"]["at"]


def test_approving_must_name_exactly_what_the_package_asks(client, world):
    pkg = uploaded(client, world, "exact", permissions=("api:entries.read", "api:items.read"))
    url = "%s/%d/approve" % (PACKAGES, pkg["id"])
    for wrong in (["api:entries.read"], ["api:entries.read", "api:items.read", "api:items.write"], []):
        assert client.post(url, json={"permissions": wrong}, headers=world.h("sys")).status_code == 422, wrong


@pytest.mark.parametrize("who", OTHERS)
def test_approving_and_wanting_are_refused_for_anyone_else(client, world, who):
    name = "their-" + who.replace("_", "-")
    pkg = uploaded(client, world, name)
    assert approve(client, world, pkg, who).status_code == 403
    assert approve(client, world, pkg).status_code == 200
    assert want(client, world, name, pkg, who).status_code == 403
    assert client.get(WANTED, headers=world.h(who)).status_code == 403
    assert client.get(REPORTED, headers=world.h(who)).status_code == 403


def test_an_update_asking_for_more_stops_for_a_new_approval(client, world):
    ready(client, world, "grows")
    bigger = uploaded(client, world, "grows", "2.0.0", ("api:entries.read", "api:items.write"))
    r = want(client, world, "grows", bigger)
    assert r.status_code == 409, r.text
    assert "api:items.write" in r.text
    assert wanted_row(client, world.h("sys"), "grows")["version"] == "1.0.0"
    assert approve(client, world, bigger).status_code == 200
    assert want(client, world, "grows", bigger).status_code == 200
    assert wanted_row(client, world.h("sys"), "grows")["version"] == "2.0.0"


def test_an_update_asking_no_more_needs_no_new_approval_and_says_it_has_none(client, world):
    """Approval of permissions lets it through. The validated mark is why the row must say so: the Host of a validated installation refuses it."""
    ready(client, world, "same-size")
    next_one = uploaded(client, world, "same-size", "1.1.0")
    assert want(client, world, "same-size", next_one).status_code == 200
    row = wanted_row(client, world.h("sys"), "same-size")
    assert row["version"] == "1.1.0" and row["approval"] is None
    assert row["approved_permissions"] == ["api:entries.read"]


def test_an_unknown_package_cannot_be_wanted(client, world):
    r = client.put(WANTED + "/nothing-here", json={"package_id": 999999}, headers=world.h("sys"))
    assert r.status_code == 404, r.text


def test_removing_stays_on_the_record_until_the_host_reports(client, world, host_key):
    pkg = ready(client, world, "to-remove")
    r = client.request("DELETE", WANTED + "/to-remove", json={"approve": True}, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    row = wanted_row(client, world.h("sys"), "to-remove")
    assert row["action"] == "remove" and row["approval"]["by_id"] == world.users["sys"]
    assert report(client, host_key, "to-remove", pkg, action="remove", left_behind=["data"]).status_code == 201
    assert wanted_row(client, world.h("sys"), "to-remove") is None


def test_a_removal_with_no_approval_says_it_has_none(client, world):
    ready(client, world, "plain-remove")
    assert client.request("DELETE", WANTED + "/plain-remove", headers=world.h("sys")).status_code == 200
    assert wanted_row(client, world.h("sys"), "plain-remove")["approval"] is None


def test_the_platforms_own_update_is_one_reserved_name(client, world):
    plain = uploaded(client, world, "plain-app")
    assert approve(client, world, plain).status_code == 200
    assert want(client, world, "lablynx-oap", plain).status_code == 422
    update = uploaded(client, world, "lablynx-oap", "9.0.0", extra={"kind": "platform"})
    assert approve(client, world, update).status_code == 200
    assert want(client, world, "elsewhere", update).status_code == 422
    assert want(client, world, "lablynx-oap", update).status_code == 200


# --------------------------------------------------------------------------------- the Host's key
def _routes(routes):
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:
            yield from _routes(inner.routes)
        else:
            yield r


def _every_route(app):
    for r in _routes(app.routes):
        path = getattr(r, "path", "") or ""
        if path.startswith("/api/v2"):
            for m in sorted(getattr(r, "methods", None) or ()):
                if m not in ("HEAD", "OPTIONS"):
                    yield m, path


def _concrete(path):
    return re.sub(r"\{(\w+)(?::(\w+))?\}", lambda m: SAMPLE.get(m.group(2) or m.group(1), "1"), path)


def test_the_hosts_key_reads_the_record_and_reports(client, world, host_key):
    pkg = ready(client, world, "host-reads")
    h = {"Authorization": host_key}
    assert wanted_row(client, h, "host-reads")["sha256"] == pkg["sha256"]
    assert client.get(PACKAGES, headers=h).status_code == 200
    assert client.get("%s/%d" % (PACKAGES, pkg["id"]), headers=h).status_code == 200
    answer = client.get("%s/%d/archive" % (PACKAGES, pkg["id"]), headers=h)
    assert hashlib.sha256(answer.content).hexdigest() == pkg["sha256"]
    assert report(client, host_key, "host-reads", pkg).status_code == 201


def test_the_hosts_key_is_refused_everywhere_else(client, world, host_key):
    """Every route under /api/v2, read from the application's own table, so a new one is covered. A route that
    answers with no key at all gives the key nothing, so it is left out."""
    checked, h = 0, {"Authorization": host_key}
    routes = sorted(set(_every_route(client.app)))
    assert len(routes) > 80
    for method, path in routes:
        if (method, path) in HOST_ROUTES:
            continue
        url = _concrete(path)
        if client.request(method, url, json={}).status_code not in (401, 403):
            continue
        r = client.request(method, url, json={}, headers=h)
        assert r.status_code in (401, 403), (method, path, r.status_code, r.text[:120])
        checked += 1
    assert checked > 60


def test_making_a_hosts_key_is_refused_for_anyone_else(client, world):
    for who in OTHERS:
        assert client.post(HOST_KEYS, json={"name": "no"}, headers=world.h(who)).status_code == 403, who
    assert client.post(HOST_KEYS, json={"name": "no"}).status_code == 401


def test_a_hosts_key_is_shown_once_and_can_be_revoked(client, world):
    r = client.post(HOST_KEYS, json={"name": "to revoke"}, headers=world.h("sys"))
    made = r.json()
    assert made["key"] not in client.get("/api/v2/oap/apikeys", headers=world.h("sys")).text
    h = {"Authorization": made["key"]}
    assert client.get(WANTED, headers=h).status_code == 200
    assert client.delete("/api/v2/apikeys/%d" % made["id"], headers=world.h("sys")).status_code == 204
    assert client.get(WANTED, headers=h).status_code == 401


# --------------------------------------------------------------------- each application's own key
def test_the_application_key_reaches_only_the_host_and_is_its_own(client, world, host_key):
    ready(client, world, "keyed-one")
    ready(client, world, "keyed-two")
    h = {"Authorization": host_key}
    one, two = wanted_row(client, h, "keyed-one"), wanted_row(client, h, "keyed-two")
    assert one["app_key"] and two["app_key"] and one["app_key"] != two["app_key"]
    assert not wanted_row(client, world.h("sys"), "keyed-one").get("app_key")
    assert one["app_key"] not in client.get("/api/v2/oap/apikeys", headers=world.h("sys")).text
    key = {"Authorization": one["app_key"]}
    assert client.get(WANTED, headers=key).status_code == 403
    assert client.get(PACKAGES, headers=key).status_code == 403
    assert client.get("/api/v2/oap/apikeys", headers=key).status_code == 403


def test_the_application_key_is_gone_from_the_record_once_reported(client, world, host_key):
    pkg = ready(client, world, "keyed-reported")
    ref = wanted_row(client, {"Authorization": host_key}, "keyed-reported")["app_key_ref"]
    assert report(client, host_key, "keyed-reported", pkg, app_key_ref=ref).status_code == 201
    assert not wanted_row(client, {"Authorization": host_key}, "keyed-reported").get("app_key")


# ---------------------------------------------------------------------------------------- reports
def test_a_report_reads_back_as_the_last_report(client, world, host_key):
    pkg = ready(client, world, "reports-back")
    assert report(client, host_key, "reports-back", pkg, result="refused", step="seal",
                  reason="the seal does not match").status_code == 201
    assert report(client, host_key, "reports-back", pkg, result="ok", step="open").status_code == 201
    rows = [row for row in client.get(REPORTED, headers=world.h("sys")).json() if row["app"] == "reports-back"]
    assert len(rows) == 1
    assert rows[0]["result"] == "ok" and rows[0]["step"] == "open" and rows[0]["sha256"] == pkg["sha256"]


def test_a_refusal_keeps_its_reason(client, world, host_key):
    pkg = ready(client, world, "refusal-kept")
    report(client, host_key, "refusal-kept", pkg, result="refused", step="seal", reason="the seal does not match")
    rows = [row for row in client.get(REPORTED, headers=world.h("sys")).json() if row["app"] == "refusal-kept"]
    assert rows[0]["reason"] == "the seal does not match"


@pytest.mark.parametrize("who", ["sys", "admin", "alice", "bea", "out"])
def test_only_the_host_can_report(client, world, who):
    body = {"app": "x", "version": "1.0.0", "sha256": "0" * 64, "action": "install", "result": "ok", "step": "open",
            "reason": "", "left_behind": []}
    assert client.post(REPORTS, json=body, headers=world.h(who)).status_code == 403


def test_a_report_of_an_unknown_result_or_action_is_refused(client, world, host_key):
    pkg = ready(client, world, "odd-report")
    assert report(client, host_key, "odd-report", pkg, result="maybe").status_code == 422
    assert report(client, host_key, "odd-report", pkg, action="dance").status_code == 422


@pytest.mark.parametrize("action, category", [("install", "package.install"), ("update", "package.update"),
                                              ("remove", "package.remove"), ("rollback", "package.rollback")])
def test_each_action_is_audited_with_its_fingerprint_and_approver(client, world, host_key, action, category):
    app = "audited-" + action
    pkg = ready(client, world, app)
    assert report(client, host_key, app, pkg, action=action).status_code == 201
    rows = client.get("/api/v2/oap/audit", params={"category": category}, headers=world.h("sys")).json()
    row = next(r for r in rows["events"] if (r.get("detail") or {}).get("sha256") == pkg["sha256"])
    assert row["detail"]["result"] == "ok"
    assert row["detail"]["approved_by"], "the approver comes from the platform's record"
    verified = client.get("/api/v2/oap/audit/verify", headers=world.h("sys")).json()
    assert verified["ok"] is True, verified


def test_a_report_cannot_name_its_own_approver(client, world, host_key):
    pkg = ready(client, world, "own-approver")
    assert report(client, host_key, "own-approver", pkg, approved_by="Somebody Else").status_code in (201, 422)
    rows = client.get("/api/v2/oap/audit", params={"category": "package.install"}, headers=world.h("sys")).text
    assert "Somebody Else" not in rows


# --------------------------------------------------------------------------------- no quiet downgrade
def running(client, world, host_key, app, version):
    pkg = ready(client, world, app, version)
    assert report(client, host_key, app, pkg).status_code == 201
    return pkg


def test_asking_for_an_older_version_than_the_one_running_is_refused(client, world, host_key):
    running(client, world, host_key, "no-older", "2.0.0")
    older = uploaded(client, world, "no-older", "1.0.0")
    assert approve(client, world, older).status_code == 200
    r = want(client, world, "no-older", older)
    assert r.status_code == 409, r.text
    assert "1.0.0" in r.text and "2.0.0" in r.text
    assert wanted_row(client, world.h("sys"), "no-older")["version"] == "2.0.0"


def test_versions_compare_as_numbers_not_as_text(client, world, host_key):
    running(client, world, host_key, "numbers", "1.10.0")
    older = uploaded(client, world, "numbers", "1.9.0")
    newer = uploaded(client, world, "numbers", "1.11.0")
    assert approve(client, world, older).status_code == 200
    assert want(client, world, "numbers", older).status_code == 409
    assert want(client, world, "numbers", newer).status_code == 200


def test_no_route_can_approve_a_rollback(client):
    """No quiet downgrade holds against a stolen administrator key only if the approval is out of its reach."""
    assert [path for path in client.app.openapi()["paths"] if "rollback" in path] == []


def test_a_rollback_report_is_audited_with_both_versions(client, world, host_key):
    pkg = running(client, world, host_key, "rolled", "1.0.0")
    r = report(client, host_key, "rolled", pkg, action="rollback", from_version="2.0.0", to_version="1.0.0",
               server_approval={"by": "Server Person"})
    assert r.status_code == 201, r.text
    rows = client.get("/api/v2/oap/audit", params={"category": "package.rollback"}, headers=world.h("sys")).json()
    row = next(x for x in rows["events"] if x["detail"].get("sha256") == pkg["sha256"])
    assert row["detail"]["from_version"] == "2.0.0" and row["detail"]["to_version"] == "1.0.0"
    assert row["detail"]["approved_by"] == "Server Person"


# ------------------------------------------------------------------ approved permissions limit the key
def app_key(client, host_key, app):
    return {"Authorization": wanted_row(client, {"Authorization": host_key}, app)["app_key"]}


def test_the_routes_a_permission_covers_exist(client, world):
    for path in (ENTRIES, ITEMS):
        assert client.get(path, headers=world.h("sys")).status_code == 200, path


def test_a_key_does_what_its_permissions_allow_and_no_more(client, world, host_key):
    """Naming nobody, a key reaches no record whatever it holds, so what a permission opens is a team read."""
    ready(client, world, "reader", permissions=("api:teams.read", "api:entries.read"))
    h = app_key(client, host_key, "reader")
    assert client.get(TEAMS, headers=h).status_code == 200
    assert client.get(ENTRIES, headers=h).status_code == 403
    assert client.get(ITEMS, headers=h).status_code == 403
    assert client.post(ENTRIES, json={"title": "no"}, headers=h).status_code == 403


def test_a_write_permission_gives_a_key_alone_no_write(client, world, host_key):
    """A record permission counts for a person named or a job, never for the key alone."""
    ready(client, world, "writer", permissions=("api:entries.read", "api:entries.write"))
    h = app_key(client, host_key, "writer")
    assert client.post(ENTRIES, json={"title": "no"}, headers=h).status_code == 403
    assert client.post(ITEMS, json={"title": "no"}, headers=h).status_code == 403


def test_an_application_key_is_refused_on_every_other_route(client, world, host_key):
    """Every route under /api/v2, read from the application's own table, so a new route is limited by default."""
    ready(client, world, "fenced")
    h, checked = app_key(client, host_key, "fenced"), 0
    for method, path in sorted(set(_every_route(client.app))):
        url = _concrete(path)
        if method == "GET" and url.startswith(ENTRIES):
            continue
        if (method, path) in UNITS_ROUTES:      # an application asks for its own units with its own key, whatever it holds
            continue
        if client.request(method, url, json={}).status_code not in (401, 403):
            continue
        r = client.request(method, url, json={}, headers=h)
        assert r.status_code in (401, 403), (method, path, r.status_code, r.text[:120])
        checked += 1
    assert checked > 60


def test_a_gained_permission_is_refused_until_it_is_approved(client, world, host_key):
    ready(client, world, "gains")
    h = app_key(client, host_key, "gains")
    bigger = uploaded(client, world, "gains", "2.0.0", ("api:entries.read", "api:teams.read"))
    assert client.get(TEAMS, headers=h).status_code == 403
    assert want(client, world, "gains", bigger).status_code == 409
    assert client.get(TEAMS, headers=h).status_code == 403
    assert approve(client, world, bigger).status_code == 200
    assert want(client, world, "gains", bigger).status_code == 200
    assert client.get(TEAMS, headers=h).status_code == 200, "the same key, now approved"


def test_one_applications_permissions_do_not_reach_another(client, world, host_key):
    ready(client, world, "teams-app", permissions=("api:teams.read",))
    ready(client, world, "entries-app")
    assert client.get(TEAMS, headers=app_key(client, host_key, "teams-app")).status_code == 200
    assert client.get(TEAMS, headers=app_key(client, host_key, "entries-app")).status_code == 403


# ----------------------------------------------------------------------------- the mark is not here
def test_the_platform_holds_no_validated_setting(client, world):
    """The mark is in a server file. A setting of that name here would be something a stolen key could turn off."""
    h = world.h("sys")
    client.patch("/api/v2/config", json={"validated": "0"}, headers=h)
    assert "validated" not in client.get("/api/v2/config", headers=h).json()


# ------------------------------------------------------------------------------- the read-only rule
def test_the_record_is_answered_on_a_read_only_installation(client, world, host_key, read_only):
    assert client.get(WANTED, headers={"Authorization": host_key}).status_code == 200
    assert client.get(REPORTED, headers=world.h("sys")).status_code == 200


def test_every_write_here_is_refused_on_a_read_only_installation(client, world, host_key):
    pkg = ready(client, world, "held-while-read-only")
    next_one = uploaded(client, world, "held-while-read-only", "1.1.0")
    _set_read_only(client, world, True)
    try:
        assert approve(client, world, next_one).status_code == READ_ONLY_REFUSED
        assert want(client, world, "held-while-read-only", next_one).status_code == READ_ONLY_REFUSED
        assert report(client, host_key, "held-while-read-only", pkg).status_code == READ_ONLY_REFUSED
    finally:
        _set_read_only(client, world, False)


def _set_read_only(client, world, on):
    r = client.patch("/api/v2/oap/write-policy", json={"read_only": 1 if on else 0}, headers=world.h("sys"))
    assert r.status_code == 200, r.text
