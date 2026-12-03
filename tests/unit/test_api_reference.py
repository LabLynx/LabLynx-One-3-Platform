# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The API reference (X-160 to X-162): a Swagger page for signed-in people, bundled, and a description that says what
each route means. Runs against this file's own scratch database; touches no live system."""
import hashlib
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "tools"))

import oap_api_reference as tool  # noqa: E402
from oap import apidocs  # noqa: E402
from oap.auth import apikeys, sessions  # noqa: E402

PAGE = "/api/v2/oap/api-docs"
URLS = (PAGE, PAGE + "/openapi.json", PAGE + "/assets/swagger-ui-bundle.js", PAGE + "/assets/init.js")


def _cookie(pool, cfg, world, who="alice"):
    with pool.tx() as tx:
        team = world.teams["A"]
        return sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users[who], team, hours=1)


def test_nobody_signed_out_sees_any_part_of_it(client):
    for url in URLS:
        r = client.get(url)
        assert r.status_code == 401, url
        assert "swagger" not in r.text.lower() and "openapi" not in r.text.lower()


def test_a_key_and_a_signed_in_session_see_the_page_and_its_files(client, world, pool, cfg):
    jar = {sessions.COOKIE: _cookie(pool, cfg, world)}
    for kw in ({"headers": world.h("alice")}, {"cookies": jar}):
        r = client.get(PAGE, **kw)
        assert r.status_code == 200 and "swagger-ui-bundle.js" in r.text, kw
        assert "default-src 'none'" in r.headers["content-security-policy"]
        assert "http://" not in r.text and "https://" not in r.text          # nothing loaded from outside
        assert client.get(PAGE + "/openapi.json", **kw).json()["openapi"].startswith("3.")
        js = client.get(PAGE + "/assets/swagger-ui-bundle.js", **kw)
        assert js.status_code == 200 and len(js.content) > 500000
        assert client.get(PAGE + "/assets/LICENSE", **kw).text.lstrip().startswith("Apache License")
        assert client.get(PAGE + "/assets/nothing.js", **kw).status_code == 404
        assert client.get(PAGE + "/assets/..%2f..%2fsettings.py", **kw).status_code in (400, 404, 422)


def test_the_page_makes_no_change_and_no_access_record(client, world, pool):
    with pool.tx() as tx:
        before = tx.val("SELECT count(*) FROM oap.audit_events")
    assert client.get(PAGE, headers=world.h("alice")).status_code == 200
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events") == before


def test_the_bundled_swagger_files_are_the_pinned_ones_and_recorded(client):
    pins = json.load(open(os.path.join(apidocs.HERE, "vendor.json"), encoding="utf-8"))
    for name, want in pins["files"].items():
        got = hashlib.sha256(open(os.path.join(apidocs.HERE, "%s-%s" % (pins["name"], pins["version"]), name), "rb").read()).hexdigest()
        assert got == want, name
    deps = json.load(open(os.path.join(REPO, "docs", "dependencies.json"), encoding="utf-8"))
    rec = [a for a in deps["bundled_assets"] if a["name"].startswith("Swagger UI")]
    assert rec and rec[0]["license"] == "Apache-2.0" and rec[0]["version"] == pins["version"]


def test_the_description_says_what_each_operation_means(client):
    spec = client.app.openapi()
    op = spec["paths"]["/api/v2/oap/corrections/{cid}/approve"]["post"]
    assert op["summary"].startswith("Approve a correction")
    text = op["description"]
    assert "Who may call it:" in text and "approvers" in text
    assert "Write lock:** Refused while the installation is locked" in text
    assert "What it records:" in text and "correction.approve" in text
    assert op["x-oap-write-lock"] == ["locked"] and op["x-oap-catalog-ids"] == ["X-113"]
    read = spec["paths"]["/api/v2/{kind}"]["get"]
    assert "recorded in the audit log as a" in read["description"]
    assert "#103" not in json.dumps(spec) and "otebook" not in json.dumps(spec)


def test_routes_catalog_and_description_agree_now(client):
    assert tool.problems(client.app) == []


def test_the_check_fails_in_each_direction(client):
    cat = json.load(open(tool.CATALOG, encoding="utf-8"))
    # a catalog entry no route serves
    ghost = dict(cat[0], id="X-999", path="/api/v2/oap/ghost-route")
    assert any("X-999" in p and "not served" in p for p in tool.problems(client.app, cat + [ghost], tool.digest(cat + [ghost])))
    # a route the catalog does not know
    cut = [e for e in cat if e["id"] != "X-160"]
    assert any("/api/v2/oap/api-docs is served and not in the catalog" in p for p in tool.problems(client.app, cut, tool.digest(cut)))
    # the shipped words no longer match the catalog
    assert any("operations.json" in p for p in tool.problems(client.app, cat, tool.digest(cat)[:-1]))
    # a description operation no route serves
    spec = client.app.openapi()
    spec["paths"]["/api/v2/oap/ghost-route"] = {"get": dict(spec["paths"][PAGE]["get"])}
    try:
        assert any("/api/v2/oap/ghost-route is in the OpenAPI description and not served" in p for p in tool.problems(client.app))
    finally:
        del spec["paths"]["/api/v2/oap/ghost-route"]
    # an operation left with FastAPI's own words
    spec["paths"][PAGE]["get"].pop("x-oap-catalog-ids")
    try:
        assert any("no catalog words" in p for p in tool.problems(client.app))
    finally:
        spec["paths"][PAGE]["get"]["x-oap-catalog-ids"] = ["X-160"]
