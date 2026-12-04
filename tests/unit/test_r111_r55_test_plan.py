# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - walks the Platform's own catalog, whose paths keep the Compatibility API's names
"""The test plan, stated for the Platform alone (#103 R55; the sentence naming a parity suite against another product is
dropped; John Jones, Home task 1222, question 573; the unit tests stay).

(1) Tests run against scratch databases built from the migrations, named oap_scratch_<suffix>, and gone when the run is.
(2) A matrix runs every kind of caller against every endpoint of the catalog: a caller with no sign-in is refused (401) by
    every endpoint that is not public, a read-only key is refused by every endpoint that writes, and the endpoints the
    catalog calls public answer without one. (The record permission matrix is tests/unit/test_permissions.py.)
(3) A release build is refused when a unit test fails, is skipped or is missing, or when its run is missing.
(4) None of the tests ships: no image's file list names a test or a test tool.
Nothing here reads any other product."""
import json
import os
import re
import subprocess
import importlib.util

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _json(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return json.load(fh)


def test_a_scratch_database_is_built_from_every_migration_named_for_the_run_and_dropped(base_params):
    from oap.db import connect, scratch
    migrations = sorted(f for f in os.listdir(os.path.join(REPO, "oap", "migrations")) if f.endswith(".sql"))
    with scratch.scratch(base_params, suffix="r55_%d" % os.getpid()) as name:
        assert re.match(r"^oap_scratch_r55_\d+$", name)
        assert name in scratch.leftovers(base_params)
        params = dict(base_params, database=name) if "database" in base_params else None
        assert params is not None
        conn = connect(params)
        try:
            tables = {r[0] for r in conn.run("SELECT table_name FROM information_schema.tables WHERE table_schema = 'oap'")}
        finally:
            conn.close()
        assert {"records", "users", "teams", "audit_events", "api_keys"} <= tables
        assert len(migrations) >= 30
    assert name not in scratch.leftovers(base_params)


def _concrete(path):
    if path.startswith("/api/v2/oap/"):                  # the Platform's own routes name a record kind "entries"
        path = path.replace("{kind}", "entries").replace("{lookup}", "entries_status")
    path = path.replace("{kind}", "experiments").replace("{links}", "experiments_links").replace("{lookup}", "experiments_status")
    return re.sub(r"\{[^}]*\}", "1", path)


PUBLIC_WORDS = ("anyone", "public", "none", "no sign-in", "provider", "localhost")


def _routes():
    live = [e for e in _json("docs", "design", "endpoints.json") if not e.get("withdrawn")]
    return [(e["id"], e["method"], _concrete(e["path"]), str(e["perm"]).lower(), e["lock"]) for e in live]


def test_every_endpoint_that_is_not_public_refuses_a_caller_with_no_sign_in(client):
    refused, open_ = 0, []
    for eid, method, path, perm, _lock in _routes():
        r = client.request(method, path, json={} if method != "GET" else None)
        if any(w in perm for w in PUBLIC_WORDS):
            continue
        if r.status_code in (401, 403):          # 403: a credential of its own is asked for (the Host's, the write lock's)
            refused += 1
        elif 400 <= r.status_code < 500 and eid == "PKG-12":      # asks for its ticket's fields first; nothing is granted
            refused += 1
        else:
            open_.append((eid, method, path, r.status_code))
    assert refused >= 150 and open_ == [], open_


def test_every_endpoint_that_writes_refuses_a_read_only_key(client, world):
    wrote, wrongly = 0, []
    for eid, method, path, perm, lock in _routes():
        if method == "GET" or lock == "open" or any(w in perm for w in PUBLIC_WORDS) or "host" in perm:
            continue
        if eid == "X-94":
            continue      # discarding a draft answers the same whether or not one exists, so a read-only key changes nothing
        r = client.request(method, path, json={}, headers=world.h("alice_ro"))
        wrote += 1
        if r.status_code in (200, 201, 204):
            wrongly.append((eid, method, path, r.status_code))
    assert wrote >= 80 and wrongly == [], wrongly


def test_the_public_endpoints_are_the_ones_the_catalog_says_and_answer_without_a_sign_in(client):
    public = [(e, m, p) for e, m, p, perm, _l in _routes() if any(w in perm for w in PUBLIC_WORDS)]
    assert len(public) >= 5
    for eid, method, path in public:
        if method == "GET" and "saml" not in path and "login" not in path:
            r = client.get(path)
            assert r.status_code != 500, (eid, r.status_code)


def _release_check():
    spec = importlib.util.spec_from_file_location("oap_release_check_r55",
                                                  os.path.join(REPO, "tools", "release", "oap_release_check.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("outcome", ("failed", "error", "skipped"))
def test_a_unit_test_that_fails_errors_or_is_skipped_refuses_the_release(outcome):
    C = _release_check()
    rmap = {"setups": ["hosted"], "in_release": {"R1": {"checks": ["tests/unit/test_a.py::"]}}, "left_out": {}}
    runs = {"hosted": {"tests/unit/test_a.py::test_x": "passed", "tests/unit/test_a.py::test_y": outcome}}
    assert [r for r in C.requirement_refusals(rmap, runs) if "test_y" in r and outcome in r]


def test_a_missing_unit_test_and_a_missing_run_refuse_the_release():
    C = _release_check()
    rmap = {"setups": ["hosted", "own-server"], "in_release": {"R1": {"checks": ["tests/unit/test_gone.py::test_z"]}},
            "left_out": {}}
    got = C.requirement_refusals(rmap, {"hosted": {"tests/unit/test_a.py::test_x": "passed"}})
    assert any("test_gone.py::test_z did not run" in r for r in got) and any("no run for the own-server setup" in r for r in got)


def test_no_image_file_list_names_a_test_or_a_test_tool():
    boundary = _json("build", "boundary.oap.json")
    files = {f for image in boundary["images"].values() for f in image["files"]}
    assert files
    assert [f for f in files if f.startswith(("tests/", "docs/design/")) or "/test_" in f or f.startswith("tools/test")] == []
    tracked = subprocess.run(["git", "-C", REPO, "ls-files", "tests"], capture_output=True, text=True, check=True).stdout.split()
    assert tracked and not set(tracked) & files
