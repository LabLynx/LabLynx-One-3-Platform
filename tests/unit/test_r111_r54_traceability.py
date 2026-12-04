# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - reads the Platform's own catalog, whose paths keep the Compatibility API's names
"""Every call made to the Platform, and every route it serves, is traced to a named catalog entry (#103 R54, replacing the
traceability that named another product's functions; John Jones, Home task 1222, question 573).

(1) Every call the Platform's own programs make (the Admin program's calls and the Host's calls, read from their source)
    names a live catalog entry by method and path.
(2) Every live catalog entry is traced onward to what serves it: a route the app serves, and a requirement that checks it
    (the catalog's probes, a step in tests/catalog_requests.json, or its reason for not being there yet).
(3) The check fails on an unmapped call: a call with no entry, planted here, is found; so is an entry served by no route.
The capability list of the product built on the Platform is kept with that product (#114 R50), and its calls to the
Platform are traced there against this same catalog. Nothing here reads any other product. No database."""
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tools"))
ADMIN_CALL = re.compile(r"""call\(\s*'(GET|POST|PUT|PATCH|DELETE)',\s*([`'])(/[^`']*)\2""")
HOST_CALL = re.compile(r"""\bhost\.call\(\s*"(GET|POST|PUT|PATCH|DELETE)",\s*"(/[^"]*)\"""")
ARGS_CALL = re.compile(r"""\b_answer\(\s*host,\s*"(%d/[a-z]+)""")
SELF_CALL = re.compile(r"""\bself\.call\(\s*"(GET|POST|PUT|PATCH|DELETE)",\s*"(/oap/[^"]*)\"""")


def _json(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return json.load(fh)


def _tracked(prefix, suffix):
    out = subprocess.run(["git", "-C", REPO, "ls-files", prefix], capture_output=True, text=True, check=True).stdout.split("\n")
    return [f for f in out if f.endswith(suffix)]


def _shape(path):
    path = re.sub(r"\$\{[^}]*\}|%[ds]|\{[^}]*\}", "{}", path.split("?", 1)[0])
    return path.rstrip("/") or "/"


def _calls():
    """(file, method, path as the catalog writes it) for every call the Platform's own programs make."""
    out = []
    for f in _tracked("admin/js", ".js"):
        with open(os.path.join(REPO, f), encoding="utf-8") as fh:
            for m in ADMIN_CALL.finditer(fh.read()):
                out.append((f, m.group(1), "/api/v2" + _shape(m.group(3))))
    for f in _tracked("host/oap_host", ".py"):
        if f.endswith("provisioner.py"):
            continue                     # that one calls the server's provisioning service, not the Platform
        with open(os.path.join(REPO, f), encoding="utf-8") as fh:
            text = fh.read()
        for rx in (HOST_CALL, SELF_CALL):
            for m in rx.finditer(text):
                if m.group(2) != "/oap/store/requests/%s":        # the store's helper: its three steps are listed below
                    out.append((f, m.group(1), "/api/v2" + _shape(m.group(2))))
        for m in ARGS_CALL.finditer(text):               # the store's answers: POST /oap/store/requests/<number>/<step>
            out.append((f, "POST", "/api/v2/oap/store/requests/" + _shape(m.group(1))))
    return out


def _fits(template, shape):
    rx = "^" + re.sub(r"\\\{[^/]+?\\\}", "[^/]+", re.escape(_shape(template))) + "$"
    return re.match(rx, shape) is not None


def unmapped(calls, catalog):
    live = [e for e in catalog if not e.get("withdrawn")]
    return ["%s: %s %s" % (f, m, p) for f, m, p in calls
            if not any(e["method"] == m and _fits(e["path"], p) for e in live)]


def test_every_call_the_platforms_own_programs_make_has_a_named_catalog_entry():
    calls = _calls()
    assert len([c for c in calls if c[0].startswith("admin/")]) >= 30 and len([c for c in calls if c[0].startswith("host/")]) >= 4
    assert unmapped(calls, _json("docs", "design", "endpoints.json")) == []


def test_a_call_with_no_catalog_entry_is_found():
    catalog = _json("docs", "design", "endpoints.json")
    planted = _calls() + [("admin/js/x.js", "GET", "/api/v2/oap/no-such-thing"), ("admin/js/x.js", "PATCH", "/api/v2/experiments/{}/nothing")]
    assert unmapped(planted, catalog) == ["admin/js/x.js: GET /api/v2/oap/no-such-thing",
                                          "admin/js/x.js: PATCH /api/v2/experiments/{}/nothing"]


def test_every_live_catalog_entry_is_served_and_traced_to_a_check_or_a_stated_reason():
    import oap_api_reference as R
    from oap import apidocs
    catalog = _json("docs", "design", "endpoints.json")
    steps = _json("tests", "catalog_requests.json")
    exercised = {s["step"] for s in steps["steps"]}
    tests = ""
    for f in _tracked("tests/unit", ".py"):
        if not f.endswith("test_r111_r54_traceability.py"):
            with open(os.path.join(REPO, f), encoding="utf-8", errors="replace") as fh:
                tests += fh.read()
    tests = re.sub(r"\$\{[^}]*\}|%[ds]|\{[^}]*\}", "{}", tests)

    def named_by_a_test(path):
        tail = _shape(path).replace("/api/v2", "", 1)
        rx = re.escape(tail).replace(re.escape("{}"), r"[^/\"'\s?]+")
        if re.search(rx + r"(?![\w/-])", tests):
            return True
        # a test that builds the path from a base and a last piece names the last literal piece on its own
        last = [s for s in tail.split("/") if s and s != "{}"][-1]
        return re.search(r"[\"'/]%s[\"'/?]" % re.escape(last), tests) is not None
    not_yet = set(steps["not_yet"])
    routes = apidocs.served(R.make_app())
    loose = []
    for e in catalog:
        if e.get("withdrawn"):
            continue
        if not any(m == e["method"] and apidocs.fits(e["path"], p, rx) for m, p, rx, *_ in routes):
            loose.append("%s is served by no route" % e["id"])
        if not (e["probes"] or e["id"] in exercised or e["id"] in not_yet or named_by_a_test(e["path"])):
            loose.append("%s has no probe, no step, no stated reason and no test that calls it" % e["id"])
    assert loose == [], loose
