#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads this repository's catalog and builds the API in memory; no database, network or server)
"""The API reference's build check (X-160 to X-162).

    python3 tools/oap_api_reference.py --write     write oap/apidocs/operations.json from docs/design/endpoints.json
    python3 tools/oap_api_reference.py --check     exit 1 when the running app's routes, the catalog, operations.json and
                                                   the OpenAPI description disagree, in either direction

The check names each disagreement: a route served and not in the catalog, a catalog entry not served, operations.json
that differs from the catalog, an operation missing from the description or left without its catalog words, and a
description operation no route serves."""
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
CATALOG = os.path.join(REPO, "docs", "design", "endpoints.json")
from oap import apidocs  # noqa: E402

# Routes the app serves that are in neither the catalog nor the description: the probes (never promised).
HIDDEN = {("GET", "/healthz"), ("GET", "/readyz"), ("GET", "/metrics")}
# Not in the description, and in the catalog: the description itself.
SELF = {("GET", "/api/v2/openapi.json")}
REFERENCE = re.compile(r"#\d|\bR\d{2,3}\b")


def _audited(notes):
    """The sentences of a catalog note that say what a route records, without requirement numbers."""
    out = []
    for s in re.split(r"(?<=[.])\s+", notes or ""):
        if re.search(r"\b(Audited|audit entry|recorded|Records)\b", s) and not REFERENCE.search(s):
            out.append(clean(s))
    return out


def clean(text):
    """A catalog sentence without its requirement and defect numbers (#103 R107 (2), R72, D.2760, A56): they mean something to the
    people who wrote the specification, not to someone reading the API reference."""
    n = r"(?:#\d+ )?R\d+(?: \(\d+[a-z]?\))*"
    text = re.sub(r"\s*[;,]?\s*\(?(?:%s)(?:,? (?:and )?(?:%s))*\)?" % (n, n), "", text or "")
    text = re.sub(r"\s*\(#\d+ v\d+(?:\([a-z0-9]+\))*\)", "", text)
    text = re.sub(r"\s*\((?:D|A)\.?\d+\)|\s*\b#\d+\b", "", text)
    text = re.sub(r"\(\s*[,;]?\s*\)", "", text)
    return re.sub(r"\s+([;,.)])", r"\1", text).strip()


def digest(catalog):
    rows = []
    for e in catalog:
        rows.append({"id": e["id"], "family": e["family"], "method": e["method"], "path": e["path"], "summary": clean(e["summary"]),
                     "who": clean(str(e.get("perm") or "")).rstrip("."), "lock": e["lock"], "access": e.get("access"),
                     "audited": _audited(e.get("notes")), "params": clean(e.get("params")), "body": clean(e.get("body")),
                     "response": clean(e.get("response")), "codes": e.get("codes", ""),
                     **({"withdrawn": True} if e.get("withdrawn") else {})})
    return rows


def text_of(rows):
    return json.dumps(rows, indent=1, ensure_ascii=False) + "\n"


def make_app():
    from oap import settings as settings_mod
    from oap.main import create_app
    cfg = settings_mod.Settings(database_url="postgresql:///api_reference?host=/nonexistent",
                                api_key_pepper_file="/nonexistent/pepper", files_root="/nonexistent/files",
                                base_url="http://api-reference.invalid")
    return create_app(cfg)


def problems(app, catalog=None, shipped=None):
    catalog = catalog if catalog is not None else json.load(open(CATALOG, encoding="utf-8"))
    out = []
    if shipped is None:
        shipped = apidocs.operations()
    if shipped != digest(catalog):
        out.append("oap/apidocs/operations.json is not what the catalog gives (run tools/oap_api_reference.py --write)")
    routes = apidocs.served(app)
    live = [e for e in catalog if not e.get("withdrawn")]
    for m, p, rx, _ep, _sch in routes:                       # routes against the catalog, both ways
        if (m, p) in HIDDEN or p.startswith("/api/v2/occ"):
            continue
        if not any(e["method"] == m and apidocs.fits(e["path"], p, rx) for e in live):
            out.append("%s %s is served and not in the catalog" % (m, p))
    for e in live:
        if not any(m == e["method"] and apidocs.fits(e["path"], p, rx) for m, p, rx, _ep, _sch in routes):
            out.append("%s %s %s is in the catalog and not served" % (e["id"], e["method"], e["path"]))
    for e in catalog:
        if e.get("withdrawn") and any(m == e["method"] and apidocs.shape(p) == apidocs.shape(e["path"]) for m, p, *_ in routes):
            out.append("%s is withdrawn and still served" % e["id"])
    spec = app.openapi()                                     # the description against the routes, both ways
    in_spec = {(m.upper(), p) for p, ops in spec["paths"].items() for m in ops}
    for m, p, _rx, _ep, sch in routes:
        if sch and (m, p) not in in_spec:
            out.append("%s %s is served and missing from the OpenAPI description" % (m, p))
        if not sch and (m, p) not in HIDDEN | SELF:
            out.append("%s %s is served, not in the description and not named as hidden" % (m, p))
    for m, p in sorted(in_spec - {(m, p) for m, p, *_ in routes}):
        out.append("%s %s is in the OpenAPI description and not served" % (m, p))
    ids = {e["id"] for e in live}
    described = set()
    for p, ops in spec["paths"].items():                     # the description against the catalog
        for m, op in ops.items():
            mine = op.get("x-oap-catalog-ids")
            if not mine:
                out.append("%s %s has no catalog words in the OpenAPI description" % (m.upper(), p))
                continue
            described.update(mine)
            out.extend("%s %s names catalog entry %s, which is not live" % (m.upper(), p, i) for i in mine if i not in ids)
            for needle in ("Who may call it", "Write lock", "What it records"):
                if needle not in (op.get("description") or ""):
                    out.append("%s %s says nothing under '%s'" % (m.upper(), p, needle))
    hidden_shapes = {(m, apidocs.shape(p)) for m, p in HIDDEN | SELF}
    for e in live:
        if e["id"] not in described and (e["method"], apidocs.shape(e["path"])) not in hidden_shapes:
            out.append("%s is in the catalog and not in the OpenAPI description" % e["id"])
    if REFERENCE.search(text_of(shipped)) or "otebook" in text_of(shipped) or "otebook" in json.dumps(spec):
        out.append("a requirement number or the word the Platform never names is in the reference")
    return out


def main(argv):
    if "--write" in argv:
        with open(apidocs.OPERATIONS, "w", encoding="utf-8") as fh:
            fh.write(text_of(digest(json.load(open(CATALOG, encoding="utf-8")))))
        print("wrote", apidocs.OPERATIONS)
        return 0
    bad = problems(make_app())
    for b in bad:
        print(b)
    print("API reference: %s" % ("%d disagreements" % len(bad) if bad else "routes, catalog and description agree"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
