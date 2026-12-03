# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The API reference: the generated OpenAPI description made to say what each route means.

FastAPI writes the OpenAPI description from the routes themselves, which gives paths, methods and shapes but no meaning.
The endpoint catalog (docs/design/endpoints.json) holds the meaning: what a route is for, who may call it, whether the
installation write lock stops it, and what it records. A published copy does not carry the catalog, so
tools/oap_api_reference.py --write copies those things into operations.json beside this file, and enrich() lays
them over the description. The same description is served at /api/v2/openapi.json and, to signed-in people only, at
/api/v2/oap/api-docs/openapi.json, where the Swagger page (X-160) reads it. tools/oap_api_reference.py --check fails when
the routes, the catalog, operations.json and the description disagree in either direction.
"""
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
OPERATIONS = os.path.join(HERE, "operations.json")
SAMPLE = {"kind": "experiments", "ownkind": "entries", "lookup": "experiments_categories", "ownlookup": "entry_categories"}

LOCK_TEXT = {
    "open": "Never stopped by the installation write lock.",
    "locked": "Refused while the installation is locked against changes.",
    "(3a)": "Works under the installation write lock only for the uses the lock allows.",
}
NO_ACCESS = "Returns no record, so no access to records is recorded."
ACCESS_KIND = "Each answer is recorded in the audit log as a %s access to records, before it is sent."


def shape(path):
    """A path with every parameter's name and converter left out: the catalog writes {id}, the API {rec_id}."""
    return re.sub(r"\{[^}]*\}", "{}", path)


def fits(catalog_path, route_path, route_regex):
    """Whether a served route answers a catalog path: the same shape, or the route's own pattern takes the catalog's literal
    segments (the API serves /{kind}/{rec_id}/{links:links} for the catalog's /{kind}/{id}/experiments_links)."""
    if shape(catalog_path) == shape(route_path):
        return True
    literal = re.sub(r"\{(\w+)[^}]*\}", lambda m: SAMPLE.get(m.group(1), "1"), catalog_path)
    return route_regex is not None and route_regex.match(literal) is not None


def served(app):
    """[(method, path, regex, endpoint, in_schema)] for every route the app serves, mounted routers followed. The path is
    the one the OpenAPI description uses: a parameter's converter ('{kind:ownkind}') is left out."""
    out = []

    def walk(routes):
        for r in routes:
            inner = getattr(r, "original_router", None)
            if inner is not None:
                walk(inner.routes)
                continue
            for m in (getattr(r, "methods", None) or set()) - {"HEAD", "OPTIONS"}:
                out.append((m, getattr(r, "path_format", r.path), getattr(r, "path_regex", None), getattr(r, "endpoint", None),
                            bool(getattr(r, "include_in_schema", True))))
    walk(app.routes)
    return out


def operations():
    with open(OPERATIONS, encoding="utf-8") as fh:
        return json.load(fh)


def description_of(entry):
    """The words under one operation: who, the write lock, what is recorded, then the inputs and the answer."""
    lines = ["**Who may call it:** " + entry["who"] + "."]
    lines.append("**Write lock:** " + LOCK_TEXT[entry["lock"]])
    access = entry.get("access")
    recorded = NO_ACCESS if access in (None, "none") else ACCESS_KIND % access
    extra = " ".join(entry.get("audited") or [])
    lines.append("**What it records:** " + recorded + (" " + extra if extra else ""))
    for label, key in (("Inputs", "params"), ("Body", "body"), ("Answer", "response"), ("Status codes", "codes")):
        if entry.get(key):
            lines.append("**%s:** %s" % (label, entry[key]))
    return "\n\n".join(lines)


def enrich(app, schema):
    """schema with each operation given its catalog entry's summary, description and marks. A route with no entry is left as
    FastAPI wrote it, which tools/oap_api_reference.py --check refuses at build."""
    entries = [e for e in operations() if not e.get("withdrawn")]
    for method, path, rx, _endpoint, in_schema in served(app):
        op = (schema.get("paths", {}).get(path) or {}).get(method.lower())
        if op is None or not in_schema:
            continue
        hit = [e for e in entries if e["method"] == method and fits(e["path"], path, rx)]
        if not hit:
            continue
        hit = [e for e in hit if shape(e["path"]) == shape(path)] or hit
        if len(hit) == 1:
            op["summary"] = hit[0]["summary"]
            op["description"] = description_of(hit[0])
        else:
            op["summary"] = "%s (%d variants)" % (hit[0]["summary"], len(hit))
            op["description"] = "\n\n---\n\n".join("**%s: %s**\n\n%s" % (e["path"], e["summary"], description_of(e)) for e in hit)
        op["tags"] = [hit[0]["family"]]
        op["x-oap-catalog-ids"] = [e["id"] for e in hit]
        op["x-oap-write-lock"] = sorted({e["lock"] for e in hit})
    schema["tags"] = [{"name": f} for f in sorted({t for p in schema.get("paths", {}).values() for o in p.values()
                                                    for t in (o.get("tags") or [])})]
    return schema


def install(app):
    """Make app.openapi() give the enriched description (built once, kept)."""
    from fastapi.openapi.utils import get_openapi

    def openapi():
        if app.openapi_schema is None:
            raw = get_openapi(title=app.title, version=app.version, openapi_version=app.openapi_version,
                              description=app.description, routes=app.routes, servers=app.servers)
            app.openapi_schema = enrich(app, raw)
        return app.openapi_schema
    app.openapi = openapi
