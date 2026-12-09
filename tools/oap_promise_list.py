#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads this repository's catalog and builds the API in memory; no database, network or server)
"""The 1.x promise list for LabLynx OAP 1.0.0 (#103 R91 (3), R10).

    python3 tools/oap_promise_list.py --write     write docs/oap-1x-promise.json from the catalog and the running API
    python3 tools/oap_promise_list.py --check     exit 1 when the file differs from what they give now, or when the
                                                  catalog and the running API disagree (R10)
    python3 tools/oap_promise_list.py --release   also exit 1 unless docs/release/oap-1x-promise-approval.json records
                                                  John Jones's approval of exactly this file, and every listed change
                                                  is built (A125)

Every route of the published endpoint catalog (docs/design/endpoints.json) is listed with its inputs and answers,
marked covered or not covered, with the reason for each one that isn't. A route is covered unless it is held out of
this release in build/boundary.oap.json or the catalog marks it withdrawn (a withdrawn route must not be served). A name with an end date (the old names of api/old_names.py, which stop on
settings.OLD_NAMES_UNTIL) is never covered. The changes R91 (3) names are listed apart, each with whether the running
API has it yet. In later 1.x releases covered parts may gain optional inputs and answer fields; nothing covered is
removed, renamed or given another meaning.
"""
import argparse
import hashlib
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOG = os.path.join(REPO, "docs", "design", "endpoints.json")
BOUNDARY = os.path.join(REPO, "build", "boundary.oap.json")
OUT = os.path.join(REPO, "docs", "oap-1x-promise.json")
APPROVAL = os.path.join(REPO, "docs", "release", "oap-1x-promise-approval.json")
APPROVER = "John Jones"

# Routes the API serves that are not part of the published catalog: the probes and the schema, never promised.
NOT_CATALOG = {("GET", "/healthz"), ("GET", "/readyz"), ("GET", "/metrics"), ("GET", "/api/v2/openapi.json")}
# Routes in the running API but in no catalog entry: each is named here with why, so none is promised by accident.

# R91 (3)'s listed changes: added before 1.0.0 so nothing in the promise breaks. Each names the requirement it comes
# from; `route` is how the running API is checked for it, where it is one route.
LISTED_CHANGES = (
    {"what": "the activity route", "requirement": "#103 R42", "route": ("POST", "/api/v2/oap/session/activity"), "built": True},
    {"what": "the access-recording route, its check, entries and answer", "requirement": "#103 R107 (10)",
     "route": ("POST", "/api/v2/oap/access-records"), "built": True},
    {"what": "the access-grant routes", "requirement": "#103 R114 (8)", "route": ("POST", "/api/v2/oap/access-grants"),
     "built": True},
    {"what": "the refusal of what the screen refuses", "requirement": "#103 R102", "route": None, "built": True},
    {"what": "the answer for a missing value, and 'not started', 'no numbers' and 'unavailable'", "requirement": "#9 R25",
     "route": None, "built": True},
    {"what": "the installation write lock route", "requirement": "#103 R115",
     "route": ("PUT", "/api/v2/oap/installation-write-lock"), "built": True},
    {"what": "the lock state and end time in X-25", "requirement": "#103 R115", "route": None, "built": True},
    {"what": "the site administrators' state in X-25", "requirement": "#103 R92 (2)", "route": None, "built": True},
    {"what": "X-28's answer with no key for R115 (3)'s replacement", "requirement": "#103 R115 (3)", "route": None, "built": True},
    {"what": "the one route for a later sealed record (PKG-33 to PKG-36)", "requirement": "#103 R115 (3), #111 R67 (1) (c)",
     "route": ("POST", "/api/v2/oap/sealed-records"), "built": True},
    {"what": "how long reads wait for the audit chain's lock", "requirement": "#103 R107 (7)", "route": ("GET", "/metrics"),
     "built": True},
    {"what": "the provider check fields", "requirement": "#103 R93 (3)", "route": None, "built": True},
    {"what": "the provider multi-factor state", "requirement": "#103 R95 (7)", "route": None, "built": True},
    {"what": "the fields and answers of R117, R119 and R120", "requirement": "#103 R117, R119, R120", "route": None, "built": True},
    {"what": "R37's optional request number with its answers", "requirement": "#103 R37", "route": ("POST", "/api/v2/{kind}"),
     "built": True},
    {"what": "the site-scope key limits and refusal counts", "requirement": "#103 R121", "route": None, "built": True},
    {"what": "X-03's result, checks and outside_copy; X-25's audit_copy", "requirement": "#103 R89 (5), R88 (5)",
     "route": ("GET", "/api/v2/oap/audit/verify"), "built": True},
)


def _routes():
    """(method, path) of every route the API serves, from the app itself, built in memory with no database."""
    os.environ.setdefault("OAP_NO_AUTOAPP", "1")
    sys.path.insert(0, REPO)
    from oap import settings as settings_mod
    from oap.main import create_app
    cfg = settings_mod.Settings(database_url="postgresql:///promise_list?host=/nonexistent",
                                api_key_pepper_file="/nonexistent/pepper", files_root="/nonexistent/files",
                                base_url="http://promise-list.invalid")
    app = create_app(cfg)

    def walk(routes):
        for r in routes:
            inner = getattr(r, "original_router", None)
            if inner is not None:
                yield from walk(inner.routes)
            else:
                yield r
    out = set()
    for r in walk(app.routes):
        for m in (getattr(r, "methods", None) or set()) - {"HEAD", "OPTIONS"}:
            out.add((m, r.path, getattr(r, "path_regex", None)))
    return out


def _old_names():
    sys.path.insert(0, REPO)
    from oap import settings as settings_mod
    from oap.api import old_names
    ends = settings_mod.OLD_NAMES_UNTIL.isoformat()
    return [{"name": old_names.OLD_PREFIX + "/...", "what": "the platform's former route prefix (redirects)", "ends": ends},
            {"name": old_names.OLD_COOKIE, "what": "the former session cookie", "ends": ends},
            {"name": "occ_<id>_<secret>", "what": "API keys made with the former prefix", "ends": ends},
            {"name": "occ_version, occ_api_revision, occ_source_url", "what": "former /info fields", "ends": ends},
            {"name": "the former record kind values", "what": "kind values the routes took before", "ends": ends}]


def shape(path):
    """A path with every parameter's name and converter left out: the catalog writes {id}, the API {rec_id}."""
    return re.sub(r"\{[^}]*\}", "{}", path)


SAMPLE = {"kind": "experiments", "ownkind": "entries", "lookup": "experiments_categories", "ownlookup": "entry_categories"}


def matches(catalog_path, served):
    """Whether a served route (method, path, regex) answers a catalog path: the same shape, or the route's own pattern
    takes the catalog's literal segments (the API serves /{kind}/{rec_id}/{links:links} for the catalog's
    /{kind}/{id}/experiments_links), with each catalog parameter given a sample value."""
    _m, path, rx = served
    if shape(catalog_path) == shape(path):
        return True
    literal = re.sub(r"\{(\w+)[^}]*\}", lambda mm: SAMPLE.get(mm.group(1), "1"), catalog_path)
    return rx is not None and rx.match(literal) is not None


def build():
    with open(CATALOG, encoding="utf-8") as fh:
        catalog = json.load(fh)
    with open(BOUNDARY, encoding="utf-8") as fh:
        held = {}
        for num, h in json.load(fh).get("held_back", {}).items():
            for eid in (h.get("platform") or {}).get("endpoints", []):
                held[eid] = "held out of this release (#%s)" % num
    served = _routes()
    running = {(m, shape(p)) for m, p, _rx in served}
    problems = []
    catalogued = set()
    entries = []
    for e in catalog:
        key = (e["method"], shape(e["path"]))
        hit = [(m, p) for m, p, rx in served if m == e["method"] and matches(e["path"], (m, p, rx))]
        withdrawn = e.get("withdrawn")
        if withdrawn:
            # A withdrawn catalog entry must not be served: only an exact route counts, a generic one may refuse it.
            if any(shape(p) == key[1] for _m, p in hit):
                problems.append("%s %s %s is withdrawn and still served" % (e["id"], e["method"], e["path"]))
        else:
            catalogued.update((m, shape(p)) for m, p in hit)
            catalogued.add(key)
            if not hit:
                problems.append("%s %s %s is in the catalog and not served" % (e["id"], e["method"], e["path"]))
        reason = withdrawn or held.get(e["id"])
        entries.append({"id": e["id"], "method": e["method"], "path": e["path"], "params": e.get("params", ""),
                        "body": e.get("body", ""), "response": e.get("response", ""), "codes": e.get("codes", ""),
                        "covered": reason is None, "reason": reason})
    old_prefix = "/api/v2/occ"
    for m, p in sorted(running - catalogued - NOT_CATALOG):
        if not p.startswith(old_prefix):
            problems.append("%s %s is served and not in the catalog" % (m, p))
    changes = []
    for c in LISTED_CHANGES:
        built = bool(c.get("built")) and (c["route"] is None or (c["route"][0], shape(c["route"][1])) in running)
        changes.append({"what": c["what"], "requirement": c["requirement"], "built": built})
    doc = {"format": 1, "for": "LabLynx OAP 1.0.0 and every later 1.x release",
           "rule": "Every covered route keeps its documented inputs and answers in every 1.x release. Later 1.x releases "
                   "may add optional inputs and answer fields; nothing covered is removed, renamed or given another "
                   "meaning, except for a serious security problem as the Charter sets out. A name with an end date is "
                   "never covered. Support for a key made by 2.x is not part of the promise (#103 R42).",
           "routes": entries, "end_dated_names": _old_names(), "listed_changes": changes}
    return doc, problems


def text_of(doc):
    return json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def release_refusals(doc, approval_path=APPROVAL, promise_path=OUT):
    """Why the release is refused on this list, or [] (R91 (2), (3); A125)."""
    out = []
    for e in doc["routes"]:
        if e["covered"] and any(e["path"].startswith(n["name"].rstrip("/.")) for n in doc["end_dated_names"]
                                if n["name"].startswith("/")):
            out.append("%s is covered and has an end date" % e["id"])
    for c in doc["listed_changes"]:
        if not c["built"]:
            out.append("listed change not built: %s (%s)" % (c["what"], c["requirement"]))
    try:
        with open(approval_path, encoding="utf-8") as fh:
            appr = json.load(fh)
        with open(promise_path, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
    except (OSError, ValueError):
        out.append("no recorded approval of the promise list by %s (A125)" % APPROVER)
        return out
    if appr.get("approved_by") != APPROVER or appr.get("sha256") != digest or not appr.get("approved_at"):
        out.append("the recorded approval is not %s's approval of exactly this list (A125)" % APPROVER)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="oap_promise_list")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    g.add_argument("--release", action="store_true")
    args = ap.parse_args(argv)
    doc, problems = build()
    if args.write:
        with open(OUT, "w", encoding="utf-8") as fh:
            fh.write(text_of(doc))
    for p in problems:
        print("R10: " + p)
    stale = False
    if not args.write:
        try:
            with open(OUT, encoding="utf-8") as fh:
                stale = fh.read() != text_of(doc)
        except OSError:
            stale = True
        if stale:
            print("docs/oap-1x-promise.json is not what the catalog and the running API give now: run --write")
    refusals = release_refusals(doc) if args.release else []
    for r in refusals:
        print("release refused: " + r)
    covered = sum(1 for e in doc["routes"] if e["covered"])
    print("%d routes, %d covered, %d not covered; %d end-dated names; %d of %d listed changes built"
          % (len(doc["routes"]), covered, len(doc["routes"]) - covered, len(doc["end_dated_names"]),
             sum(1 for c in doc["listed_changes"] if c["built"]), len(doc["listed_changes"])))
    return 1 if problems or stale or refusals else 0


if __name__ == "__main__":
    sys.exit(main())
