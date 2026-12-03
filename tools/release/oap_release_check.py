#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads files it is given; no database, network, image engine or server)
"""LabLynx OAP 1.0.0's release check (#103 R91 (2), (3)).

    python3 tools/release/oap_release_check.py --version 1.0.0 \\
        --run hosted=<junit.xml> --run own-server=<junit.xml> \\
        --qualification-cases <cases.json> --qualification-result <result.json> \\
        --charter-evidence <evidence.json> [--map build/oap-1.0.0-requirements.json]

OAP 1.0.0 isn't released until every requirement of #103 in the release passes with all its checks on the release's
own images and packages, for the hosted setup and a customer's own server; the OAP qualification set (#115) passes in
full; and every condition of the Charter's 10.6 for OAP 1.0.0 has evidence for this exact release. A requirement left
out of the release is named in the map's left_out with John Jones's approval; without that approval the check fails
and names it. The 1.x promise list must carry John Jones's recorded approval (tools/oap_promise_list.py --release).

Inputs:
  --run SETUP=FILE          a JUnit XML report (pytest --junitxml) of the run on that setup's release images; one per
                            setup the map names. A check is a pytest node id, or a prefix of one (a file and test name
                            covers every parameter; a file name with '::' alone covers the file). Each check must match
                            at least one test case, and every matched case must have passed: failed, errored, skipped
                            or missing all refuse. A requirement whose map entry names owed_to_steps (part of it is
                            another release step's) is refused, naming each, until that part is built and moved in.
  --qualification-cases     the #115 set's case list: JSON with platform.cases[].id (or a plain list of ids)
  --qualification-result    {"version": "1.0.0", "cases": {id: "pass" | "fail" | ...}}: every case of the set passed
  --charter-evidence        {"release": "1.0.0", "conditions": [{"item": "10.6 (n)", "evidence": "<path or id>"}]}:
                            at least one condition, each with evidence, all for this release
  rulings (in the map)      #103 R111: each item in rulings_required has John Jones's recorded ruling; one that
                            compares needs an approved 3-only replacement (or is named in left_out); one that doesn't
                            stays a full requirement with all its checks.
Exit 0 only when nothing is refused; every refusal is printed with what it names.
"""
import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
MAP = os.path.join(REPO, "build", "oap-1.0.0-requirements.json")
APPROVER = "John Jones"


def read_junit(path):
    """{node id: outcome} from a JUnit XML report: passed, failed, error or skipped."""
    out = {}
    root = ET.parse(path).getroot()
    for tc in root.iter("testcase"):
        cls, name = tc.get("classname") or "", tc.get("name") or ""
        node = cls.replace(".", "/") + ".py::" + name if cls else name
        outcome = "passed"
        for child in tc:
            if child.tag in ("failure", "error", "skipped"):
                outcome = {"failure": "failed"}.get(child.tag, child.tag)
        out[node] = outcome
    return out


def matched(check, results):
    if check.endswith("::"):
        return {n: o for n, o in results.items() if n.startswith(check)}
    return {n: o for n, o in results.items() if n == check or n.startswith(check + "[")}


def requirement_refusals(rmap, runs):
    out = []
    left = rmap.get("left_out", {})
    for setup in rmap.get("setups", []):
        if setup not in runs:
            out.append("no run for the %s setup" % setup)
    for req, spec in rmap["in_release"].items():
        if req in left:
            appr = left[req]
            if appr.get("approved_by") != APPROVER or not appr.get("approved_at") or not appr.get("why"):
                out.append("%s is left out of the release without %s's recorded approval" % (req, APPROVER))
            continue
        checks = spec.get("checks") or []
        if not checks:
            out.append("%s has no checks" % req)
            continue
        for owed in spec.get("owed_to_steps") or []:
            out.append("%s still owes %s" % (req, owed))
        for setup, results in sorted(runs.items()):
            for check in checks:
                found = matched(check, results)
                if not found:
                    out.append("%s: %s did not run on the %s setup" % (req, check, setup))
                    continue
                bad = sorted(n for n, o in found.items() if o != "passed")
                for n in bad:
                    out.append("%s: %s %s on the %s setup" % (req, n, found[n], setup))
    for req in left:
        if req not in rmap["in_release"]:
            out.append("%s is left out but is not a requirement of this release's map" % req)
    return out


def ruling_refusals(rmap):
    """#103 R111: every item the map lists in rulings_required has John Jones's recorded ruling on whether it compares
    3 with the old notebook. 'compares' needs an approved 3-only replacement (the item's entry in in_release carries its
    checks) or the item named in left_out; 'does_not_compare' keeps the item a full requirement with every test."""
    out = []
    required = rmap.get("rulings_required")
    rulings = rmap.get("rulings") or {}
    if not required:
        return ["R111: the map lists no item that needs a ruling"]
    left = rmap.get("left_out", {})
    for req in required:
        ruling = rulings.get(req)
        if not ruling:
            out.append("R111: %s has no ruling" % req)
            continue
        if ruling.get("decided_by") != APPROVER:
            out.append("R111: the ruling on %s is not %s's" % (req, APPROVER))
        for key in ("decided_at", "source", "reason", "item_text_sha256"):
            if not ruling.get(key):
                out.append("R111: the ruling on %s has no %s" % (req, key))
        decision = ruling.get("decision")
        entry = rmap["in_release"].get(req)
        if decision == "does_not_compare":
            if ruling.get("replacement"):
                out.append("R111: %s is ruled not to compare, so it has no replacement" % req)
            if req in left:
                out.append("R111: %s is ruled not to compare, so it can't be left out of the release" % req)
            elif not entry or not entry.get("checks"):
                out.append("R111: %s is ruled not to compare and must stay a full requirement with all its checks" % req)
        elif decision == "compares":
            if req in left:
                continue
            rep = ruling.get("replacement") or {}
            if not rep.get("spec"):
                out.append("R111: %s compares and has no replacement named" % req)
            elif rep.get("status") != "approved" or rep.get("approved_by") != APPROVER or not rep.get("approved_at"):
                out.append("R111: %s compares and its replacement (%s) is not approved by %s" % (req, rep["spec"], APPROVER))
            elif not entry or not entry.get("checks"):
                out.append("R111: %s's approved replacement has no checks in the map" % req)
        else:
            out.append("R111: the ruling on %s says %r, not compares or does_not_compare" % (req, decision))
    for req in rulings:
        if req not in required:
            out.append("R111: %s has a ruling but is not in rulings_required" % req)
    return out


def qualification_refusals(cases, result, version):
    ids = cases if isinstance(cases, list) else [c["id"] for c in (cases.get("platform") or {}).get("cases", [])]
    out = []
    if not ids:
        out.append("the #115 qualification set names no cases")
    if result.get("version") != version:
        out.append("the #115 result is for %s, not %s" % (result.get("version"), version))
    got = result.get("cases") or {}
    for cid in ids:
        if got.get(cid) != "pass":
            out.append("#115 %s: %s" % (cid, got.get(cid, "not run")))
    return out


def charter_refusals(evidence, version):
    out = []
    if evidence.get("release") != version:
        out.append("the Charter 10.6 evidence is for %s, not %s" % (evidence.get("release"), version))
    conds = evidence.get("conditions") or []
    if not conds:
        out.append("no Charter 10.6 condition has evidence")
    for c in conds:
        if not (c.get("item") and c.get("evidence")):
            out.append("Charter %s has no evidence" % (c.get("item") or "(unnamed condition)"))
    return out


def promise_refusals():
    sys.path.insert(0, os.path.join(REPO, "tools"))
    import oap_promise_list as P
    doc, problems = P.build()
    return ["R10: " + p for p in problems] + ["R91 (3): " + r for r in P.release_refusals(doc)]


def setting_refusals(folders):
    """R98, R65 (11): no shipped file turns on the act-for setting or turns the request limits off."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import required_settings_check as RS
    return ["R98: %s:%d %s" % f for f in RS.scan(folders)]


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def check(version, run_files, cases_path, result_path, evidence_path, map_path=MAP, promise=True, scan=None):
    refusals = []
    rmap = _load(map_path)
    sys.path.insert(0, REPO)
    from oap import __version__
    if version != rmap.get("version") or version != __version__:
        refusals.append("the release is %s, the map says %s and the code says %s" % (version, rmap.get("version"), __version__))
    runs = {}
    for setup, path in run_files.items():
        try:
            runs[setup] = read_junit(path)
        except (OSError, ET.ParseError) as ex:
            refusals.append("the %s run can't be read: %s" % (setup, type(ex).__name__))
    refusals += requirement_refusals(rmap, runs)
    refusals += ruling_refusals(rmap)
    for label, path in (("#115 case list", cases_path), ("#115 result", result_path), ("Charter 10.6 evidence", evidence_path)):
        if not path or not os.path.exists(path):
            refusals.append("no %s" % label)
    if cases_path and result_path and os.path.exists(cases_path) and os.path.exists(result_path):
        refusals += qualification_refusals(_load(cases_path), _load(result_path), version)
    if evidence_path and os.path.exists(evidence_path):
        refusals += charter_refusals(_load(evidence_path), version)
    if promise:
        refusals += promise_refusals()
    refusals += setting_refusals([os.path.join(REPO, "deploy"), os.path.join(REPO, "build")] + list(scan or []))
    return refusals


def main(argv=None):
    ap = argparse.ArgumentParser(prog="oap_release_check")
    ap.add_argument("--version", required=True)
    ap.add_argument("--run", action="append", default=[], metavar="SETUP=FILE")
    ap.add_argument("--qualification-cases")
    ap.add_argument("--qualification-result")
    ap.add_argument("--charter-evidence")
    ap.add_argument("--map", default=MAP)
    ap.add_argument("--scan", action="append", default=[], metavar="FOLDER",
                    help="a staged package, image context, stack file folder or template folder to scan (R98)")
    args = ap.parse_args(argv)
    runs = dict(r.split("=", 1) for r in args.run if "=" in r)
    refusals = check(args.version, runs, args.qualification_cases, args.qualification_result, args.charter_evidence,
                     args.map, scan=args.scan)
    for r in refusals:
        print("refused: " + r)
    print("OAP %s release check: %s (%d refusal(s))" % (args.version, "PASS" if not refusals else "REFUSED", len(refusals)))
    return 0 if not refusals else 1


if __name__ == "__main__":
    sys.exit(main())
