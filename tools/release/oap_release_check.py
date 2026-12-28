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
                            stays a full requirement with all its checks. The list must hold R111's own four (R28, R42,
                            R44, R49): a map that names fewer refuses.
  comparisons (in the map)  #103 R111: every requirement and check R111 lists as comparing 3 with the earlier product is
                            listed with its state. 'undecided' blocks: it stays required and no decision by John Jones is
                            on record. 'replaced' needs his approval by name of a 3-only replacement that names what
                            replaces it; 'moved' needs his approval by name of its move, unchanged, to another named
                            release. A comparison is never in this release's in_release or left_out without that.
  the checks themselves     #103 R111: no check is turned into a manual check or marked not required. Every check is a
                            pytest node id under tests/, every map entry carries only the known fields, and no check's
                            file reaches the earlier product (its database, its API settings, the workspace commands that
                            read it, its demonstration site or its database driver).
  --before-test-seal        #103 R111: only the R111 conditions above, with no runs. Exit 0 only when nothing is refused;
                            the step that builds the first test-sealed copy runs this first and stops on a refusal.
Exit 0 only when nothing is refused; every refusal is printed with what it names.
"""
import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
MAP = os.path.join(REPO, "build", "oap-1.0.0-requirements.json")
APPROVER = "John Jones"

# #103 v37 R111's own lists. Changing either is a change to the specification, not to the map.
R111_UNSETTLED = ("R28", "R42", "R44", "R49")
R111_COMPARISONS = ("R3", "R4", "R11", "R13", "R22", "R24", "R25", "R26", "R35", "R41", "R45", "R46", "R48", "R54",
                    "R55", "R56", "R57", "R64", "R68", "R69", "R70", "R10", "R78",
                    "A7", "A8", "A16", "A18", "A20", "A29", "A35", "A36", "A37", "A39", "A40", "A42", "A50", "A51",
                    "A61", "A67", "A68", "A69", "A81", "A84")
COMPARISON_STATES = ("undecided", "replaced", "moved")
ENTRY_KEYS = {"checks", "partial", "still_owed", "owed_to_steps", "note", "decision"}
CHECK_SHAPE = re.compile(r"^tests/[\w/]+\.py::[\w\[\]\-.,= ]*$")
# What reaching the earlier product looks like in a test file: its database settings, its API settings, the workspace
# commands that read or write it, its demonstration site, or its database driver.
EARLIER_PRODUCT = re.compile(r"\bELN_DB_\w+|\bELN_API_(?:BASE|KEY)\b|\beln-(?:query|write)\b|demo-teams\.lablynx\.one|"
                          r"^\s*(?:import|from)\s+(?:pymysql|MySQLdb|mysql)\b", re.M)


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
    3 with the earlier product. 'compares' needs an approved 3-only replacement (the item's entry in in_release carries its
    checks) or the item named in left_out; 'does_not_compare' keeps the item a full requirement with every test."""
    out = []
    required = rmap.get("rulings_required")
    rulings = rmap.get("rulings") or {}
    if not required:
        return ["R111: the map lists no item that needs a ruling"]
    for req in R111_UNSETTLED:
        if req not in required:
            out.append("R111: %s needs John Jones's ruling and the map doesn't list it" % req)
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


def comparison_refusals(rmap):
    """#103 R111: every comparison R111 lists stays required until John Jones approves, by name, its 3-only
    replacement or its move to another release. None is dropped, and none enters or leaves this release without that."""
    comps = rmap.get("comparisons")
    if not isinstance(comps, dict):
        return ["R111: the map lists none of the comparisons R111 keeps required"]
    out = []
    left = rmap.get("left_out", {})
    for item in R111_COMPARISONS:
        c = comps.get(item)
        if not c:
            out.append("R111: %s compares 3 with the earlier product and the map doesn't list it" % item)
            continue
        state = c.get("state")
        approved = c.get("approved_by") == APPROVER and c.get("approved_at") and c.get("source")
        if state == "undecided":
            out.append("R111: %s compares 3 with the earlier product and stays required: no decision by %s is on record"
                       % (item, APPROVER))
        elif state == "replaced":
            if not approved:
                out.append("R111: %s's 3-only replacement is not approved by %s by name" % (item, APPROVER))
            if not c.get("by"):
                out.append("R111: %s's replacement names no 3-only requirement or test" % item)
            for rep_ in c.get("by") or []:
                entry = rmap["in_release"].get(rep_)
                if entry is not None and not entry.get("checks"):
                    out.append("R111: %s's replacement %s has no checks in the map" % (item, rep_))
        elif state == "moved":
            if not approved:
                out.append("R111: %s's move is not approved by %s by name" % (item, APPROVER))
            if not c.get("to"):
                out.append("R111: %s is moved and names no release it moves to" % item)
        else:
            out.append("R111: %s's state is %r, not one of %s" % (item, state, ", ".join(COMPARISON_STATES)))
        if state != "replaced" and item in rmap["in_release"]:
            out.append("R111: %s compares 3 with the earlier product and is in this release without an approved 3-only "
                       "replacement" % item)
        if state != "moved" and item in left:
            out.append("R111: %s is a comparison and is left out without its move approved by name" % item)
    for item in comps:
        if item not in R111_COMPARISONS:
            out.append("R111: %s is listed as a comparison but R111 doesn't name it" % item)
    return out


def check_refusals(rmap, repo=REPO):
    """#103 R111: no check is turned into a manual check or marked not required, and none reaches the earlier product."""
    out = []
    files = {}
    for req, spec in rmap["in_release"].items():
        for key in sorted(set(spec) - ENTRY_KEYS):
            out.append("R111: %s carries %r, which the map doesn't allow (no check is manual, skipped or not required)"
                       % (req, key))
        for check in (spec.get("checks") or []) + (spec.get("partial") or []):
            if not isinstance(check, str) or not CHECK_SHAPE.match(check):
                out.append("R111: %s's check %r is not a test (a pytest node id under tests/)" % (req, check))
                continue
            files.setdefault(check.split("::", 1)[0], set()).add(req)
    for path, reqs in sorted(files.items()):
        try:
            with open(os.path.join(repo, path), encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            continue                    # a missing file is refused when its check doesn't run
        hit = EARLIER_PRODUCT.search(text)
        if hit:
            out.append("R111: %s (a check of %s) reaches the earlier product: %r"
                       % (path, ", ".join(sorted(reqs)), hit.group(0).strip()))
    return out


def test_seal_refusals(rmap, repo=REPO):
    """#103 R111: what must hold before the first test-sealed copy is built, and again at release."""
    return ruling_refusals(rmap) + comparison_refusals(rmap) + check_refusals(rmap, repo)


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


HOST_REPO = REPO


def host_api_refusals(repo=None):
    """#111 R71 (work list D.4528): a Host step that needs LabLynx OAP's API to finish or undo an update is refused when
    the release is built (host_api_check.py), at release and before the first test-sealed copy."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import host_api_check as HA
    return ["#111 R71: " + r for r in HA.refusals(repo or HOST_REPO)]


def deploy_file_refusals(tree=None):
    """#142 line 8.6f: every deploy file the Host's code, the permission rules and the unit files name is in the release
    (deploy_files_check.py). 3.0.3-rc3 shipped without oap-app-step@.service, which its own Host starts."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import deploy_files_check as DF
    return ["8.6f: " + r for r in DF.refusals(tree or REPO)]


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
    refusals += test_seal_refusals(rmap)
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
    refusals += host_api_refusals()
    refusals += deploy_file_refusals()
    return refusals


def main(argv=None):
    ap = argparse.ArgumentParser(prog="oap_release_check")
    ap.add_argument("--version", required=True)
    ap.add_argument("--before-test-seal", action="store_true",
                    help="#103 R111: only the conditions that must hold before the first test-sealed copy is built")
    ap.add_argument("--run", action="append", default=[], metavar="SETUP=FILE")
    ap.add_argument("--qualification-cases")
    ap.add_argument("--qualification-result")
    ap.add_argument("--charter-evidence")
    ap.add_argument("--map", default=MAP)
    ap.add_argument("--scan", action="append", default=[], metavar="FOLDER",
                    help="a staged package, image context, stack file folder or template folder to scan (R98)")
    args = ap.parse_args(argv)
    if args.before_test_seal:
        rmap = _load(args.map)
        refusals = test_seal_refusals(rmap) + host_api_refusals()
        if args.version != rmap.get("version"):
            refusals.insert(0, "the release is %s and the map says %s" % (args.version, rmap.get("version")))
        for r in refusals:
            print("refused: " + r)
        print("OAP %s before the first test-sealed copy (#103 R111): %s (%d refusal(s))"
              % (args.version, "PASS" if not refusals else "REFUSED", len(refusals)))
        return 0 if not refusals else 1
    runs = dict(r.split("=", 1) for r in args.run if "=" in r)
    refusals = check(args.version, runs, args.qualification_cases, args.qualification_result, args.charter_evidence,
                     args.map, scan=args.scan)
    for r in refusals:
        print("refused: " + r)
    print("OAP %s release check: %s (%d refusal(s))" % (args.version, "PASS" if not refusals else "REFUSED", len(refusals)))
    return 0 if not refusals else 1


if __name__ == "__main__":
    sys.exit(main())
