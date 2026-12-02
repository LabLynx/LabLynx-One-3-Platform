#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a scratch copy of the working tree's oap/ under ~/.cache/lablynx; no database, no network, no engine)
"""Tests for deploy-repo/ci/check_platform_holds.py: a Platform release carries no held work (D.1750, D.1860, D.1862).

    python3 scripts/test_platform_holds.py

  marks      a line carrying the marker is taken out; a begin/end region is taken out; a begin/instead/end region
             becomes its `#> ` (Python) or `--> ` (SQL) lines at their indent; a region opened twice, never closed,
             an `instead` outside a region, an end with no begin and an `instead` line not written as #> or --> are
             refused, never guessed
  tree       on a scratch copy of this tree's oap/: the check refuses it as it is (#123's files, hooks and endpoints),
             --strip takes all of it out and the check then passes; every stripped Python file compiles; nothing in
             the stripped Platform names records.identifiers or oap.record_identifiers outside the dormant migration
             (and the migration test counting its tables);
             the catalog keeps every other entry; migration 0018 stays (dormant, boundary.json says why); the stripped
             search column and link list read exactly as they did before #123 (commit 06c9bd3bd^)
  refusals   --strip on the workspace's own oap/ is refused and changes nothing; --version refuses a tree whose own
             version is another number, and passes its own

Prints one line per check and a count; exit 1 on any failure.
"""
import importlib.util
import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "deploy-repo", "ci", "check_platform_holds.py")
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print("%s %s%s" % ("ok  " if ok else "FAIL", name, (" -- " + str(detail)[:300]) if detail and not ok else ""), flush=True)


def load():
    spec = importlib.util.spec_from_file_location("check_platform_holds_t", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(*args):
    r = subprocess.run([sys.executable, TOOL] + list(args), capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def test_marks(H):
    M = "lxnum-9"
    src = ("a = 1\nimport x   # lxnum-9\n    # lxnum-9: begin (why)\n    held()\n    # lxnum-9: instead\n    #> plain()\n"
           "    # lxnum-9: end\n-- lxnum-9: begin\nr.x, r.y,\n-- lxnum-9: instead\n  --> r.x)\n-- lxnum-9: end\n"
           "<!-- lxnum-9: begin -->\n## Held\n<!-- lxnum-9: end -->\nz = 2\n")
    out, n = H.strip_text(src, M, "t")
    check("marks: lines, regions and instead lines come out as the shared file says without the project",
          out == "a = 1\n    plain()\n  r.x)\nz = 2\n" and n == 4, repr(out))
    for bad, why in (("# lxnum-9: begin\n# lxnum-9: begin\n# lxnum-9: end\n", "a region opened twice"),
                     ("# lxnum-9: begin\nx\n", "a region never closed"),
                     ("# lxnum-9: instead\n", "instead outside a region"),
                     ("# lxnum-9: end\n", "an end with no begin"),
                     ("# lxnum-9: begin\n# lxnum-9: instead\nplain()\n# lxnum-9: end\n", "an instead line not written as #>"),
                     ("# lxnum-9: begin\nx  # lxnum-9\n# lxnum-9: end\n", "a lone marker line inside a region")):
        try:
            H.strip_text(bad, M, "t")
            check("marks: %s is refused" % why, False, "accepted")
        except H.Broken:
            check("marks: %s is refused" % why, True)
    data, k = H.strip_endpoints_json([{"id": "X-1"}, {"id": "X-2", "a": [{"id": "PLT-EP-X-2"}]}, {"id": "PLT-EP-X-2"},
                                      {"q": {"X-2": "?v=1", "X-3": "?w"}}], {"X-2"})
    check("marks: a held endpoint's catalog entries, qualification cases and keyed queries come out of JSON",
          data == [{"id": "X-1"}, {"q": {"X-3": "?w"}}] and k == 3, data)


def test_tree(H, scratch):
    copy = os.path.join(scratch, "oap")
    shutil.copytree(os.path.join(REPO, "oap"), copy, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
    code, out = run(copy)
    check("tree: the check refuses this tree's Platform as it is (#123's files, hooks and endpoints)",
          code == 1 and "records/identifiers.py" in out and "hook is present" in out and "endpoints are documented" in out, out)
    code, out = run(copy, "--strip")
    check("tree: --strip takes it all out and the check then passes", code == 0 and "ok: no held-back" in out, out)
    bad = []
    for dirpath, _d, files in os.walk(copy):
        for f in files:
            if f.endswith(".py"):
                try:
                    py_compile.compile(os.path.join(dirpath, f), doraise=True, cfile=os.path.join(scratch, "c.pyc"))
                except py_compile.PyCompileError as e:
                    bad.append(str(e)[:200])
    check("tree: every stripped Python file compiles", not bad, bad[:3])
    left = []
    for dirpath, _d, files in os.walk(copy):
        for f in files:
            rel = os.path.relpath(os.path.join(dirpath, f), copy)
            # the dormant migration, and the migration test that counts its tables, name them by design
            if rel.endswith((".py", ".md", ".json")) and "0018_record_identifiers" not in rel \
                    and rel != "tests/unit/test_migrations.py":
                text = open(os.path.join(dirpath, f), encoding="utf-8", errors="replace").read()
                for word in ("records.identifiers", "from . import identifiers", "platform import identifiers",
                             "record_identifiers", "identifier-scope", "identifier_parent", "lxnum-123"):
                    if word in text:
                        left.append("%s: %s" % (rel, word))
    check("tree: nothing in the stripped Platform names #123's code, tables or routes (outside the dormant migration)",
          not left, left[:6])
    ep = json.load(open(os.path.join(REPO, "oap", "docs", "design", "endpoints.json"), encoding="utf-8"))
    ep2 = json.load(open(os.path.join(copy, "docs", "design", "endpoints.json"), encoding="utf-8"))
    held = {"X-%d" % i for i in range(32, 41)}
    check("tree: the catalog keeps every other entry, unchanged",
          ep2 == [e for e in ep if e.get("id") not in held] and len(ep) - len(ep2) == 9, (len(ep), len(ep2)))
    check("tree: migration 0018 stays in the release, dormant (boundary.json names it and why)",
          os.path.isfile(os.path.join(copy, "oap", "migrations", "0018_record_identifiers.sql")))
    pre = subprocess.run(["git", "-C", REPO, "show", "06c9bd3bd^:oap/oap/search/found.py"], capture_output=True, text=True)
    now = open(os.path.join(copy, "oap", "search", "found.py"), encoding="utf-8").read()
    f3 = [l for l in pre.stdout.splitlines() if "AS f3" in l]
    check("tree: the stripped search column reads exactly as before #123",
          pre.returncode == 0 and f3 and [l for l in now.splitlines() if "AS f3" in l] == f3, f3)
    pre = subprocess.run(["git", "-C", REPO, "show", "06c9bd3bd^:oap/oap/records/subs.py"], capture_output=True, text=True)
    now = open(os.path.join(copy, "oap", "records", "subs.py"), encoding="utf-8").read()
    want = [l for l in pre.stdout.splitlines() if '"custom_id": r["custom_id"]' in l]
    check("tree: the stripped link list answers custom_id exactly as before #123",
          want and [l for l in now.splitlines() if '"custom_id": r["custom_id"]' in l] == want, want)
    return copy


def test_refusals(H, copy):
    before = subprocess.run(["git", "-C", REPO, "status", "--porcelain", "--", "oap"], capture_output=True, text=True).stdout
    code, out = run(os.path.join(REPO, "oap"), "--strip")
    after = subprocess.run(["git", "-C", REPO, "status", "--porcelain", "--", "oap"], capture_output=True, text=True).stdout
    check("refusals: --strip on the workspace's own oap/ is refused and changes nothing",
          code == 2 and "Run it on a copy" in out and before == after, out)
    own = H.re.search(r'^__version__\s*=\s*"([^"]+)"', open(os.path.join(copy, "oap", "__init__.py")).read(), H.re.M).group(1)
    code, out = run(copy, "--version", own)
    check("refusals: --version passes the tree's own version (%s)" % own, code == 0, out)
    code, out = run(copy, "--version", "9.9.9")
    check("refusals: --version refuses another number, naming the code's own", code == 1 and own in out and "9.9.9" in out, out)


def main():
    H = load()
    os.makedirs(os.path.expanduser("~/.cache/lablynx"), exist_ok=True)
    scratch = tempfile.mkdtemp(prefix="holds-", dir=os.path.expanduser("~/.cache/lablynx"))   # never /tmp (memory)
    try:
        test_marks(H)
        copy = test_tree(H, scratch)
        test_refusals(H, copy)
    except Exception as e:  # noqa: BLE001 - a test that cannot run is a failure
        check("the tests ran to the end", False, "%s: %s" % (type(e).__name__, e))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    print("platform hold tests: %d passed, %d failed" % (sum(RESULTS), len(RESULTS) - sum(RESULTS)))
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
