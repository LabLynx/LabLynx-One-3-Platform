#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The safe test runner (release step 5.4). Runs every test file in its own process with the test safety guard installed
FIRST, so no test reaches a live system, a shared database or a real key folder without a recorded permission (see
safety_guard.py).

Every file runs under pytest (which also runs unittest classes), and the runner counts the tests pytest collected and
what became of each. A file passes only when it ran at least one test and none failed or errored. A file in which pytest
collected nothing FAILS, unless it is listed in NO_TESTS below with the reason it has none (D.4016: the runner used to
run each file as a script, so a file of pytest functions with no __main__ block "passed" without running a test).

    python3 tests/run_tests.py                       run every test file
    python3 tests/run_tests.py PATH [PATH ...]       run these files or folders
    python3 tests/run_tests.py --jobs 4 PATH ...     four files at a time, each still in its own process

A file whose tests are all marked live and that has no permission ends as SKIPPED and is listed at the end with what
it reaches; it is never run silently. With LABLYNX_LIVE_APPROVAL=<approval id> in the environment the marked files run
live and the run records the id. Every refusal the guard made is listed too, because a test can swallow one.

LABLYNX_TEST_PYTHON names the interpreter that has the product's packages installed (default: the one running this).
Credentials in the environment (names with KEY, PASS, SECRET, TOKEN, ELN_DB_, ELN_API, PG, AWS_, GH_, SSH_) are not
passed on to the tests.

The throwaway PostgreSQL server (scratch_pg.py) is started once for the whole run and shared by every file; each file
still makes and drops its own scratch database on it.

The test interpreter must have only the packages requirements.txt and requirements-test.txt name: the product checks its
own interpreter, so anything else installed fails tests for the machine's sake, not the product's. The runner refuses
such an interpreter before running anything.

Exit status: 0 when nothing failed (skips are listed, not hidden), 1 when a file failed or ran no tests, 2 when the
test interpreter has packages the product does not install."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
BOOT = r"""
import json, os, sys
sys.path.insert(0, os.environ["LABLYNX_GUARD_DIR"])
import safety_guard
safety_guard.install()
import pytest
target, out = sys.argv[1], sys.argv[2]
sys.argv = [target]


class Count:
    def __init__(self):
        self.n = {"collected": 0, "passed": 0, "failed": 0, "error": 0, "skipped": 0, "xfailed": 0, "xpassed": 0,
                  "permission_skips": 0, "skip_reasons": []}

    def pytest_collection_modifyitems(self, items):
        self.n["collected"] = len(items)

    def pytest_runtest_logreport(self, report):
        if report.when == "call" or report.outcome != "passed":
            if report.outcome == "passed":
                self.n["xpassed" if hasattr(report, "wasxfail") else "passed"] += 1
            elif report.outcome == "skipped":
                if hasattr(report, "wasxfail"):
                    self.n["xfailed"] += 1
                else:
                    self.skip(report)
            elif report.when == "call":
                self.n["failed"] += 1
            else:
                self.n["error"] += 1

    def pytest_collectreport(self, report):
        if report.failed:
            self.n["error"] += 1
        elif report.skipped:                     # a whole module skipped (require_live, importorskip)
            self.skip(report)

    def skip(self, report):
        self.n["skipped"] += 1
        reason = str(report.longrepr[2] if isinstance(report.longrepr, tuple) else report.longrepr)
        if "needs permission (" in reason:
            self.n["permission_skips"] += 1
        if reason not in self.n["skip_reasons"]:
            self.n["skip_reasons"].append(reason)


count = Count()
code = pytest.main([target, "-q", "-p", "no:cacheprovider", "-rfEs", "--rootdir", os.getcwd()], plugins=[count])
with open(out, "w") as fh:
    json.dump(dict(count.n, exit=int(code)), fh)
sys.stdout.flush()
sys.stderr.flush()
sys.exit(int(code))
"""
SECRET_NAME = re.compile(r"(KEY|PASS|SECRET|TOKEN|CREDENTIAL)|^(ELN_DB_|ELN_API|PG|AWS_|GH_|GITHUB_|SSH_)", re.I)
SKIP_DIRS = {"__pycache__", "node_modules", ".git"}
# Where the code under test sits in this repository, so a test finds it without anything installed on the machine.
CODE_DIRS = ["core/eln-ai-studio/services/api", "apps/*/eln-ai-studio/services/api", "oap", "host", "admin"]
# Test files that are allowed to contain no tests, each with the reason (repository-relative path -> reason). Any other
# file in which pytest collects nothing fails the run, and a file listed here that does collect a test fails it too, so
# the list cannot go stale.
NO_TESTS = {}


def code_paths():
    import glob
    found = []
    for pattern in CODE_DIRS:
        found += sorted(glob.glob(os.path.join(REPO, pattern)))
    return [p for p in found if os.path.isdir(p)]


def collect(paths):
    files = []
    for base in paths:
        if os.path.isfile(base):
            files.append(os.path.abspath(base))
            continue
        for root, dirs, names in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            files += [os.path.join(root, n) for n in sorted(names) if re.match(r"^test_.*\.py$", n)]
    return files


def _names(path):
    out = set()
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if line and not line.startswith("-"):
                    out.add(re.split(r"[=<>~!;\[ @]", line, maxsplit=1)[0].strip().lower().replace("_", "-"))
    except OSError:
        pass
    return out


def extra_packages(python):
    """Packages installed in the test interpreter that neither requirements.txt nor requirements-test.txt names. The
    product checks its own interpreter (a retired import's database driver installed refuses a start), so tests run in
    an interpreter with anything else installed answer for that machine, not for the product."""
    allowed = _names(os.path.join(REPO, "requirements.txt")) | _names(os.path.join(REPO, "requirements-test.txt"))
    if not allowed:
        return []
    allowed |= {"pip", "setuptools", "wheel"}
    code = ("import importlib.metadata as m, json\n"
            "print(json.dumps(sorted({(d.metadata['Name'] or '').lower().replace('_', '-') for d in m.distributions()})))")
    p = subprocess.run([python, "-I", "-c", code], capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        return ["(the interpreter's package list could not be read: %s)" % p.stderr.strip()[-200:]]
    return [n for n in json.loads(p.stdout) if n and n not in allowed]


def main(argv):
    argv, jobs = list(argv), 1
    for flag in ("--jobs", "-j"):
        if flag in argv:                         # --jobs N: run N files at once (each still in its own process)
            i = argv.index(flag)
            jobs = int(argv[i + 1])
            del argv[i:i + 2]
    paths = argv or [os.path.join(HERE, "unit"), os.path.join(REPO, "tools")]       # every test file
    files = collect(paths)
    log = tempfile.NamedTemporaryFile(prefix="lablynx-guard-log-", suffix=".txt", delete=False)
    log.close()
    # Tests get no credentials from the shell they were started in: a test that needs a key makes its own.
    env = {k: v for k, v in os.environ.items() if not SECRET_NAME.search(k)}
    # Nor the installation's settings: an OAP_ setting in the shell (OAP_DATABASE_URL, ...) would reach every test as the
    # product's own. Only the tests' fixtures pass (OAP_TEST_*, and the browser the page tests drive).
    env = {k: v for k, v in env.items() if not k.startswith("OAP_") or k.startswith(("OAP_TEST_", "OAP_BROWSER"))}
    env.update(LABLYNX_GUARD_DIR=HERE, LABLYNX_GUARD_LOG=log.name)
    sys.path.insert(0, HERE)
    import safety_guard
    site = safety_guard._make_child_site()               # one guard folder for the whole run, for the tests' own child processes
    env[safety_guard.SITE_VAR] = site
    env["PYTHONPATH"] = os.pathsep.join(code_paths() + [p for p in env.get("PYTHONPATH", "").split(os.pathsep) if p])
    python = os.environ.get("LABLYNX_TEST_PYTHON") or sys.executable      # the interpreter that has the product's packages
    env.pop("LABLYNX_GUARD_ROOT", None)
    extra = extra_packages(python)
    if extra:
        print("The test interpreter (%s) has packages the product does not install: %s.\nRun the tests in a virtual "
              "environment made from requirements.txt and requirements-test.txt only (LABLYNX_TEST_PYTHON names its "
              "python)." % (python, ", ".join(extra)))
        shutil.rmtree(site, ignore_errors=True)
        os.unlink(log.name)
        return 2
    try:                                                    # one throwaway database server for the whole run
        import scratch_pg
        if scratch_pg.available():
            env[scratch_pg.SOCK_VAR] = scratch_pg.ensure()
            # the Platform's conftest reaches its private cluster through this (tests/private_cluster_guard.py)
            env.setdefault("OAP_TEST_PG_SOCKET_DIR", env[scratch_pg.SOCK_VAR])
    except ImportError:
        pass
    # The settings file is always an empty one of the run's own, never the installation's (/etc/oap/oap.env).
    settings_dir = tempfile.mkdtemp(prefix="lablynx-test-settings-")
    env["OAP_ENV_FILE"] = os.path.join(settings_dir, "oap.env")
    open(env["OAP_ENV_FILE"], "w").close()
    def run_file(f):
        start = time.time()
        rel = os.path.relpath(f, REPO)
        scratch = tempfile.mkdtemp(prefix="lablynx-test-runtime-")      # a runtime folder of the file's own, never the real one
        out = os.path.join(scratch, "counts.json")
        n = {}
        try:
            # ELN_AI_ENV: the service's own settings file is /etc/lablynx/eln-ai.env unless told otherwise; here it is a file
            # that does not exist, so no test reads the installation's real one.
            p = subprocess.run([python, "-c", BOOT, f, out], cwd=REPO, capture_output=True, text=True, timeout=1800,
                               env=dict(env, ELN_RUNTIME_DIR=scratch, ELN_AI_ENV=os.path.join(scratch, "no-service-env")))
            code, text = p.returncode, p.stdout + p.stderr
            if os.path.exists(out):
                with open(out, encoding="utf-8") as fh:
                    n = json.load(fh)
        except subprocess.TimeoutExpired:
            code, text = 2, "timed out"
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        ran = n.get("passed", 0) + n.get("failed", 0) + n.get("error", 0) + n.get("xfailed", 0) + n.get("xpassed", 0)
        if not n:
            status, why = "FAIL", "the file did not report what it ran (exit status %s)" % code
        elif rel in NO_TESTS:
            status, why = ("FAIL", "listed in NO_TESTS but %d tests were collected" % n["collected"]) if n["collected"] \
                else ("NONE", NO_TESTS[rel])
        elif n["collected"] == 0 and not n.get("error") and not n.get("skipped"):
            status, why = "FAIL", "no tests collected (pytest exit status %s)" % code
        elif n.get("failed") or n.get("error") or (code != 0 and ran):
            status, why = "FAIL", "%d failed, %d errors (pytest exit status %s)" % (n.get("failed", 0), n.get("error", 0), code)
        elif ran == 0 and n.get("skipped") and n.get("skipped") == n.get("permission_skips"):
            status, why = "SKIP", "every test needs permission"
        elif ran == 0:
            # a file whose every test skipped for any other reason ran nothing, which is not a pass
            status, why = "FAIL", "every test skipped: %s" % "; ".join(n.get("skip_reasons", []))
        elif code != 0 and not (code == 5 and n.get("skipped")):    # 5: pytest collected nothing (a module skipped)
            status, why = "FAIL", "pytest exit status %s" % code
        else:
            status, why = "PASS", ""
        line = "%-5s %s  %s (%.1fs)" % (status, rel, "%d passed, %d failed, %d errors, %d skipped" % (
            n.get("passed", 0), n.get("failed", 0), n.get("error", 0), n.get("skipped", 0)) if n else why,
            time.time() - start)
        return rel, status, why + "\n" + text, n, line

    results, totals, skips = [], {}, []
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        for rel, status, text, n, line in pool.map(run_file, files):     # results in file order
            for k, v in n.items():
                if isinstance(v, int) and k != "exit":
                    totals[k] = totals.get(k, 0) + v
            results.append((rel, status, text))
            skips += [(rel, r) for r in n.get("skip_reasons", [])]
            print(line, flush=True)
    counts = {s: sum(1 for r in results if r[1] == s) for s in ("PASS", "SKIP", "FAIL", "NONE")}
    print("\nfiles: %(PASS)d passed, %(SKIP)d skipped (needs permission), %(FAIL)d failed, %(NONE)d listed as having "
          "no tests" % counts)
    print("tests: %d collected, %d passed, %d failed, %d errors, %d skipped, %d xfailed, %d xpassed" % tuple(
        totals.get(k, 0) for k in ("collected", "passed", "failed", "error", "skipped", "xfailed", "xpassed")))
    if skips:                                    # every skipped test's reason, so a skip is read, never assumed
        print("\nskip reasons (%d):" % len(skips))
        for rel, reason in skips:
            print("  %s: %s" % (rel, reason[:300]))
    with open(log.name, encoding="utf-8") as fh:
        rows = [line.rstrip("\n").split("\t", 2) for line in fh if line.count("\t") >= 2]
    os.unlink(log.name)
    shutil.rmtree(settings_dir, ignore_errors=True)
    shutil.rmtree(site, ignore_errors=True)
    for kind, title in (("skipped", "SKIPPED, needs permission"), ("refused", "REFUSED by the safety guard"),
                        ("live", "LIVE runs under a recorded permission")):
        got = sorted({r[2] for r in rows if r[0] == kind})
        if got:
            print("\n%s (%d):" % (title, len(got)))
            for g in got:
                print("  " + g)
    for name, status, text in results:
        if status == "FAIL":
            print("\n--- %s ---\n%s" % (name, text[-3000:]))
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
