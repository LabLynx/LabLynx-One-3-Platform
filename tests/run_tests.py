#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The safe test runner (release step 5.4). Runs every script-style test file in its own process with the test safety
guard installed FIRST, so no test reaches a live system, a shared database or a real key folder without a recorded
permission (see safety_guard.py).

    python3 tests/run_tests.py                       run every test file
    python3 tests/run_tests.py PATH [PATH ...]       run these files or folders

A file that is marked live and has no permission ends as SKIPPED (exit status 77) and is listed at the end with what
it reaches; it is never run silently. With LABLYNX_LIVE_APPROVAL=<approval id> in the environment the marked files run
live and the run records the id. Every refusal the guard made is listed too, because a test can swallow one.

LABLYNX_TEST_PYTHON names the interpreter that has the product's packages installed (default: the one running this).
Credentials in the environment (names with KEY, PASS, SECRET, TOKEN, ELN_DB_, ELN_API, PG, AWS_, GH_, SSH_) are not
passed on to the tests.

Exit status: 0 when nothing failed (skips are listed, not hidden), 1 when a file failed, 2 when a file could not run."""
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
import os, runpy, sys
sys.path.insert(0, os.environ["LABLYNX_GUARD_DIR"])
import safety_guard
safety_guard.install()
target = sys.argv[1]
sys.argv = sys.argv[1:]
sys.path.insert(0, os.path.dirname(os.path.abspath(target)))
try:
    runpy.run_path(target, run_name="__main__")
finally:
    sys.stderr.flush()
"""
SECRET_NAME = re.compile(r"(KEY|PASS|SECRET|TOKEN|CREDENTIAL)|^(ELN_DB_|ELN_API|PG|AWS_|GH_|GITHUB_|SSH_)", re.I)
SKIP_DIRS = {"__pycache__", "node_modules", ".git"}
# Where the code under test sits in this repository, so a test finds it without anything installed on the machine.
CODE_DIRS = ["core/eln-ai-studio/services/api", "apps/*/eln-ai-studio/services/api", "oap", "host", "admin"]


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


def main(argv):
    paths = argv or [os.path.join(os.path.dirname(HERE), "tools"), os.path.join(HERE, "unit", "test_safety_guard.py"), os.path.join(HERE, "unit", "test_scratch_pg.py")]
    files = collect(paths)
    log = tempfile.NamedTemporaryFile(prefix="lablynx-guard-log-", suffix=".txt", delete=False)
    log.close()
    # Tests get no credentials from the shell they were started in: a test that needs a key makes its own.
    env = {k: v for k, v in os.environ.items() if not SECRET_NAME.search(k)}
    env.update(LABLYNX_GUARD_DIR=HERE, LABLYNX_GUARD_LOG=log.name)
    sys.path.insert(0, HERE)
    import safety_guard
    site = safety_guard._make_child_site()               # one guard folder for the whole run, for the tests' own child processes
    env[safety_guard.SITE_VAR] = site
    env["PYTHONPATH"] = os.pathsep.join(code_paths() + [p for p in env.get("PYTHONPATH", "").split(os.pathsep) if p])
    python = os.environ.get("LABLYNX_TEST_PYTHON") or sys.executable      # the interpreter that has the product's packages
    env.pop("LABLYNX_GUARD_ROOT", None)
    results, tests_run = [], 0
    for f in files:
        start = time.time()
        scratch = tempfile.mkdtemp(prefix="lablynx-test-runtime-")      # a runtime folder of the file's own, never the real one
        try:
            # ELN_AI_ENV: the service's own settings file is /etc/lablynx/eln-ai.env unless told otherwise; here it is a file
            # that does not exist, so no test reads the installation's real one.
            p = subprocess.run([python, "-c", BOOT, f], cwd=REPO, capture_output=True, text=True, timeout=900,
                               env=dict(env, ELN_RUNTIME_DIR=scratch, ELN_AI_ENV=os.path.join(scratch, "no-service-env")))
            code, text = p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            code, text = 2, "timed out"
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        ran = re.findall(r"^Ran (\d+) tests?", text, re.M)
        tests_run += sum(int(x) for x in ran)
        status = "PASS" if code == 0 else "SKIP" if code == 77 else "FAIL"
        results.append((os.path.relpath(f, REPO), status, text))
        print("%-5s %s (%.1fs)" % (status, os.path.relpath(f, REPO), time.time() - start), flush=True)
    counts = {s: sum(1 for r in results if r[1] == s) for s in ("PASS", "SKIP", "FAIL")}
    print("\nfiles: %(PASS)d passed, %(SKIP)d skipped (needs permission), %(FAIL)d failed; unittest cases counted: %(n)d"
          % dict(counts, n=tests_run))
    with open(log.name, encoding="utf-8") as fh:
        rows = [line.rstrip("\n").split("\t", 2) for line in fh if line.count("\t") >= 2]
    os.unlink(log.name)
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
            print("\n--- %s ---\n%s" % (name, text[-1500:]))
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
