# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""D.4016: tests/run_tests.py passes a file only when pytest ran its tests and none failed.

The runner used to run each file as a script, so a file of pytest functions with no __main__ block "passed" without
running a single test, and a planted failing test passed. Each case here is a small test file in a scratch folder, run by
the real runner in a process of its own."""
import os
import subprocess
import sys

RUNNER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "run_tests.py")

FILES = {
    "test_passes.py": "def test_one():\n    assert 1 + 1 == 2\n",
    "test_fails.py": "def test_planted():\n    assert 1 == 2\n",                       # pytest-style, no __main__
    "test_empty.py": "X = 1\n",                                                        # collects nothing
    "test_all_skipped.py": "import pytest\n\n@pytest.mark.skip(reason='a fixture this machine lacks')\n"
                           "def test_x():\n    pass\n",
    "test_unittest.py": "import unittest\n\nclass T(unittest.TestCase):\n    def test_a(self):\n"
                        "        self.assertTrue(True)\n",
    "test_bad_import.py": "import a_module_that_is_not_there\n\ndef test_x():\n    pass\n",
}


def _run(tmp_path, name):
    path = tmp_path / name
    path.write_text(FILES[name])
    p = subprocess.run([sys.executable, RUNNER, str(path)], capture_output=True, text=True, timeout=300,
                       env=dict(os.environ, LABLYNX_TEST_PYTHON=sys.executable))
    first = p.stdout.splitlines()[0] if p.stdout else ""
    return p.returncode, first, p.stdout + p.stderr


def test_a_file_whose_tests_pass_passes(tmp_path):
    code, line, out = _run(tmp_path, "test_passes.py")
    assert code == 0 and line.startswith("PASS ") and "1 passed" in line, out


def test_a_planted_failing_pytest_test_fails_the_run(tmp_path):
    code, line, out = _run(tmp_path, "test_fails.py")
    assert code == 1 and line.startswith("FAIL ") and "1 failed" in line, out


def test_a_file_with_no_tests_fails_the_run(tmp_path):
    code, line, out = _run(tmp_path, "test_empty.py")
    assert code == 1 and line.startswith("FAIL "), out
    assert "no tests collected" in out, out


def test_a_file_whose_every_test_skips_fails_the_run_and_says_why(tmp_path):
    code, line, out = _run(tmp_path, "test_all_skipped.py")
    assert code == 1 and line.startswith("FAIL "), out
    assert "a fixture this machine lacks" in out, out


def test_unittest_classes_run_under_the_runner(tmp_path):
    code, line, out = _run(tmp_path, "test_unittest.py")
    assert code == 0 and "1 passed" in line, out


def test_a_file_that_cannot_be_imported_fails_the_run(tmp_path):
    code, line, out = _run(tmp_path, "test_bad_import.py")
    assert code == 1 and line.startswith("FAIL "), out


def test_the_no_tests_list_is_empty_or_gives_reasons():
    sys.path.insert(0, os.path.dirname(RUNNER))
    import run_tests
    for path, reason in run_tests.NO_TESTS.items():
        assert os.path.exists(os.path.join(run_tests.REPO, path)), path
        assert reason and len(reason) > 10, path
