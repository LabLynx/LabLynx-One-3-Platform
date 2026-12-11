# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#111 R71 (work list D.4528): a Host step that needs LabLynx OAP's API to finish or undo an update is refused when the
release is built. tools/release/host_api_check.py reads the Host's update procedure (host/oap_host/stack_update.py) and
what it uses from the Host's other modules; tools/release/oap_release_check.py refuses the release, and the build of the
first test-sealed copy, on any finding. Each planted fault is in a scratch copy of the Host's code, never in this tree."""
import importlib.util
import os
import shutil

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, rel))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


H = _load("host_api_check", "tools/release/host_api_check.py")
C = _load("oap_release_check_r71", "tools/release/oap_release_check.py")
UPDATE = "host/oap_host/stack_update.py"
SEALED = "host/oap_host/sealed_list.py"


def _copy(tmp_path):
    for rel in (UPDATE, SEALED, "host/oap_host/__init__.py"):
        dest = tmp_path / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(os.path.join(REPO, rel), dest)
    return tmp_path


def _edit(root, rel, old, new):
    p = root / rel
    text = p.read_text()
    assert text.count(old) == 1, old
    p.write_text(text.replace(old, new))


def test_the_hosts_update_procedure_needs_no_api_today():
    assert H.refusals(REPO) == []
    assert C.host_api_refusals(REPO) == []


def test_the_one_allowed_address_is_the_readiness_check_of_the_api_the_update_started():
    assert sorted(H.ALLOWED) == ["SwarmDriver.health"]
    assert all(len(why) > 40 for why in H.ALLOWED.values())


def test_a_network_library_in_the_update_procedure_is_refused(tmp_path):
    root = _copy(tmp_path)
    _edit(root, UPDATE, "import sys\nimport subprocess\n", "import sys\nimport subprocess\nimport urllib.request\n")
    got = H.refusals(str(root))
    assert any("urllib.request" in r and "stack_update.py" in r for r in got), got


def test_a_step_that_calls_the_api_is_refused(tmp_path):
    root = _copy(tmp_path)
    _edit(root, UPDATE, "    def ps(self, st, step, side):\n",
          "    def ask_the_api(self, st):\n"
          "        return self.d.task('x', ['python', '-c', \"import urllib.request as u; u.urlopen('http://api:8710/oap/api/v2/updates')\"])\n\n"
          "    def ps(self, st, step, side):\n")
    got = H.refusals(str(root))
    assert any("Update.ask_the_api" in r and "8710" in r for r in got), got
    assert C.host_api_refusals(str(root)) and all(r.startswith("#111 R71: ") for r in C.host_api_refusals(str(root)))


def test_another_hosts_module_name_not_reviewed_is_refused(tmp_path):
    root = _copy(tmp_path)
    _edit(root, UPDATE, "SL._checked", "SL.check_handed_in_later")
    got = H.refusals(str(root))
    assert any("sealed_list.check_handed_in_later" in r and "not reviewed" in r for r in got), got


def test_a_reviewed_name_that_reaches_the_api_is_refused(tmp_path):
    root = _copy(tmp_path)
    _edit(root, SEALED, "def _checked(folder, publishers):\n",
          "def _checked(folder, publishers):\n    _ask_platform()\n    return _checked_really(folder, publishers)\n\n\n"
          "def _ask_platform():\n    import urllib.request\n    return urllib.request.urlopen('http://api:8710/oap/api/v2/x')\n\n\n"
          "def _checked_really(folder, publishers):\n")
    got = H.refusals(str(root))
    assert any("sealed_list._checked" in r and "_ask_platform" in r for r in got), got


def test_the_release_check_and_the_first_test_seal_both_refuse(tmp_path, monkeypatch, capsys):
    root = _copy(tmp_path)
    _edit(root, UPDATE, "import sys\nimport subprocess\n", "import sys\nimport subprocess\nimport http.client\n")
    monkeypatch.setattr(C, "HOST_REPO", str(root))
    monkeypatch.setattr(C, "test_seal_refusals", lambda rmap, repo=None: [])
    rc = C.main(["--version", "1.0.0", "--before-test-seal"])
    out = capsys.readouterr().out
    assert rc == 1 and "#111 R71" in out and "http.client" in out, out
