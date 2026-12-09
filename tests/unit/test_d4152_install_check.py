# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""At install, the Host checks a package and its runner image against the sealed records (work list D.4152; #111 R67
(1) (d)).

R67 (1) (d): "The images are the code, and the Host accepts only the digests that one of the two records lists"; and the
Host checks each record before using it, reporting the checked list (R67 (1) (c)). So, with a test publisher's key made
for the test, never a real seal:

  * a package the checked list names installs only at the listed version, with the exact listed manifest fingerprint
    (the SHA-256 of the sealed manifest's bytes); another version or another manifest is refused before anything changes;
  * an application the list doesn't name isn't part of a state (#111 R73 (1)) and isn't refused by this check;
  * under the Swarm driver a runner image runs only by a digest 3's stack record lists (its images or an allowed state's);
  * a records folder whose records don't hold refuses every install, with the reason; a server with no records folder
    (not an installation of 3) is not checked here;
  * Host.application runs the package check in its seal step, before the permissions and the unpack, and Swarm.choose
    runs the image check before it keeps the runner;
  * each planted fault is caught.

Touches no live system and no database."""
import ast
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap_host import package as pkg  # noqa: E402
from oap_host import sealed_list as SL  # noqa: E402
from oap_host.package import Refused  # noqa: E402

from test_d4118_host_sealed_list import _FakeHost, _canon, _key, _records, _seal  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CORE_MANIFEST = b'{"name": "lablynx-core", "version": "3.0.3"}\n'
CORE_FP = pkg.fingerprint(CORE_MANIFEST)
RUNNER = "registry.example/lablynx/lablynxone-runner-python@sha256:" + "e" * 64
OTHER_RUNNER = "registry.example/lablynx/lablynxone-runner-python@sha256:" + "f" * 64


def _tweak(oap, stack):
    stack["packages"]["core"]["manifest_fingerprint"] = CORE_FP
    stack["allowed_states"][0]["packages"]["core"] = CORE_FP
    stack["images"] = {"runner-python": {"image": "lablynx/lablynxone-runner-python", "digest": "sha256:" + "e" * 64}}


@pytest.fixture
def sealed(tmp_path):
    sk, entry = _key()
    oap_raw, stack_raw = _records()
    stack = json.loads(stack_raw)
    _tweak(None, stack)
    stack_raw = _canon(stack)
    folder = tmp_path / "records"
    folder.mkdir()
    for kind, raw in (("oap", oap_raw), ("stack", stack_raw)):
        (folder / (kind + ".json")).write_bytes(raw)
        (folder / (kind + ".seal.json")).write_bytes(_seal(sk, entry, raw))
    return SL.SealedList(_FakeHost(str(tmp_path), {entry["key_id"]: entry}))


def test_the_listed_package_at_its_listed_manifest_installs(sealed):
    sealed.check_package("lablynx-core", "3.0.3", CORE_MANIFEST)


def test_another_manifest_is_refused(sealed):
    with pytest.raises(Refused) as e:
        sealed.check_package("lablynx-core", "3.0.3", CORE_MANIFEST + b" ")
    assert e.value.step == "records" and "not the one the sealed records list" in e.value.reason


def test_another_version_is_refused(sealed):
    with pytest.raises(Refused) as e:
        sealed.check_package("lablynx-core", "3.0.4", CORE_MANIFEST)
    assert "list lablynx-core 3.0.3, not 3.0.4" in e.value.reason


def test_an_application_the_list_does_not_name_is_not_refused_here(sealed):
    sealed.check_package("someone-elses-app", "1.0.0", b"{}")
    # the package's archive is read only when the list names it
    sealed.check_package("someone-elses-app", "1.0.0", lambda: (_ for _ in ()).throw(AssertionError("read")))
    with pytest.raises(Refused):
        sealed.check_package("lablynx-core", "3.0.3", lambda: CORE_MANIFEST + b" ")


def test_a_listed_runner_digest_runs_and_another_is_refused(sealed):
    sealed.check_image(RUNNER)
    with pytest.raises(Refused) as e:
        sealed.check_image(OTHER_RUNNER)
    assert "not one the sealed records list by digest" in e.value.reason
    with pytest.raises(Refused):
        sealed.check_image("registry.example/lablynx/lablynxone-runner-python:latest")


def test_a_state_image_digest_counts_too():
    stack = {"images": {}, "allowed_states": [{"images": {"db": {"digest": "sha256:" + "1" * 64, "record": "this record"}}}]}
    assert SL.listed_digests(stack) == {"sha256:" + "1" * 64}


def test_a_records_folder_that_does_not_hold_refuses_every_install(sealed):
    with open(os.path.join(sealed.folder(), "stack.json"), "ab") as fh:
        fh.write(b" ")
    for call in (lambda: sealed.check_package("someone-elses-app", "1.0.0", b"{}"), lambda: sealed.check_image(RUNNER)):
        with pytest.raises(Refused) as e:
            call()
        assert "can't be checked, so nothing is installed" in e.value.reason and "seal does not match" in e.value.reason


def test_no_records_folder_is_not_checked_here(tmp_path):
    s = SL.SealedList(_FakeHost(str(tmp_path), {}))
    s.check_package("lablynx-core", "9.9.9", b"x")
    s.check_image(OTHER_RUNNER)


# ------------------------------------------------------------------------------------------------ where it is called
def _method(path, cls, name):
    tree = ast.parse(open(os.path.join(HERE, path), encoding="utf-8").read())
    for c in tree.body:
        if isinstance(c, ast.ClassDef) and c.name == cls:
            for f in c.body:
                if isinstance(f, ast.FunctionDef) and f.name == name:
                    return ast.get_source_segment(open(os.path.join(HERE, path), encoding="utf-8").read(), f)
    raise AssertionError("%s.%s not found" % (cls, name))


def test_the_host_checks_the_package_in_its_seal_step_before_the_permissions():
    src = _method("host/oap_host/host.py", "Host", "application")
    i = src.index("self.sealed.check_package(app, version, lambda: pkg.read_archive(path)[0])")
    assert src.index("m = self.verify(path)") < i < src.index('self.leave(proc, "seal")') < src.index('self.enter(proc, "permissions")')


def test_swarm_checks_the_runner_before_keeping_it():
    src = _method("host/oap_host/swarm.py", "Swarm", "choose")
    assert src.index("self.host.sealed.check_image(runner[\"image\"])") < src.index("self.mine[\"images\"]")


# ------------------------------------------------------------------------------------------------ planted faults
def _mutant(old, new):
    import importlib.util
    path = os.path.join(HERE, "host/oap_host/sealed_list.py")
    src = open(path, encoding="utf-8").read()
    assert src.count(old) == 1, old
    spec = importlib.util.spec_from_loader("oap_host.sealed_list_mutant", loader=None)
    mod = importlib.util.module_from_spec(spec)
    mod.__package__ = "oap_host"
    exec(compile(src.replace(old, new), path, "exec"), mod.__dict__)
    return mod


@pytest.mark.parametrize("old, new, call", [
    ("        if fp != e[\"manifest_fingerprint\"]:\n", "        if False:\n",
     lambda s: s.check_package("lablynx-core", "3.0.3", CORE_MANIFEST + b" ")),
    ("        if e[\"version\"] != version:\n", "        if False:\n",
     lambda s: s.check_package("lablynx-core", "3.0.4", CORE_MANIFEST)),
    ("        if digest not in listed_digests(active[1]):\n", "        if False:\n", lambda s: s.check_image(OTHER_RUNNER)),
])
def test_each_planted_fault_is_caught(sealed, old, new, call):
    with pytest.raises(Refused):
        call(sealed)
    m = _mutant(old, new)
    call(m.SealedList(sealed.host))      # the mutant lets it through
