# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Platform's parts list names every library it ships (third security review, row V15.1.2: "the parts list is
incomplete ... all of the OAP's"; release row 6.1). docs/dependencies.json lists each runtime library with its version and
license. Every library the api and worker images install (requirements.txt) and the Host image installs
(build/host/requirements.lock) must be on it, at the same version. A planted copy of the list with one library taken out,
or one version changed, is caught. Reads three files of this repository; touches nothing else."""
import json
import os
import re

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([^\s;\\]+)")


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _pins(rel):
    out = {}
    with open(os.path.join(REPO, rel), encoding="utf-8") as fh:
        for line in fh:
            m = PIN.match(line)
            if m:
                out[_norm(m.group(1))] = m.group(3)
    assert out, "%s names no library" % rel
    return out


def _listed(deps):
    return {_norm(x.get("name") or ""): str(x.get("version") or "") for x in deps["runtime"]}


def _gaps(deps):
    listed = _listed(deps)
    gaps = []
    for rel in ("requirements.txt", "build/host/requirements.lock"):
        for name, ver in sorted(_pins(rel).items()):
            if name not in listed:
                gaps.append("%s: %s is not on the parts list" % (rel, name))
            elif listed[name] and listed[name] != ver:
                gaps.append("%s: %s is %s, the parts list says %s" % (rel, name, ver, listed[name]))
    return gaps


def _deps():
    with open(os.path.join(REPO, "docs", "dependencies.json"), encoding="utf-8") as fh:
        return json.load(fh)


def test_every_shipped_library_is_on_the_parts_list_at_its_version():
    assert _gaps(_deps()) == []


def test_a_parts_list_missing_a_library_or_with_a_wrong_version_is_caught():
    deps = _deps()
    first = _pins("requirements.txt")
    name = sorted(first)[0]
    planted = dict(deps, runtime=[x for x in deps["runtime"] if _norm(x.get("name") or "") != name])
    assert any(name in g for g in _gaps(planted))
    planted = dict(deps, runtime=[dict(x, version="0.0.0-planted") if _norm(x.get("name") or "") == name else x
                                  for x in deps["runtime"]])
    assert any("0.0.0-planted" in g for g in _gaps(planted))
