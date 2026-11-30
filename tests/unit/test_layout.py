# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Layout, license marking and the clean-room rule, checked on the files themselves."""
import hashlib
import json
import os
import re
import subprocess
import sys

OAP_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AGPL_SHA256 = "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"   # gnu.org/licenses/agpl-3.0.txt
SPDX = "SPDX-License-Identifier: AGPL-3.0-only"
SPDX_DOCS = "SPDX-License-Identifier: CC-BY-4.0"      # the documentation (Markdown) is open under CC BY 4.0
SOURCE_EXT = (".py", ".sql", ".toml", ".service", ".slice", ".conf", ".example", ".md", ".txt", ".sh", ".js", ".css", ".html")


def oap_files():
    for root, dirs, names in os.walk(OAP_DIR):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", ".pytest_cache", ".venv")]
        for n in names:
            yield os.path.join(root, n)


def test_license_text_is_agpl_3():
    with open(os.path.join(OAP_DIR, "LICENSE"), "rb") as fh:
        assert hashlib.sha256(fh.read()).hexdigest() == AGPL_SHA256


def third_party_files():
    """Files shipped unchanged under their own license, each pinned by sha256 in a vendor.json beside the folder that
    holds them (<name>-<version>/; oap/pdf/mathjax). Only a file whose content is the pinned one counts."""
    out = set()
    for path in oap_files():
        if os.path.basename(path) != "vendor.json":
            continue
        pins = json.load(open(path, encoding="utf-8"))
        base = os.path.join(os.path.dirname(path), "%s-%s" % (pins["name"], pins["version"]))
        for rel, want in pins["files"].items():
            f = os.path.join(base, rel)
            if os.path.isfile(f) and hashlib.sha256(open(f, "rb").read()).hexdigest() == want:
                out.add(f)
    return out


def test_every_source_file_carries_the_agpl_header():
    missing = []
    vendored = third_party_files()
    for path in oap_files():
        rel = os.path.relpath(path, OAP_DIR)
        if rel == "LICENSE" or not (path.endswith(SOURCE_EXT) or os.path.basename(path) == ".gitignore"):
            continue
        if path in vendored:
            continue
        with open(path, encoding="utf-8") as fh:
            head = fh.read(400)
        spdx = (SPDX, SPDX_DOCS) if path.endswith(".md") else (SPDX,)
        if not any(x in head for x in spdx) or "Copyright (c) 2026 LabLynx, Inc." not in head:
            missing.append(rel)
    assert not missing, missing


def test_no_proprietary_header_and_no_core_source_reference():
    bad = []
    for path in oap_files():
        if path.endswith(("LICENSE", ".json")):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if "All rights " + "reserved" in text:
            bad.append(("proprietary header", os.path.relpath(path, OAP_DIR)))
        if "core" + "-source" in text:               # clean room: the captured upstream folder is never an input
            bad.append(("names the captured upstream source", os.path.relpath(path, OAP_DIR)))
    assert not bad, bad


def test_migration_0001_is_the_design_schema():
    """Migration 0001 is the designed schema (docs/design/schema.sql), byte for byte."""
    a = open(os.path.join(OAP_DIR, "oap", "migrations", "0001_schema_v1.sql"), "rb").read()
    b = open(os.path.join(OAP_DIR, "docs", "design", "schema.sql"), "rb").read()
    assert a == b
    assert len(re.findall(rb"^CREATE TABLE \w+\.", a, re.M)) == 55


# The schema is public and always present. The other design records are
# the development specification's own (its endpoint catalog, divergences and traceability), which a
# published copy does not carry; where any of them is present, all of them must be.
PUBLIC_DESIGN = ("schema.sql",)
DEVELOPMENT_DESIGN = ("endpoints.json", "divergences.json", "traceability.json", "decisions.json")


def test_design_files_are_present():
    d = os.path.join(OAP_DIR, "docs", "design")
    for n in PUBLIC_DESIGN:
        assert os.path.exists(os.path.join(d, n)), n
    present = [n for n in DEVELOPMENT_DESIGN if os.path.exists(os.path.join(d, n))]
    if not present:
        import pytest
        pytest.skip("a published copy: the development design records are not part of it")
    assert present == list(DEVELOPMENT_DESIGN), sorted(set(DEVELOPMENT_DESIGN) - set(present))


def test_runtime_dependencies_are_recorded_and_permissive():
    r = subprocess.run([sys.executable, os.path.join(OAP_DIR, "tests", "deps_record.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-2000:]


def test_no_database_credential_in_oap():
    """No password, key or connection credential anywhere in the tree."""
    pat = re.compile(r"(password\s*=\s*['\"][^'\"]+['\"]|postgres(ql)?://[^/\s'\"]*:[^@\s'\"]+@|\b[a-z]{3}_\d+_[A-Za-z0-9_-]{43})")
    hits = []
    for path in oap_files():
        if path.endswith("LICENSE"):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if pat.search(line):
                    hits.append("%s:%d" % (os.path.relpath(path, OAP_DIR), i))
    assert not hits, hits
