# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The public copy of the API reference (docs/api/) is current, loads nothing from outside and has "Try it out" off."""
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
API = os.path.join(REPO, "docs", "api")


def test_public_copy_is_current():
    r = subprocess.run([sys.executable, "-W", "ignore", os.path.join(REPO, "tools", "oap_public_api_docs.py"), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_page_loads_nothing_from_outside_and_cannot_submit():
    page = open(os.path.join(API, "index.html"), encoding="utf-8").read() + open(os.path.join(API, "init.js"), encoding="utf-8").read()
    assert not re.findall(r"""(?:src|href)=["'](?:https?:)?//""", page)
    assert "supportedSubmitMethods: []" in page


def test_description_is_the_platforms_own():
    spec = json.load(open(os.path.join(API, "openapi.json"), encoding="utf-8"))
    assert spec["openapi"].startswith("3.0.") and spec["paths"]
    assert "/api/v2/oap/api-docs" in spec["paths"]
