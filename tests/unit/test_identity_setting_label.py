# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""D.3334 (review A-03, I-08): the Security screen's label for allow_users_change_identity says what the setting governs.

The setting lets people change their own first and last name (oap/people/admin.py IDENTITY); the email address is a
site administrator's change whatever it says. The label used to promise the email address too. The label must name
exactly the fields IDENTITY holds, and must not name the email address.
"""
import os
import re

from oap.people import admin

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_the_label_names_only_what_the_setting_governs():
    assert admin.IDENTITY == frozenset(("firstname", "lastname"))
    src = open(os.path.join(ROOT, "admin", "js", "settings.js"), encoding="utf-8").read()
    line = next(x for x in src.splitlines() if "name: 'allow_users_change_identity'" in x)
    label = re.search(r"label: '([^']*)'", line).group(1)
    assert "email" not in label.lower(), label
    assert "first and last name" in label.lower(), label
    guide = open(os.path.join(ROOT, "docs", "admin-guide.md"), encoding="utf-8").read()
    assert "**%s**" % label in guide and "own name and email address" not in guide
