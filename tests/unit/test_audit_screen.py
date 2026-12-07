# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Admin audit screen's access report (H-24, release row 5.10c): what the screen asks the platform for.

The screen's script runs under node against a small stand-in for the page (tests/unit/js/audit_screen_harness.mjs). Opening
the screen and Show more are not searches; the Filter button is (search=1); the report asks for a record or a person, with
the dates, pages with the cursor and saves the CSV the platform answers; text reaches the page as text, never as markup.
Skipped, saying why, when node is not installed."""
import json
import os
import shutil
import subprocess

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HARNESS = os.path.join(HERE, "tests", "unit", "js", "audit_screen_harness.mjs")
NODE = shutil.which("node")
API = "../api/v2/oap/audit"


@pytest.fixture(scope="module")
def seen():
    if not NODE:
        pytest.skip("node is not installed, so the screen's script cannot be run")
    r = subprocess.run([NODE, HARNESS, HERE], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_opening_the_screen_is_not_a_search_and_the_filter_button_is(seen):
    assert seen["opened"] == ["../api/v2/users?limit=500", API + "?limit=100"]
    assert seen["filter"] == [API + "?limit=100&search=1"]


def test_the_report_asks_for_nothing_until_a_record_or_a_person_is_named(seen):
    assert seen["empty"] == [] and seen["queryNone"] is None


def test_the_report_asks_by_record_then_pages_with_the_cursor_then_by_person_and_dates(seen):
    assert seen["record"] == [API + "/access-report?record=items%3A5&limit=100"]
    assert seen["more"] == [API + "/access-report?record=items%3A5&limit=100&cursor=9.1.5"]
    assert seen["person"] == [API + "/access-report?person=7&since=2026-12-01&until=2026-12-07&limit=100"]
    assert seen["shown"] is True


def test_save_as_csv_asks_for_the_file_and_hands_it_to_the_person(seen):
    assert seen["csv"] == [API + "/access-report?person=7&since=2026-12-01&until=2026-12-07&format=csv"]
    assert seen["downloads"] == ["access-report.csv"] and seen["blobs"] == 1
    assert seen["query"] == "record=entries%3A3&format=csv"


def test_the_screen_writes_text_never_markup(seen):
    assert seen["noInner"] is True
    src = open(os.path.join(HERE, "admin", "js", "audit.js"), encoding="utf-8").read()
    assert "innerHTML" not in src and "insertAdjacentHTML" not in src


def test_the_screen_uses_only_the_icons_and_styles_it_already_has(seen):
    src = open(os.path.join(HERE, "admin", "js", "audit.js"), encoding="utf-8").read()
    assert "<svg" not in src and "createElementNS" not in src          # no hand-made picture
    css = open(os.path.join(HERE, "admin", "app.css"), encoding="utf-8").read()
    import re
    for cls in set(re.findall(r"class: '([a-z ]+)'", src)):
        for one in cls.split():
            assert "." + one in css, one                      # every class the report uses is one the screen already styles
