# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabLynx OAP Host and the platform are separate programs (Charter 6.2, 12.10), read from the source.

The Host never imports the platform, opens its database or names its files: it reaches LabLynx OAP only through
the published API, and runs its commands. The platform never imports the Host and starts nothing of it."""
import ast
import os

OAP_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HOST = os.path.join(OAP_DIR, "host")
PLATFORM = os.path.join(OAP_DIR, "oap")
DATABASE_DRIVERS = {"pg8000", "psycopg", "psycopg2", "asyncpg", "sqlalchemy"}


def python_files(top):
    for folder, dirs, names in os.walk(top):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in names:
            if name.endswith(".py"):
                yield os.path.join(folder, name)


def imported(path):
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            yield (node.module or "").split(".")[0]


def test_the_host_has_code_to_judge():
    assert any(p.endswith("__main__.py") for p in python_files(HOST))


def test_the_host_never_imports_the_platform_or_a_database_driver():
    bad = [(p, m) for p in python_files(HOST) for m in imported(p) if m == "oap" or m in DATABASE_DRIVERS]
    assert bad == []


def test_the_host_names_no_table_of_the_platform():
    bad = []
    for path in python_files(HOST):
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        if "oap.site_config" in text or "postgresql" in text:
            bad.append(path)
    assert bad == []


def test_the_platform_never_imports_the_host():
    assert [p for p in python_files(PLATFORM) if "oap_host" in imported(p)] == []
