# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What LabLynx OAP 1.0.0 leaves to later releases has no unfinished part or hidden switch in it (#103 R91 (4)):
built-in administrator sign-in, the administrator recovery command and the public Docker Compose download."""
import os
import re
import subprocess

from oap import cli

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _files():
    out = subprocess.run(["git", "-C", REPO, "ls-files"], capture_output=True, text=True, check=True).stdout.split()
    return [f for f in out if f.endswith((".py", ".js", ".html", ".yml", ".yaml", ".json", ".sh"))]


def test_no_public_docker_compose_download():
    names = subprocess.run(["git", "-C", REPO, "ls-files"], capture_output=True, text=True, check=True).stdout.split()
    assert not [n for n in names if re.search(r"(^|/)(docker-)?compose[^/]*\.ya?ml$", n)]


def test_no_administrator_recovery_command():
    import argparse
    seen = []
    real = argparse._SubParsersAction.add_parser

    def spy(self, name, **kw):
        seen.append(name)
        return real(self, name, **kw)
    argparse._SubParsersAction.add_parser = spy
    try:
        try:
            cli.main(["--help"])
        except SystemExit:
            pass
    finally:
        argparse._SubParsersAction.add_parser = real
    assert seen and not [n for n in seen if re.search(r"recover|reset-admin|unlock", n)]


def test_no_built_in_sign_in_route_or_switch(client):
    def walk(routes):
        for r in routes:
            inner = getattr(r, "original_router", None)
            yield from (walk(inner.routes) if inner is not None else [r])
    paths = {getattr(r, "path", "") for r in walk(client.app.routes)}
    assert "/api/v2/oap/audit/verify" in paths                       # the walk reaches the routers' own routes
    # Sign-in is only through a SAML identity provider (R22, R42): /auth/saml/login is that, and nothing else signs in.
    assert "/auth/saml/login" in paths
    assert not [p for p in paths if re.search(r"/(login|password|local-sign-in|signin/local)\b", p)
                and not p.startswith("/auth/saml/")]
    # The 2.x setting names local_login and local_auth_enabled are stored names only: no platform code reads them.
    readers = []
    for f in _files():
        if not f.startswith("oap/") or f == "oap/people/config.py":
            continue
        with open(os.path.join(REPO, f), encoding="utf-8") as fh:
            if re.search(r"local_login|local_auth_enabled|local_register", fh.read()):
                readers.append(f)
    assert readers == []
