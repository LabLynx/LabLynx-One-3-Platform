# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The step that lets the Host change the web server. It runs as root and its input is a file the Host can
write, so a hostile route file is what these tests are about: nothing but the checked values reaches the
web server, and a refusal leaves the old settings exactly as they were."""
import importlib.util
import json
import os
import re
import sys
import tempfile

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(HERE, "deploy", "oap-web-apply.py")

if not os.path.exists(SCRIPT):
    pytest.skip("a published copy: the deploy folder is not part of it", allow_module_level=True)

SPEC = importlib.util.spec_from_file_location("oap_web_apply", SCRIPT)
W = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(W)
GOOD = {"app": "sample-app", "version": "1.0.0", "unit": "oap-app@sample-app--1.0.0.service", "path": "/", "port": 18200,
        "folder": "opt/lablynx/apps/sample-app/1.0.0/browser"}
FILES = tempfile.TemporaryDirectory(prefix="oap-web-apply-test-")
CERT, KEY = os.path.join(FILES.name, "wild.pem"), os.path.join(FILES.name, "wild.key")
open(CERT, "w").close()
open(KEY, "w").close()
SITE = {"apps_domain": "other-example.test", "host_prefix": "demo-", "platform_host": "demo-platform.example.test",
        "reserved_hosts": [], "certificate": CERT, "certificate_key": KEY, "shared_site": False, "own_publishers": [], "sites": {}}
TRUE, FALSE = [sys.executable, "-c", "pass"], [sys.executable, "-c", "raise SystemExit(1)"]


def test_a_good_route_becomes_settings_built_here():
    text = W.conf_for(GOOD, "sample-app.json", site=SITE)
    assert "server_name demo-sample-app.other-example.test;" in text and "root /opt/lablynx/apps/sample-app/1.0.0/browser;" in text
    assert re.search(r"location /api/ \{\s+proxy_pass http://127\.0\.0\.1:%d/;" % W.PORT_LOW, text)
    assert "location /apps/" not in text


@pytest.mark.parametrize("change", [
    {"app": "other"}, {"app": "x; }"}, {"app": "../../etc"}, {"version": "1.0.0; include /etc/passwd"}, {"version": "../.."},
    {"port": "8080; }"}, {"port": 22}, {"port": True}, {"port": 70000}, {"folder": "/etc"}, {"folder": "opt/lablynx/oap-current/browser"},
    {"folder": "opt/lablynx/apps/other/1.0.0/browser"}, {"folder": None, "port": None}])
def test_a_hostile_route_is_refused(change):
    with pytest.raises(W.Bad):
        W.conf_for(dict(GOOD, **change), "sample-app.json", site=SITE)


def test_a_route_outside_a_file_of_its_own_name_is_refused():
    with pytest.raises(W.Bad):
        W.conf_for(GOOD, "other.json", site=SITE)


def folders(tmp_path, row=None):
    routes, out = tmp_path / "routes", tmp_path / "out"
    routes.mkdir()
    out.mkdir()
    (out / "old.conf").write_text("the old settings\n")
    (routes / "sample-app.json").write_text(json.dumps(row or GOOD))
    return str(routes), out


def test_settings_the_web_server_accepts_replace_the_old_ones(tmp_path):
    routes, out = folders(tmp_path)
    W.apply(W.build(routes, site=SITE), str(out), TRUE, TRUE)
    assert sorted(os.listdir(out)) == ["sample-app.conf"]
    assert not os.path.exists(str(out) + ".old")


@pytest.mark.parametrize("test, reload_cmd", [(FALSE, TRUE), (TRUE, FALSE)])
def test_a_refusal_puts_the_old_settings_back(tmp_path, test, reload_cmd):
    routes, out = folders(tmp_path)
    with pytest.raises(W.Bad):
        W.apply(W.build(routes, site=SITE), str(out), test, reload_cmd)
    assert os.listdir(out) == ["old.conf"] and (out / "old.conf").read_text() == "the old settings\n"


@pytest.mark.parametrize("test", [TRUE, FALSE])
def test_it_writes_only_inside_its_own_folder(tmp_path, test):
    """The unit's sandbox leaves this one folder writable, as a mount point: nothing beside it can be
    written, and the folder itself cannot be removed or replaced."""
    routes, out = folders(tmp_path)
    before = os.stat(out).st_ino
    os.chmod(out.parent, 0o555)
    try:
        if test is TRUE:
            W.apply(W.build(routes, site=SITE), str(out), test, TRUE)
        else:
            with pytest.raises(W.Bad):
                W.apply(W.build(routes, site=SITE), str(out), test, TRUE)
    finally:
        os.chmod(out.parent, 0o755)
    assert os.stat(out).st_ino == before


def test_one_bad_file_applies_nothing(tmp_path):
    routes, out = folders(tmp_path)
    with open(os.path.join(routes, "other.json"), "w") as fh:
        json.dump(dict(GOOD, app="other", port="not a port", folder="opt/lablynx/apps/other/1.0.0/browser"), fh)
    with pytest.raises(W.Bad, match="no valid port"):
        W.build(routes, site=SITE)
    assert os.listdir(out) == ["old.conf"]
