# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#142 line 8.6f: the release carries every deploy file its own Host code, permission rules and unit files name.
3.0.3-rc3 shipped without deploy/oap-app-step@.service (the Host starts it, 50-oap-host.rules names it) and with no
host.json sample. tools/release/deploy_files_check.py lists every named file and fails on a missing one;
oap_release_check.py refuses the release on it. Each planted gap is in a scratch copy, never in this tree."""
import importlib.util
import json
import os
import shutil
import subprocess

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, rel))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


DF = _load("deploy_files_check_86f", "tools/release/deploy_files_check.py")
C = _load("oap_release_check_86f", "tools/release/oap_release_check.py")


def _copy(tmp_path):
    for folder in ("host", "deploy"):
        shutil.copytree(os.path.join(REPO, folder), tmp_path / folder, ignore=shutil.ignore_patterns("__pycache__"))
    return str(tmp_path)


def test_this_tree_carries_every_deploy_file_it_names():
    assert DF.refusals(REPO) == []
    assert C.deploy_file_refusals() == []


def test_the_list_holds_what_the_host_rules_and_units_name():
    listed = DF.named(REPO)
    for name in ("deploy/oap-app-step@.service", "deploy/oap-app-step.py", "deploy/oap-app@.service",
                 "deploy/oap-app-node@.service", "deploy/oap-unit@.service", "deploy/oap-unit-node@.service",
                 "deploy/oap-host.service", "deploy/oap-web-apply.service", "deploy/oap-web-apply.py",
                 "deploy/oap-apps.nft", "deploy/oapapps.slice", "deploy/oap-relay.service", "deploy/host.json.sample"):
        assert name in listed, name
    assert "host/oap_host/commands.py" in listed["deploy/oap-app-step@.service"]
    assert "deploy/50-oap-host.rules" in listed["deploy/oap-app-step@.service"]
    # the rule's /^oap-unit(-node)?@/ names both unit templates
    assert "deploy/50-oap-host.rules" in listed["deploy/oap-unit-node@.service"]


@pytest.mark.parametrize("gone", ["oap-app-step@.service", "host.json.sample", "oap-web.json.sample", "oap-unit-node@.service"])
def test_a_missing_named_file_refuses_the_release_and_names_it(tmp_path, gone):
    tree = _copy(tmp_path)
    os.remove(os.path.join(tree, "deploy", gone))
    found = DF.refusals(tree)
    assert len(found) == 1 and found[0].startswith("deploy/%s is not in the release" % gone), found
    assert C.deploy_file_refusals(tree) == ["8.6f: " + found[0]]
    assert DF.main([tree]) == 1


def test_a_file_named_only_as_not_shipped_with_its_reason_does_not_refuse():
    for name, reason in DF.NOT_SHIPPED.items():
        assert not os.path.exists(os.path.join(REPO, name)) and len(reason) > 20, name


def test_a_newly_named_unit_without_its_file_refuses(tmp_path):
    tree = _copy(tmp_path)
    with open(os.path.join(tree, "host/oap_host/commands.py"), "a", encoding="utf-8") as fh:
        fh.write('\nNEW = "oap-new-step@%s.service"\n')
    assert DF.refusals(tree) == ["deploy/oap-new-step@.service is not in the release, yet host/oap_host/commands.py names it"]


def test_the_rc3_tag_is_refused_for_the_step_unit_and_the_samples():
    if subprocess.run(["git", "-C", REPO, "rev-parse", "-q", "--verify", "v3.0.3-rc3^{commit}"], capture_output=True).returncode:
        pytest.skip("this checkout has no v3.0.3-rc3 tag")
    tree = DF.tree_of_ref("v3.0.3-rc3")
    try:
        assert sorted(DF.missing(tree)) == ["deploy/host.json.sample", "deploy/oap-app-step@.service", "deploy/oap-web.json.sample"]
    finally:
        shutil.rmtree(tree)


def test_the_host_json_sample_names_every_command_and_no_lablynx_address():
    with open(os.path.join(REPO, "deploy/host.json.sample"), encoding="utf-8") as fh:
        text = fh.read()
    conf = json.loads(text)
    for name in ("service", "web_reload", "web_status", "health", "app_limits", "app_account", "data_backup", "data_restore",
                 "unit_account", "unit_limits", "unit_backup", "unit_restore", "unit_reach", "unit_alive"):
        assert name in conf["commands"], name
    for name in ("read_only", "db_backup", "db_restore", "db_counts"):   # the platform-updates-itself arrangement only
        assert name not in conf["commands"], name
    assert conf["limits"]["units_memory_mb"] >= 0 and 0 < conf["long_poll_seconds"] <= 25
    assert conf["validated"] is False and conf["api_base"].startswith("http://127.0.0.1:")
    assert "lablynx.one" not in text and "lablynx.com" not in text and "lxcust" not in text


def test_the_web_settings_sample_opens_nothing_until_filled_in():
    with open(os.path.join(REPO, "deploy/oap-web.json.sample"), encoding="utf-8") as fh:
        text = fh.read()
    site = json.loads(text)
    assert site["platform_host"].endswith(".example.com") and site["apps_domain"].endswith(".example.com")
    assert site["own_publishers"] == [] and site["sites"] == {}
    assert "lablynx.one" not in text and "lablynx.com" not in text and "lxcust" not in text
