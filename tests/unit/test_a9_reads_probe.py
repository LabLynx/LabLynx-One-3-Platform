# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The reads script runs a probe under the sample application's own unit settings. Only root can run the probe
itself; these tests hold what it carries from the unit. On 2026-11-04 the probe was found running as root: its
hand-written list of settings still named DynamicUser= after the template moved to User= and Group=, so it dropped the
account, and ProtectProc= does not apply to root (nor to group root), so /proc/1 showed to the probe and not to the
application, which runs as its own account with no capabilities."""
import os
import re
import subprocess

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEPLOY = os.path.join(HERE, "deploy")
PROBE = os.path.join(DEPLOY, "oap-host-a9-reads.sh")
TEMPLATE = os.path.join(DEPLOY, "oap-app@.service")

if not os.path.exists(PROBE):
    pytest.skip("a published copy: the deploy folder is not part of it", allow_module_level=True)

DROPIN = "[Service]\nUser=oap-app-sample-app\nGroup=oap-app-sample-app\n"
LEFT_OUT = {"Type", "ExecStart", "ExecStartPre", "Restart", "RestartSec", "EnvironmentFile", "Slice"}


def systemctl_cat():
    """What `systemctl cat` prints for the sample: the template, then the account drop-in the root step writes."""
    with open(TEMPLATE) as fh:
        template = fh.read()
    return "# the template\n" + template + "\n# the account drop-in\n" + DROPIN


def props():
    out = subprocess.run(["bash", PROBE, "--print-props"], input=systemctl_cat(), capture_output=True, text=True,
                         check=True, timeout=30).stdout
    return [line for line in out.splitlines() if line]


def service_keys():
    keys, section = [], None
    with open(TEMPLATE) as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("["):
                section = line
            elif section == "[Service]" and line and not line.startswith(("#", ";")):
                keys.append(line.split("=", 1)[0])
    return keys


def test_the_probe_runs_as_the_applications_account_from_its_drop_in():
    got = props()
    users = [p for p in got if p.startswith("User=")]
    groups = [p for p in got if p.startswith("Group=")]
    assert users == ["User=oap-app-sample-app"] and groups == ["Group=oap-app-sample-app"]


def test_the_probe_carries_every_limit_the_template_sets():
    got = {p.split("=", 1)[0] for p in props()}
    want = set(service_keys()) - LEFT_OUT
    assert want - got == set()
    assert {"ProtectProc", "ProcSubset", "CapabilityBoundingSet", "InaccessiblePaths", "NFTSet"} <= got


def test_the_probe_leaves_out_what_starts_the_program_and_loads_its_key():
    got = props()
    assert not [p for p in got if p.split("=", 1)[0] in LEFT_OUT]
    assert not [p for p in got if p.startswith(("Description=", "Requires=", "After=", "StartLimit"))]
    assert not [p for p in got if "%i" in p]
    assert [p for p in got if p.startswith("BindPaths=") and "/instances/sample-app--1.0.0/data:" in p]


def test_the_probe_refuses_to_prove_anything_as_root_or_group_root():
    with open(PROBE) as fh:
        text = fh.read()
    assert re.search(r'os\.getuid\(\) == 0 or os\.getgid\(\) == 0 or 0 in os\.getgroups\(\)', text)
    assert text.rstrip().splitlines()[-2].endswith("' \"$ACCOUNT\"")
    # And it stops before running when the probe and the running unit disagree on what this proof turns on.
    assert re.search(r'for key in User Group ProtectProc ProcSubset; do', text)


def test_the_probe_looks_for_every_other_accounts_process_not_only_pid_1():
    with open(PROBE) as fh:
        text = fh.read()
    assert 'os.listdir("/proc")' in text and "st_uid != uid" in text


def test_the_template_keeps_the_application_out_of_group_root():
    """hidepid= lets group root see every process, so the application must never be given it."""
    keys = service_keys()
    assert "SupplementaryGroups" not in keys and "DynamicUser" not in keys
    with open(TEMPLATE) as fh:
        text = fh.read()
    assert re.search(r"^ProtectProc=invisible$", text, re.M) and re.search(r"^ProcSubset=pid$", text, re.M)
    assert not re.search(r"^(User|Group)=(root|0)$", text, re.M)
    assert re.search(r"^CapabilityBoundingSet=$", text, re.M)
