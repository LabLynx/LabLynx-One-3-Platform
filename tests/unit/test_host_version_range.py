# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A package requires a RANGE of Platform versions (>=0.2.0,<0.4.0), not one exact
version, and the Host reads it as PEP 440 specifiers. Inside the range an install goes ahead; outside it, it is refused
with the rule and the running version named, and nothing is unpacked. A Platform patch inside the range (0.3.1) leaves
every installed package supported; a minor version past it (0.4.0) does not."""
import json
import os
import sys

import pytest

HOST_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "host")
sys.path.insert(0, HOST_DIR)
try:
    from oap_host.host import Host
    from oap_host.package import Refused
finally:
    sys.path.remove(HOST_DIR)

RANGE = ">=0.2.0,<0.4.0"


@pytest.mark.parametrize("version,ok", [
    ("0.2.0", True), ("0.2.1", True), ("0.3.0", True), ("0.3.1", True), ("0.3.99", True), ("0.3.0+abc123def456", True),
    ("0.1.9", False), ("0.4.0", False), ("1.0.0", False), ("", False), ("zero", False)])
def test_the_package_range(version, ok):
    assert Host.supports(RANGE, version) is ok


@pytest.mark.parametrize("spec,version,ok", [
    ("==0.3.0", "0.3.0", True), ("==0.3", "0.3.0", True), ("==0.3.0", "0.3.1", False),
    ("==0.3.*", "0.3.7", True), ("==0.3.*", "0.4.0", False), ("!=0.3.1", "0.3.1", False), ("!=0.3.1", "0.3.2", True),
    ("!=0.3.*", "0.3.2", False), ("~=0.3.0", "0.3.5", True), ("~=0.3.0", "0.4.0", False), ("~=0.3", "0.9.0", True),
    ("~=0.3", "1.0.0", False), (">=0.2,<0.4", "0.3.0", True), ("> 0.2.0", "0.2.1", True), ("<=0.3.0", "0.3.0", True),
    # unreadable: supports nothing, never everything
    ("~1.0", "1.0.0", False), ("~=1", "1.0.0", False), (">=0.2.*", "0.3.0", False), ("===0.3.0", "0.3.0", False),
    (">=0.3.0rc1", "0.3.0", False), ("0.3.0", "0.3.0", False), (">=0.2.0;<0.4.0", "0.3.0", False)])
def test_pep440_specifiers(spec, version, ok):
    assert Host.supports(spec, version) is ok


class _Stub:
    """Only what supported_here and check_support read: the running version and the installed applications."""
    supports = staticmethod(Host.supports)
    supported_here = Host.supported_here
    check_support = Host.check_support

    def __init__(self, running, apps=None):
        self.running = running
        self.state = {"apps": apps or {}}

    def platform_current(self):
        return self.running


def test_an_install_inside_the_range_goes_ahead():
    _Stub("0.3.0").supported_here({"requires": {"oap": RANGE}})
    _Stub("0.2.0").supported_here({"requires": {"oap": RANGE}})


@pytest.mark.parametrize("running", ["0.1.0", "0.4.0"])
def test_an_install_outside_the_range_is_refused_naming_both(running):
    with pytest.raises(Refused) as e:
        _Stub(running).supported_here({"requires": {"oap": RANGE}})
    assert e.value.step == "supported" and RANGE in e.value.reason and running in e.value.reason


def test_a_platform_patch_keeps_every_package_supported_and_a_minor_past_the_range_does_not():
    apps = {"lablynx-one": {"version": "3.0.3", "requires": {"oap": RANGE}},
            "legacyapp": {"version": "1.0.2", "requires": {"oap": RANGE}}}
    _Stub("0.3.0", apps).check_support("0.3.1")
    with pytest.raises(Refused) as e:
        _Stub("0.3.0", apps).check_support("0.4.0")
    assert "0.4.0" in e.value.reason and RANGE in e.value.reason


def test_the_package_build_writes_the_range():
    scripts = os.path.join(os.path.dirname(HOST_DIR), "..", "scripts")
    if not os.path.isfile(os.path.join(scripts, "one_package_build.py")):
        pytest.skip("the workspace's package build is not beside this tree")
    sys.path.insert(0, scripts)
    try:
        import one_package_build as B
    finally:
        sys.path.remove(scripts)
    assert B.platform_range("0.3.0") == RANGE
    assert B.platform_range("0.3.4") == RANGE
    assert B.platform_range("0.2.0") == ">=0.2.0,<0.3.0"
    with pytest.raises(SystemExit):
        B.platform_range("0.1.0")
    assert json.dumps(B.range_bounds(RANGE)) == '["0.2.0", "0.4.0"]'
