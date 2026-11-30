# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The running platform's version carries its build after a plus (0.1.0+91992014e229). A package's range is compared with
the version alone: read whole, the build made every range refuse, and sample-app 1.2.0 was refused on demo (task 497)."""
import os
import sys

HOST_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "host")
sys.path.insert(0, HOST_DIR)
try:
    from oap_host.host import Host
finally:
    sys.path.remove(HOST_DIR)


def test_a_build_after_a_plus_is_not_part_of_the_version_compared():
    assert Host.supports(">=0.0.1", "0.1.0+91992014e229")
    assert Host.supports(">=0.1,<1", "0.1.0+91992014e229")
    assert not Host.supports(">=0.2", "0.1.0+91992014e229")


def test_a_plain_version_is_read_as_before():
    assert Host.supports(">=1.0,<3", "2.4.1")
    assert not Host.supports(">=1.0,<3", "3.0.0")
    assert not Host.supports("~1.0", "1.0.0")
