# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The limit on what an application may reach. Only a root install can run the table itself, and
oap-host-part-a.sh proves it there with real connections; these tests hold the files that proof depends on."""
import os
import re

import pytest

from oap.settings import Settings

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEPLOY = os.path.join(HERE, "deploy")

if not os.path.exists(os.path.join(DEPLOY, "oap-apps.nft")):
    pytest.skip("a published copy: the deploy folder is not part of it", allow_module_level=True)


def read(name):
    with open(os.path.join(DEPLOY, name)) as f:
        return f.read()


def test_the_ports_allowed_are_the_platforms_default_and_the_relays_until_the_install_sets_them():
    """Two lines since the relay was built: the API's port and the relay's. Since units a third, the reach set,
    which opens only pairs of an account and a port the root step adds for a unit and its own application, and nothing else."""
    table = read("oap-apps.nft")
    assert re.findall(r"tcp dport (\S+) accept", table) == ["$api_port", "$relay_port", "@reach"]
    assert re.findall(r"^\s*oif \"lo\" (.+) accept$", table, re.M)[-1] == "meta skuid . tcp dport @reach"
    port = re.search(r"^define api_port = (\d+)$", table, re.M).group(1)
    assert Settings.base_url.endswith(":" + port)


def test_everything_else_an_application_opens_is_refused():
    table = read("oap-apps.nft")
    rules = [line.strip() for line in table.split("chain application {")[1].splitlines() if line.strip()]
    assert rules[4] == "counter reject" and rules[5] == "}"      # established, the API, the relay, a unit's reach, then refused


def test_the_table_matches_at_the_depth_an_application_really_runs():
    """A dash in a slice's name nests it: a-b.slice is /a.slice/a-b.slice, and the service one deeper. The
    template's Slice= decides the depth, so a level written by hand here would prove nothing, and a table at
    the wrong level matches no application and limits none."""
    slice_name = re.search(r"^Slice=(\S+)\.slice$", read("oap-app@.service"), re.M).group(1)
    level = int(re.search(r"socket cgroupv2 level (\d+) @apps jump application", read("oap-apps.nft")).group(1))
    assert level == slice_name.count("-") + 2


def test_an_application_joins_the_set_and_cannot_start_without_the_limit():
    template = read("oap-app@.service")
    assert "NFTSet=cgroup:inet:oap_apps:apps" in template
    assert "Requires=oap-apps-firewall.service" in template
    assert re.search(r"^After=.*oap-apps-firewall\.service", template, re.M)
    assert "ExecStartPre=+/usr/sbin/nft list set inet oap_apps apps" in template


def test_this_server_gets_the_port_applications_are_given_and_the_install_proves_the_limit():
    if not os.path.exists(os.path.join(DEPLOY, "oap-host-part-a.sh")):
        pytest.skip("a published copy: this server's install script is not part of it")
    script = read("oap-host-part-a.sh")
    assert 's/^define api_port = .*/define api_port = $API_PORT/' in script
    assert 'grep -qx "define api_port = $API_PORT" /usr/local/lib/oap/oap-apps.nft' in script
    assert 'want "control: outside the set the mail catcher answers"' in script
    assert 'want "an application reaches the API"' in script
    assert re.search(r"for port in .*8725.*5432.*; do", script)


def test_every_staged_slice_is_top_level_with_a_ceiling_of_its_own():
    """A dash nests a slice under the one its name starts with. oap-demo.slice and oap-apps.slice sat inside the
    read-only copy's oap.slice, so a runaway application or demo install could fill the copy's ceiling."""
    slices = [n for n in os.listdir(DEPLOY) if n.endswith(".slice")]
    if os.path.exists(os.path.join(DEPLOY, "oap-host-part-a.sh")):
        assert sorted(slices) == ["oap.slice", "oapapps.slice", "oapdemo.slice"]
    else:                               # a published copy carries the slices it ships, not this server's demo one
        assert slices and set(slices) <= {"oap.slice", "oapapps.slice", "oapdemo.slice"}, slices
    for name in slices:
        assert "-" not in name[: -len(".slice")], name
        assert re.search(r"^MemoryMax=\S+$", read(name), re.M), name
    units = [n for n in os.listdir(DEPLOY) if n.endswith(".service")]
    used = {re.search(r"^Slice=(\S+)$", read(n), re.M).group(1) for n in units if re.search(r"^Slice=", read(n), re.M)}
    assert used <= set(slices), used - set(slices)
