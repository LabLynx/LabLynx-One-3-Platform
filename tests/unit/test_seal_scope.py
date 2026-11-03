# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What a publisher may seal, in a temporary folder, with no platform and no install.

A key in the publisher file used to be able to seal any package at all, the platform and the Host included. Its entry now
says what it may seal: "kinds", from application, platform and host, and, when present, "names". An entry with no "kinds"
may seal applications only, so a publisher file written before this keeps installing applications and gives no key the
platform or the Host. An entry whose lists cannot be read seals nothing. The seal is still checked first: a key that may
seal everything still needs a genuine seal."""
import itertools
import json
import os
import shutil
import sys

import pytest

HOST_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "host")
SAMPLE = os.path.join(HOST_DIR, "sample")
sys.path.insert(0, HOST_DIR)
try:
    from oap_host import package as pkg
    from oap_host.host import Host
finally:
    sys.path.remove(HOST_DIR)


@pytest.fixture
def kit(tmp_path):
    """A publisher's key, and a function that seals the sample as any kind and name with it."""
    entry = pkg.keygen("Test Publisher", str(tmp_path / "private.json"), str(tmp_path / "public.json"))

    serial = itertools.count(1)

    def sealed(kind="application", name="sample-app"):
        n = next(serial)
        src = tmp_path / ("src-%d" % n)
        shutil.copytree(SAMPLE, src, ignore=shutil.ignore_patterns("*.oappkg", "sample-publisher.json", "__pycache__"))
        manifest = json.loads((src / "manifest.json").read_text())
        manifest.pop("files", None)
        (src / "manifest.json").write_text(json.dumps(dict(manifest, kind=kind, name=name)))
        out = str(tmp_path / ("%d.oappkg" % n))
        pkg.seal(str(tmp_path / "private.json"), str(src), out)
        return out

    return entry, sealed


def _refused(path, publishers):
    with pytest.raises(pkg.Refused) as e:
        pkg.verify(path, publishers)
    assert e.value.step == "seal"
    return e.value.reason


def test_an_entry_with_no_kinds_seals_an_application(kit):
    entry, sealed = kit
    assert pkg.verify(sealed(), {entry["key_id"]: entry})["name"] == "sample-app"


@pytest.mark.parametrize("kind, name", (("platform", "lablynx-oap"), ("host", "oap-host")))
def test_an_entry_with_no_kinds_cannot_seal_the_platform_or_the_host(kit, kind, name):
    entry, sealed = kit
    assert "may not seal a package of kind %s" % kind in _refused(sealed(kind, name), {entry["key_id"]: entry})


@pytest.mark.parametrize("kind, name", (("platform", "lablynx-oap"), ("host", "oap-host"), ("application", "sample-app")))
def test_an_entry_that_names_a_kind_seals_it(kit, kind, name):
    entry, sealed = kit
    allowed = dict(entry, kinds=["application", "platform", "host"])
    assert pkg.verify(sealed(kind, name), {entry["key_id"]: allowed})["kind"] == kind


def test_an_entry_without_application_in_its_kinds_cannot_seal_one(kit):
    entry, sealed = kit
    assert "kind application" in _refused(sealed(), {entry["key_id"]: dict(entry, kinds=["platform"])})


def test_names_hold_a_publisher_to_the_packages_listed(kit):
    entry, sealed = kit
    narrow = dict(entry, names=["sample-app"])
    assert pkg.verify(sealed(), {entry["key_id"]: narrow})["name"] == "sample-app"
    assert "named other-app" in _refused(sealed(name="other-app"), {entry["key_id"]: narrow})
    assert "named sample-app" in _refused(sealed(), {entry["key_id"]: dict(entry, names=[])})


@pytest.mark.parametrize("bad", ({"kinds": "platform"}, {"kinds": []}, {"kinds": ["platform", "anything"]}, {"kinds": [None]},
                                 {"names": "sample-app"}, {"names": [1]}),
                         ids=("kinds-a-string", "kinds-empty", "kinds-unknown", "kinds-not-text", "names-a-string", "names-not-text"))
def test_an_entry_whose_lists_cannot_be_read_seals_nothing(kit, bad):
    entry, sealed = kit
    assert "publisher file does not say" in _refused(sealed(), {entry["key_id"]: dict(entry, **bad)})


def test_kinds_never_excuse_a_broken_seal(kit, tmp_path):
    entry, sealed = kit
    stranger = pkg.keygen("Stranger", str(tmp_path / "s-private.json"), str(tmp_path / "s-public.json"))
    everything = dict(stranger, key_id=entry["key_id"], kinds=["application", "platform", "host"])
    assert _refused(sealed("platform", "lablynx-oap"), {entry["key_id"]: everything}) == "the seal does not match this package"


def test_the_shipped_sample_still_verifies_against_its_own_publisher_entry_and_nothing_more():
    with open(os.path.join(SAMPLE, "sample-publisher.json"), encoding="utf-8") as fh:
        entry = json.load(fh)
    assert "kinds" not in entry, "the sample's entry relies on the default; if it gains kinds, this test should say why"
    m = pkg.verify(os.path.join(SAMPLE, "sample-app.oappkg"), {entry["key_id"]: entry})
    assert m["kind"] == "application" and m["name"] == "sample-app"
    assert pkg.may_seal(entry, {"kind": "platform", "name": "lablynx-oap"}) is not None
    assert pkg.may_seal(entry, {"kind": "host", "name": "oap-host"}) is not None


def test_the_host_reads_kinds_from_its_publisher_file(kit, tmp_path):
    """The Host's own check, through the file on the server: the default, then root granting the platform."""
    entry, sealed = kit
    root = tmp_path / "root"
    (root / "etc/oap-host").mkdir(parents=True)
    (root / "etc/oap-host/host.json").write_text(json.dumps({"api_base": "http://nowhere.invalid",
                                                             "publishers_file": "etc/oap-host/publishers.json"}))
    book = root / "etc/oap-host/publishers.json"
    book.write_text(json.dumps({"publishers": [entry]}))
    platform = sealed("platform", "lablynx-oap")
    host = Host(str(root))
    assert host.verify(sealed())["kind"] == "application"
    with pytest.raises(pkg.Refused) as e:
        host.verify(platform)
    assert "kind platform" in e.value.reason
    book.write_text(json.dumps({"publishers": [dict(entry, kinds=["application", "platform"])]}))
    assert host.verify(platform)["kind"] == "platform"
