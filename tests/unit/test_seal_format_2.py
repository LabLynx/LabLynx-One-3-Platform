# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Seal format 2.

Format 2 signs a statement of four lines, each ending in a newline, that the Host builds for itself from the manifest it read:

    lablynx-oap-seal/2
    name=<name>
    version=<version>
    sha256=<the SHA-256 of the manifest's exact bytes, lowercase hex>

Format 1, a signature over the manifest's exact bytes, stays accepted. Any other format is refused. A new seal is format 2,
whichever signer makes it: a key file here, or the sealing service, which is given the name, version and fingerprint alone.

Temporary folders and throwaway keys only. Nothing here reaches a live installation or a real key.
"""
import base64
import hashlib
import json
import os
import tarfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from host_stand_in import HOST_DIR  # noqa: F401 - puts oap/host on the path
from oap_host import package as P
from oap_host.package import Refused
from test_two_step_sealing import COMMIT, Bench, host, refused

HOST_SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "host", "sample")


@pytest.fixture
def bench(tmp_path):
    return Bench(tmp_path)


def private(bench):
    key = json.loads(bench.key.read_text())
    return key, Ed25519PrivateKey.from_private_bytes(base64.b64decode(key["private_key"]))


def by_hand(bench, raw, seal, files=None, name="by-hand.oappkg"):
    path = bench.build / name
    with tarfile.open(path, "w:gz") as tar:
        members = [("manifest.json", raw), ("seal.json", json.dumps(seal).encode())]
        members += [("files/" + n, d) for n, d in (files or {"server/app.py": b"x"}).items()]
        for member, data in members:
            (bench.build / "member").write_bytes(data)
            tar.add(bench.build / "member", arcname=member)
    return path


def manifest_bytes(**change):
    m = {"format": 1, "kind": "application", "name": "sample-app", "version": "1.0.0", "publisher": "Test Publisher",
         "requires": {"oap": ">=0.0.1"}, "depends": [], "permissions": ["api:entries.read"], "health": "/healthz",
         "files": {"server/app.py": hashlib.sha256(b"x").hexdigest()}}
    m.update(change)
    return json.dumps(m, indent=2).encode()


def format2(bench, raw, signed=None, **seal_change):
    key, sk = private(bench)
    signature = sk.sign(signed if signed is not None else P.statement_of(raw))
    seal = {"format": 2, "publisher": key["name"], "key_id": key["key_id"], "algorithm": "ed25519",
            "signature": base64.b64encode(signature).decode()}
    seal.update(seal_change)
    return seal


# --------------------------------------------------------------------------------------------- the statement

def test_the_statement_is_exactly_four_lines_naming_name_version_and_fingerprint():
    raw = manifest_bytes()
    fp = hashlib.sha256(raw).hexdigest()
    assert P.statement_of(raw) == ("lablynx-oap-seal/2\nname=sample-app\nversion=1.0.0\nsha256=%s\n" % fp).encode()
    assert P.statement("sample-app", "1.0.0", fp) == P.statement_of(raw)
    assert len(P.statement_of(raw).split(b"\n")) == 5 and P.statement_of(raw).endswith(b"\n")


@pytest.mark.parametrize("name, version, fp", [
    ("sample-app\nversion=9.9.9", "1.0.0", "a" * 64), ("sample-app", "1.0.0\nsha256=" + "b" * 64, "a" * 64),
    ("Sample", "1.0.0", "a" * 64), ("sample-app", "v1", "a" * 64), ("sample-app", "1.0.0", "A" * 64),
    ("sample-app", "1.0.0", "a" * 63), (7, "1.0.0", "a" * 64), ("sample-app", 1, "a" * 64), ("a=b", "1.0.0", "a" * 64)],
    ids=["newline-in-name", "newline-in-version", "uppercase-name", "v-version", "uppercase-hex", "short-hex", "number-name",
         "number-version", "equals-in-name"])
def test_no_value_can_add_or_change_a_line(name, version, fp):
    with pytest.raises(Refused):
        P.statement(name, version, fp)


def test_the_statement_is_built_from_the_exact_bytes_not_the_parsed_manifest():
    pretty, plain = manifest_bytes(), json.dumps(json.loads(manifest_bytes()), sort_keys=True).encode()
    assert P.statement_of(pretty) != P.statement_of(plain)


# ----------------------------------------------------------------------------------------- the Host's check

def test_a_format_2_package_by_a_known_key_is_accepted(bench):
    raw = manifest_bytes()
    assert P.verify(str(by_hand(bench, raw, format2(bench, raw))), bench.publishers())["name"] == "sample-app"


def test_a_format_1_package_is_still_accepted(bench):
    raw = manifest_bytes()
    key, sk = private(bench)
    seal = {"format": 1, "publisher": key["name"], "key_id": key["key_id"], "algorithm": "ed25519",
            "signature": base64.b64encode(sk.sign(raw)).decode()}
    assert P.verify(str(by_hand(bench, raw, seal)), bench.publishers())["name"] == "sample-app"


def test_the_shipped_sample_in_format_1_still_passes():
    with open(os.path.join(HOST_SAMPLE, "sample-publisher.json")) as fh:
        entry = json.load(fh)
    entry = entry["publishers"][0] if "publishers" in entry else entry
    with tarfile.open(os.path.join(HOST_SAMPLE, "sample-app.oappkg")) as tar:
        assert json.loads(tar.extractfile("seal.json").read())["format"] == 1
    assert P.verify(os.path.join(HOST_SAMPLE, "sample-app.oappkg"), {entry["key_id"]: entry})["name"]


def test_one_changed_manifest_byte_breaks_a_format_2_seal(bench):
    raw = manifest_bytes()
    seal = format2(bench, raw)
    changed = raw.replace(b'"health": "/healthz"', b'"health": "/healthy"')
    assert changed != raw
    with pytest.raises(Refused):
        P.verify(str(by_hand(bench, changed, seal)), bench.publishers())


def test_a_format_2_seal_moved_onto_another_manifest_is_refused(bench):
    raw, other = manifest_bytes(), manifest_bytes(permissions=["api:entries.read", "api:users.read"])
    with pytest.raises(Refused):
        P.verify(str(by_hand(bench, other, format2(bench, raw))), bench.publishers())


@pytest.mark.parametrize("name, version", [("other-app", "1.0.0"), ("sample-app", "2.0.0")], ids=["another-name", "another-version"])
def test_a_statement_with_the_right_fingerprint_but_another_name_or_version_is_refused(bench, name, version):
    """Open question 18: the signature must say which package and version it is for, not only which bytes."""
    raw = manifest_bytes()
    wrong = P.statement(name, version, hashlib.sha256(raw).hexdigest())
    with pytest.raises(Refused, match="does not match"):
        P.verify(str(by_hand(bench, raw, format2(bench, raw, signed=wrong))), bench.publishers())


def test_a_statement_with_only_the_fingerprint_as_v12_wrote_it_is_refused(bench):
    raw = manifest_bytes()
    v12 = ("lablynx-oap-seal/2\n%s" % hashlib.sha256(raw).hexdigest()).encode()
    with pytest.raises(Refused):
        P.verify(str(by_hand(bench, raw, format2(bench, raw, signed=v12))), bench.publishers())


@pytest.mark.parametrize("change", [{"name": "Bad Name"}, {"version": "1.0.0-beta"}, {"name": 5}, {"version": None}],
                         ids=["name", "version", "number-name", "no-version"])
def test_a_format_2_manifest_with_a_malformed_name_or_version_is_refused(bench, change):
    raw = manifest_bytes(**change)
    key, sk = private(bench)
    # Signed over what a forger would like the Host to build; the Host never gets that far.
    signed = ("lablynx-oap-seal/2\nname=%s\nversion=%s\nsha256=%s\n" % (
        json.loads(raw)["name"], json.loads(raw)["version"], hashlib.sha256(raw).hexdigest())).encode()
    with pytest.raises(Refused, match="not well formed"):
        P.verify(str(by_hand(bench, raw, format2(bench, raw, signed=signed))), bench.publishers())


def test_a_seal_carrying_a_statement_of_its_own_is_refused(bench):
    raw = manifest_bytes()
    seal = format2(bench, raw, statement=P.statement_of(raw).decode())
    with pytest.raises(Refused, match="nothing else"):
        P.verify(str(by_hand(bench, raw, seal)), bench.publishers())


@pytest.mark.parametrize("form", [0, 3, "2", "1", True, None, 2.0, "missing"])
def test_a_seal_of_any_other_format_is_refused(bench, form):
    raw = manifest_bytes()
    seal = format2(bench, raw)
    if form == "missing":
        del seal["format"]
    else:
        seal["format"] = form
    with pytest.raises(Refused, match="format"):
        P.verify(str(by_hand(bench, raw, seal)), bench.publishers())


def test_a_format_2_seal_by_an_unknown_key_is_refused(bench, tmp_path):
    raw = manifest_bytes()
    seal = format2(bench, raw)
    with pytest.raises(Refused, match="unknown publisher"):
        P.verify(str(by_hand(bench, raw, seal)), {})


def test_the_kinds_rule_is_the_same_in_format_2(bench):
    raw = manifest_bytes(kind="platform")
    entry = dict(next(iter(bench.publishers().values())))
    with pytest.raises(Refused, match="kind platform"):
        P.verify(str(by_hand(bench, raw, format2(bench, raw))), {entry["key_id"]: entry})


# ----------------------------------------------------------------------------------------- the commands

def test_prepare_writes_the_statement_of_the_manifest_it_wrote(bench):
    assert bench.prepare().returncode == 0
    raw = bench.manifest.read_bytes()
    assert (bench.build / "manifest.json.statement").read_bytes() == P.statement_of(raw)


def test_prepare_writes_the_statement_where_it_is_told(bench):
    there = bench.build / "to-sign.txt"
    done = host("prepare", "--source", bench.source, "--commit", COMMIT, "--out", bench.manifest, "--statement", there)
    assert done.returncode == 0, done.stdout + done.stderr
    assert there.read_bytes() == P.statement_of(bench.manifest.read_bytes())
    assert hashlib.sha256(bench.manifest.read_bytes()).hexdigest() in done.stdout


def test_sign_with_a_key_file_makes_a_format_2_seal_the_host_accepts(bench):
    bench.whole()
    seal = json.loads(bench.seal.read_text())
    assert seal["format"] == 2 and set(seal) == set(P.SEAL_KEYS)
    assert P.verify(str(bench.package), bench.publishers())["source_commit"] == COMMIT


def test_the_one_step_seal_is_format_2_too(bench):
    out = bench.build / "one-step.oappkg"
    assert host("seal", "--key", bench.key, "--source", bench.source, "--out", out).returncode == 0
    with tarfile.open(out) as tar:
        assert json.loads(tar.extractfile("seal.json").read())["format"] == 2
    assert P.verify(str(out), bench.publishers())


def test_a_signer_given_only_name_version_and_fingerprint_makes_a_seal_join_and_the_host_accept(bench):
    """As the sealing service is: it never sees the manifest, the files or the code."""
    assert bench.prepare().returncode == 0
    m = json.loads(bench.manifest.read_bytes())
    told = (m["name"], m["version"], hashlib.sha256(bench.manifest.read_bytes()).hexdigest())
    _key, sk = private(bench)
    signature = base64.b64encode(sk.sign(P.statement(*told))).decode()
    bench.seal.write_text(json.dumps(P.seal_body(m["publisher"], json.loads(bench.key.read_text())["key_id"], signature)))
    assert bench.join().returncode == 0
    assert P.verify(str(bench.package), bench.publishers())["name"] == "sample-app"


@pytest.mark.parametrize("change", [{"format": 3}, {"format": "2"}, {"algorithm": "rsa"}, {"statement": "x"}],
                         ids=["format-3", "format-text", "algorithm", "extra-field"])
def test_join_refuses_a_seal_the_host_would_not_check(bench, change):
    assert bench.prepare().returncode == 0 and bench.sign().returncode == 0
    bench.seal.write_text(json.dumps(dict(json.loads(bench.seal.read_text()), **change)))
    assert refused(bench.join()) and not bench.package.exists()


@pytest.mark.parametrize("key_id, signature", [("ABCDEF0123456789", base64.b64encode(b"s" * 64).decode()),
                                               ("abcdef0123456789", base64.b64encode(b"s" * 63).decode()),
                                               ("abcdef0123456789", "not base64!")])
def test_a_seal_body_is_refused_for_a_bad_key_id_or_signature(key_id, signature):
    with pytest.raises(Refused):
        P.seal_body("LabLynx", key_id, signature)
