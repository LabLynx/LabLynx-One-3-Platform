# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Sealing in steps, so the machine that holds the key never receives the code. Written before the code (Charter 17.5).

The signature already covers the manifest alone, and the manifest lists a fingerprint of every file. So only the manifest
has to reach the offline machine. What these add for whoever builds it. Each is a line to change here, with the reason, if the
build decides otherwise.

    python -m oap_host prepare --source DIR --commit SHA --out manifest.json
        Where the package is built. No key. Checks the package as sealing does today and writes the complete manifest: every
        file's fingerprint, and source_commit, the 40 hex digits of the commit it was built from.
    python -m oap_host sign --key P --manifest manifest.json --review REF --build-record REF --out seal.json
        On the offline machine, given the manifest alone. Prints who the publisher is, what the package asks for (its
        permissions and everything asks() lists), how many files it lists, and the commit, the review and the build record, then
        signs the exact bytes of that file. It refuses a manifest with no files or no source_commit, one that asks beyond what a
        package may ask, and anything that is not a manifest.
    python -m oap_host join --source DIR --manifest manifest.json --seal seal.json --out FILE
        Back where the code is. Puts the same package together that the Host checks today, the manifest's exact bytes
        included. It refuses when a file does not match the manifest.

  THE SIGNER'S CHECK. Whoever signs cannot read the code, so what they rely on is the independent review on record, by a session
  that did not build it, and the build record. Those are the two required arguments, and a person's review joins them only
  when one has been called. Both are printed for the signer. Neither goes into seal.json, whose shape stays as it is.

  source_commit is an optional manifest key, so a package sealed before this keeps its seal, and package rows show it.

  The one-step seal command is left as it is here. Whether it stays is a question for whoever approves the steps.

Temporary folders only. Nothing here reaches a live installation.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tarfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from host_stand_in import HOST_DIR
from oap_host import package as P
from oap_host.package import Refused
from test_packages_api import uploaded

NOT_BUILT = pytest.mark.xfail(strict=True, reason="not built yet")
COMMIT = "0123456789abcdef0123456789abcdef01234567"
REVIEW, BUILD = "an independent review of the build", "the build record of that commit"
MANIFEST = {"format": 1, "kind": "application", "name": "sample-app", "version": "1.0.0", "publisher": "Test Publisher",
            "requires": {"oap": ">=0.0.1"}, "depends": [], "permissions": ["api:entries.read", "api:users.read"], "health": "/healthz"}


def host(*args, cwd=None):
    env = dict(os.environ, PYTHONPATH=HOST_DIR, PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, "-m", "oap_host"] + [str(a) for a in args], capture_output=True, text=True, env=env, cwd=cwd, timeout=60)


class Bench:
    """A build machine and an offline machine, as two folders that share nothing but what a test carries across."""

    def __init__(self, tmp_path, **manifest):
        self.build, self.offline, self.home = tmp_path / "build", tmp_path / "offline", tmp_path / "server"
        for folder in (self.build, self.offline, self.home):
            folder.mkdir()
        self.source = self.build / "source"
        (self.source / "server").mkdir(parents=True)
        (self.source / "browser").mkdir()
        (self.source / "manifest.json").write_text(json.dumps(dict(MANIFEST, **manifest)))
        (self.source / "server" / "app.py").write_bytes(b"print('hello')\n")
        (self.source / "browser" / "index.html").write_bytes(b"<p>hello</p>\n")
        self.key, self.public = self.offline / "key.json", self.home / "publisher.json"
        made = host("keygen", "--publisher", "Test Publisher", "--private", self.key, "--public", self.public)
        assert made.returncode == 0, made.stderr
        self.manifest, self.seal, self.package = self.build / "manifest.json", self.offline / "seal.json", self.build / "out.oappkg"

    def prepare(self, commit=COMMIT):
        return host("prepare", "--source", self.source, "--commit", commit, "--out", self.manifest)

    def carry(self):
        """The manifest to the offline machine, alone. The code stays behind."""
        carried = self.offline / "manifest.json"
        carried.write_bytes(self.manifest.read_bytes())
        return carried

    def sign(self, manifest=None, review=REVIEW, build=BUILD):
        return host("sign", "--key", self.key, "--manifest", manifest or self.carry(), "--review", review, "--build-record", build,
                    "--out", self.seal, cwd=self.offline)

    def join(self):
        return host("join", "--source", self.source, "--manifest", self.manifest, "--seal", self.seal, "--out", self.package)

    def whole(self):
        for step in (self.prepare, self.sign, self.join):
            done = step()
            assert done.returncode == 0, done.stdout + done.stderr

    def publishers(self):
        entry = json.loads(self.public.read_text())
        return {entry["key_id"]: entry}


@pytest.fixture
def bench(tmp_path):
    return Bench(tmp_path)


def refused(done):
    """A plain refusal, which exits 1. A command that does not exist exits 2 from the argument parser, and that is no refusal."""
    return done.returncode == 1 and "Traceback" not in done.stderr


# ------------------------------------------------------------------------------------------- what makes this possible

def test_the_seal_is_over_the_manifests_exact_bytes_and_nothing_else(bench):
    """Pretty-printed on purpose: the check must not depend on how the manifest was written."""
    manifest = dict(MANIFEST, files={"server/app.py": hashlib.sha256(b"x").hexdigest()})
    raw = json.dumps(manifest, indent=2).encode()
    key = json.loads(bench.key.read_text())
    signature = Ed25519PrivateKey.from_private_bytes(base64.b64decode(key["private_key"])).sign(raw)
    seal = {"format": 1, "publisher": key["name"], "key_id": key["key_id"], "algorithm": "ed25519", "signature": base64.b64encode(signature).decode()}
    path = bench.build / "by-hand.oappkg"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in (("manifest.json", raw), ("seal.json", json.dumps(seal).encode()), ("files/server/app.py", b"x")):
            (bench.build / "member").write_bytes(data)
            tar.add(bench.build / "member", arcname=name)
    assert P.verify(str(path), bench.publishers())["name"] == "sample-app"


# ------------------------------------------------------------------------------------------------------- the first step

def test_the_first_step_needs_no_key_and_lists_every_file(bench):
    done = bench.prepare()
    assert done.returncode == 0, done.stdout + done.stderr
    m = json.loads(bench.manifest.read_text())
    assert m["files"] == {"server/app.py": hashlib.sha256(b"print('hello')\n").hexdigest(),
                          "browser/index.html": hashlib.sha256(b"<p>hello</p>\n").hexdigest()}


def test_the_manifest_carries_the_source_commit(bench):
    assert bench.prepare().returncode == 0
    assert json.loads(bench.manifest.read_text())["source_commit"] == COMMIT


@pytest.mark.parametrize("commit", ["", "not-a-commit", COMMIT[:39], COMMIT + "\n", COMMIT.upper()])
def test_the_first_step_refuses_what_is_not_a_commit(bench, commit):
    done = bench.prepare(commit)
    assert refused(done) and not bench.manifest.exists()


@pytest.mark.parametrize("change, words", [({"permissions": ["root"]}, "root"), ({"network": "*"}, "network"), ({"name": "Not A Name"}, "name"), ({"files": {}}, "files")],
                         ids=["beyond-permission", "beyond-key", "name", "files-already-listed"])
def test_the_first_step_checks_the_package_as_sealing_does(tmp_path, change, words):
    bench = Bench(tmp_path, **change)
    done = bench.prepare()
    assert refused(done) and words in done.stdout + done.stderr
    assert not bench.manifest.exists()


def test_the_first_step_refuses_a_link_in_the_package(bench):
    os.symlink("/etc/passwd", bench.source / "server" / "link")
    assert refused(bench.prepare())


# ------------------------------------------------------------------------------------------------------ the second step

def test_the_second_step_runs_with_only_the_manifest_present(bench):
    assert bench.prepare().returncode == 0
    carried = bench.carry()
    (bench.source / "server" / "app.py").unlink()
    (bench.source / "browser" / "index.html").unlink()
    assert sorted(p.name for p in bench.offline.iterdir()) == ["key.json", "manifest.json"]
    done = bench.sign(carried)
    assert done.returncode == 0, done.stdout + done.stderr
    assert sorted(p.name for p in bench.offline.iterdir()) == ["key.json", "manifest.json", "seal.json"], "the signing step left something behind"


def test_the_second_step_shows_the_publisher_and_what_the_package_asks(tmp_path):
    bench = Bench(tmp_path, key={"site_wide": True}, runtime={"language": "node"}, outside=[{"address": "api.outside.test:443", "reason": "It answers"}])
    (bench.source / "server" / "app.js").write_bytes(b"console.log('hello')\n")
    assert bench.prepare().returncode == 0
    said = bench.sign().stdout
    for words in ("Test Publisher", "api:entries.read", "api:users.read", "key:site-wide", "runtime:node", "opens:MemoryDenyWriteExecute", "outside:api.outside.test:443"):
        assert words in said, "the signer was not shown " + words


def test_the_second_step_shows_the_publisher_and_what_a_package_asks_beside_its_permissions(tmp_path):
    """The test above without an outside address, which is all that keeps that one waiting."""
    bench = Bench(tmp_path, key={"site_wide": True}, runtime={"language": "node"})
    (bench.source / "server" / "app.js").write_bytes(b"console.log('hello')\n")
    assert bench.prepare().returncode == 0
    said = bench.sign().stdout
    for words in ("Test Publisher", "api:entries.read", "api:users.read", "key:site-wide", "runtime:node", "opens:MemoryDenyWriteExecute"):
        assert words in said, "the signer was not shown " + words


def test_the_second_step_shows_what_the_signer_relies_on(bench):
    assert bench.prepare().returncode == 0
    said = bench.sign().stdout
    assert COMMIT in said and REVIEW in said and BUILD in said


@pytest.mark.parametrize("left_out", ["review", "build"])
def test_the_second_step_will_not_sign_without_the_record(bench, left_out):
    assert bench.prepare().returncode == 0
    done = bench.sign(**{left_out: ""})
    assert refused(done) and not bench.seal.exists()


def test_the_second_step_refuses_a_manifest_with_no_commit(bench):
    assert bench.prepare().returncode == 0
    m = json.loads(bench.manifest.read_text())
    del m["source_commit"]
    plain = bench.offline / "manifest.json"
    plain.write_text(json.dumps(m))
    done = bench.sign(plain)
    assert refused(done) and not bench.seal.exists()


@pytest.mark.parametrize("change", [{"files": {}}, {"permissions": ["root"]}, {"network": "*"}], ids=["no-files", "beyond-permission", "beyond-key"])
def test_the_second_step_is_the_last_line_and_checks_for_itself(bench, change):
    assert bench.prepare().returncode == 0
    m = dict(json.loads(bench.manifest.read_text()), **change)
    forged = bench.offline / "manifest.json"
    forged.write_text(json.dumps(m))
    done = bench.sign(forged)
    assert refused(done) and not bench.seal.exists()


def test_the_second_step_refuses_a_whole_package(bench):
    bench.whole()
    bench.seal.unlink()
    done = bench.sign(bench.package)
    assert refused(done) and not bench.seal.exists()


def test_the_seal_has_the_shape_it_has_today(bench):
    assert bench.prepare().returncode == 0 and bench.sign().returncode == 0
    assert set(json.loads(bench.seal.read_text())) == {"format", "publisher", "key_id", "algorithm", "signature"}


# ---------------------------------------------------------------------------------------- the third step, and the Host

def test_the_steps_make_a_package_the_host_accepts(bench):
    bench.whole()
    assert P.verify(str(bench.package), bench.publishers())["source_commit"] == COMMIT


def test_the_package_holds_the_manifests_exact_bytes(bench):
    bench.whole()
    with tarfile.open(bench.package) as tar:
        assert tar.extractfile("manifest.json").read() == bench.manifest.read_bytes()


def test_joining_twice_gives_the_same_bytes(bench):
    bench.whole()
    first = bench.package.read_bytes()
    bench.package.unlink()
    assert bench.join().returncode == 0
    assert bench.package.read_bytes() == first


def test_a_file_changed_after_the_first_step_is_refused_at_the_join(bench):
    assert bench.prepare().returncode == 0 and bench.sign().returncode == 0
    (bench.source / "server" / "app.py").write_bytes(b"print('changed')\n")
    done = bench.join()
    assert refused(done) and "server/app.py" in done.stdout + done.stderr and not bench.package.exists()


@pytest.mark.parametrize("change", ["added", "removed"])
def test_a_file_added_or_removed_after_the_first_step_is_refused_at_the_join(bench, change):
    assert bench.prepare().returncode == 0 and bench.sign().returncode == 0
    if change == "added":
        (bench.source / "server" / "extra.py").write_bytes(b"print('more')\n")
    else:
        (bench.source / "browser" / "index.html").unlink()
    assert refused(bench.join()) and not bench.package.exists()


def rebuilt(bench, members):
    out = bench.build / "tampered.oappkg"
    with tarfile.open(bench.package) as src, tarfile.open(out, "w:gz") as tar:
        for member in src:
            data = members.get(member.name, src.extractfile(member).read())
            (bench.build / "member").write_bytes(data)
            tar.add(bench.build / "member", arcname=member.name)
    return out


def test_a_file_changed_after_the_join_breaks_the_seal(bench):
    bench.whole()
    with pytest.raises(Refused):
        P.verify(str(rebuilt(bench, {"files/server/app.py": b"print('changed')\n"})), bench.publishers())


def test_a_manifest_changed_after_signing_gets_no_package_past_the_host(bench):
    assert bench.prepare().returncode == 0 and bench.sign().returncode == 0
    m = json.loads(bench.manifest.read_text())
    bench.manifest.write_text(json.dumps(dict(m, permissions=m["permissions"] + ["api:mail.write"])))
    done = bench.join()
    if done.returncode == 0:
        with pytest.raises(Refused):
            P.verify(str(bench.package), bench.publishers())


def test_the_platform_shows_the_commit_a_package_came_from(client, world):
    pkg = uploaded(client, world, "traced-app", extra={"source_commit": COMMIT})
    assert pkg["source_commit"] == COMMIT


def test_a_package_sealed_in_one_step_still_passes(tmp_path):
    bench = Bench(tmp_path)
    out = bench.build / "one-step.oappkg"
    done = host("seal", "--key", bench.key, "--source", bench.source, "--out", out)
    assert done.returncode == 0, done.stdout + done.stderr
    assert P.verify(str(out), bench.publishers())["name"] == "sample-app"
