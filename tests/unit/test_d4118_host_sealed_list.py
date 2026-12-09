# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Host's side of the checked list of the two sealed records (work list D.4118; #111 R4, R67 (1) (c), R73 (4)).

The Host checks the installation's two sealed records in its records folder (oap_host/sealed_list.py) and reports the
exact list of the active state to LabLynx OAP. Proved here with a test publisher's key made for the test, never a
real seal:

  * two good records give the list: LabLynx OAP by version, Core and Entries by name, version, manifest fingerprint and
    the permissions 3's stack record allows each;
  * a record changed after sealing, a seal by an unknown publisher or by one that may seal only packages, a format 1
    seal, a record of the wrong kind, a stack record whose active pair names another OAP record or whose state names
    another OAP version, a package that isn't the one the state names, and a missing file each list nothing;
  * the Host reports once and again only when the list changes, and keeps the reason of a refusal in its status;
  * LabLynx OAP takes the Host's own report as it is, once both records are approved there.

Runs against this file's own scratch database for the last part; touches no live system."""
import base64
import hashlib
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap.audit import writer as audit  # noqa: E402
from oap.packages import sealed_records as SRec  # noqa: E402
from oap_host import package as pkg  # noqa: E402
from oap_host import sealed_list as SL  # noqa: E402
from oap_host.package import Refused  # noqa: E402

from test_packages_api import host_key  # noqa: E402,F401  (a fixture)

CORE_PERMS = ["api:entries.read", "api:entries.write"]


def _key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    sk = Ed25519PrivateKey.generate()
    raw = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    entry = {"name": "Test records publisher", "key_id": hashlib.sha256(raw).hexdigest()[:16],
             "public_key": base64.b64encode(raw).decode(), "records": True}
    return sk, entry


def _seal(sk, entry, raw):
    rec = json.loads(raw)
    sig = sk.sign(pkg.statement(rec["name"], rec["version"], pkg.fingerprint(raw)))
    return json.dumps(pkg.seal_body(entry["name"], entry["key_id"], base64.b64encode(sig).decode())).encode()


def _canon(obj):
    return json.dumps(obj, indent=1, sort_keys=True).encode() + b"\n"


def _records(oap_version="1.0.0", core_version="3.0.3", tweak=None):
    oap = {"format": 1, "kind": SL.RECORD_KINDS["oap"], "name": "lablynx-oap", "version": oap_version, "images": {}}
    oap_raw = _canon(oap)
    oap_fp = pkg.fingerprint(oap_raw)
    stack = {"format": 1, "kind": SL.RECORD_KINDS["stack"], "name": "lablynx-one-stack", "version": core_version,
             "packages": {"core": {"name": "lablynx-core", "version": core_version, "manifest_fingerprint": "c" * 64,
                                   "permissions": CORE_PERMS},
                          "entries": {"name": "lablynx-entries", "version": "3.0.3", "manifest_fingerprint": "d" * 64,
                                       "permissions": ["api:entries.read"]}},
             "oap": [{"version": oap_version, "release_record_fingerprint": oap_fp}],
             "allowed_states": [{"order": 1, "state": "complete",
                                 "versions": {"core": core_version, "entries": "3.0.3", "host": "1.0.0", "oap": oap_version},
                                 "packages": {"core": "c" * 64, "entries": "d" * 64},
                                 "active_records": {"oap": oap_fp, "stack": "this record"}}]}
    if tweak:
        tweak(oap, stack)
        oap_raw = _canon(oap)
    return oap_raw, _canon(stack)


@pytest.fixture
def folder(tmp_path):
    sk, entry = _key()
    oap_raw, stack_raw = _records()

    def write(oap_raw=oap_raw, stack_raw=stack_raw, sealer=(sk, entry)):
        for kind, raw in (("oap", oap_raw), ("stack", stack_raw)):
            (tmp_path / (kind + ".json")).write_bytes(raw)
            (tmp_path / (kind + ".seal.json")).write_bytes(_seal(sealer[0], sealer[1], raw))
    write()
    return {"path": str(tmp_path), "publishers": {entry["key_id"]: entry}, "write": write, "sk": sk, "entry": entry,
            "oap": oap_raw, "stack": stack_raw}


def test_two_good_records_give_the_exact_list_of_the_active_state(folder):
    got = SL.from_folder(folder["path"], folder["publishers"])
    assert got["records"] == {"oap": pkg.fingerprint(folder["oap"]), "stack": pkg.fingerprint(folder["stack"])}
    assert got["list"] == [
        {"app": "lablynx-core", "version": "3.0.3", "manifest_fingerprint": "c" * 64, "permissions": CORE_PERMS},
        {"app": "lablynx-entries", "version": "3.0.3", "manifest_fingerprint": "d" * 64, "permissions": ["api:entries.read"]},
        {"app": "lablynx-oap", "version": "1.0.0", "manifest_fingerprint": None, "permissions": []}]


def _stack_with(change):
    oap_raw, stack_raw = _records()
    stack = json.loads(stack_raw)
    change(stack, pkg.fingerprint(oap_raw))
    return oap_raw, _canon(stack)


BAD = {
    "the stack record changed after sealing": "seal does not match",
    "an unknown publisher": "unknown publisher",
    "a publisher that may seal only packages": "may not seal records",
    "a format 1 seal": "format 2",
    "a record of the wrong kind": "another kind of record",
    "an active pair naming another OAP record": "exactly one complete state",
    "two complete states with the same pair": "exactly one complete state",
    "a state naming another OAP version": "names LabLynx OAP",
    "a package the state doesn't name": "isn't the one its active state names",
    "a stack record not tested with this OAP record": "wasn't tested with this OAP record",
    "a missing seal": "missing from the records folder",
    "a package the record holds that the state leaves out": "exactly the packages the record holds",
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_anything_wrong_lists_nothing(folder, case):
    p, write = folder["path"], folder["write"]
    if case == "the stack record changed after sealing":
        write()
        with open(os.path.join(p, "stack.json"), "ab") as fh:
            fh.write(b" ")
    elif case == "an unknown publisher":
        sk, entry = _key()
        write(sealer=(sk, entry))
    elif case == "a publisher that may seal only packages":
        folder["publishers"][folder["entry"]["key_id"]] = {k: v for k, v in folder["entry"].items() if k != "records"}
    elif case == "a format 1 seal":
        seal = json.loads(open(os.path.join(p, "oap.seal.json")).read())
        seal["format"] = 1
        open(os.path.join(p, "oap.seal.json"), "w").write(json.dumps(seal))
    elif case == "a record of the wrong kind":
        os.replace(os.path.join(p, "oap.json"), os.path.join(p, "x"))
        os.replace(os.path.join(p, "stack.json"), os.path.join(p, "oap.json"))
        os.replace(os.path.join(p, "x"), os.path.join(p, "stack.json"))
        os.replace(os.path.join(p, "oap.seal.json"), os.path.join(p, "x"))
        os.replace(os.path.join(p, "stack.seal.json"), os.path.join(p, "oap.seal.json"))
        os.replace(os.path.join(p, "x"), os.path.join(p, "stack.seal.json"))
    elif case == "an active pair naming another OAP record":
        write(*_stack_with(lambda s, fp: s["allowed_states"][0]["active_records"].update(oap="e" * 64)))
    elif case == "two complete states with the same pair":
        write(*_stack_with(lambda s, fp: s["allowed_states"].append(dict(s["allowed_states"][0], order=2))))
    elif case == "a state naming another OAP version":
        write(*_stack_with(lambda s, fp: s["allowed_states"][0]["versions"].update(oap="1.0.1")))
    elif case == "a package the state doesn't name":
        write(*_stack_with(lambda s, fp: s["packages"]["core"].update(manifest_fingerprint="f" * 64)))
    elif case == "a stack record not tested with this OAP record":
        write(*_stack_with(lambda s, fp: s.update(oap=[{"version": "1.0.0", "release_record_fingerprint": "e" * 64}])))
    elif case == "a package the record holds that the state leaves out":
        write(*_stack_with(lambda s, fp: s["allowed_states"][0]["packages"].pop("entries")))
    elif case == "a missing seal":
        os.remove(os.path.join(p, "stack.seal.json"))
    with pytest.raises(Refused) as e:
        SL.from_folder(p, folder["publishers"])
    assert BAD[case] in e.value.reason, (case, e.value.reason)


class _Answer:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return b"{}"


class _FakeHost:
    def __init__(self, root, publishers):
        self.root, self.conf, self.state, self._pub, self.sent = root, {"records_dir": "records"}, {}, publishers, []

    def path(self, rel):
        return os.path.join(self.root, rel)

    def publishers(self):
        return self._pub

    def call(self, method, route, body=None):
        self.sent.append((method, route, body))
        return _Answer()


def test_the_host_reports_once_and_again_only_when_the_list_changes(folder):
    h = _FakeHost(os.path.dirname(folder["path"]), folder["publishers"])
    h.conf["records_dir"] = os.path.basename(folder["path"])
    s = SL.SealedList(h)
    assert s.report() is not None and len(h.sent) == 1
    assert h.sent[0][:2] == ("PUT", "/oap/sealed-records/checked-list")
    assert s.report() is None and len(h.sent) == 1                      # nothing changed: nothing sent
    assert s.status()["result"] == "reported"
    with open(os.path.join(folder["path"], "stack.json"), "ab") as fh:  # the record changes: refused, nothing sent
        fh.write(b" ")
    assert s.report() is None and len(h.sent) == 1
    assert s.status()["result"] == "refused" and "seal does not match" in s.status()["reason"]


def test_with_no_records_folder_the_host_reports_nothing(tmp_path):
    h = _FakeHost(str(tmp_path), {})
    assert SL.SealedList(h).report() is None and h.sent == []


def test_lablynx_oap_takes_the_hosts_own_report(client, pool, host_key, folder):
    body = SL.from_folder(folder["path"], folder["publishers"])
    r = client.put("/api/v2/oap/sealed-records/checked-list", headers={"Authorization": host_key}, json=body)
    assert r.status_code == 409, r.text                                  # not approved here yet
    with pool.tx() as tx:
        audit.write(tx, audit.Actor(kind="system"), SRec.FIRST_RECORDS_AUDIT, target="setup_record",
                    detail={"oap_fingerprint": body["records"]["oap"], "stack_fingerprint": body["records"]["stack"],
                            "approved_by": "checker", "approved_at": "2026-12-08T00:00:00Z"})
    r = client.put("/api/v2/oap/sealed-records/checked-list", headers={"Authorization": host_key}, json=body)
    assert r.status_code == 200 and r.json() == body, r.text
