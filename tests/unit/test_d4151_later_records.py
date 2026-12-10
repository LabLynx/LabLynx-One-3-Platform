# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A later sealed record handed in through the route reaches the Host's check (work list D.4151; #103 R115 (3);
#111 R67 (1) (c), R73 (3), (4)).

R67 (1) (c): a later record arrives by the one approved route; "The Host checks each record's seal, approval and matching
fingerprint before using it, and reports the checked list to LabLynx OAP". R115 (3): that route "accepts only a record
whose seal, approval and matching fingerprint the Host has checked". Before this, the hand-in took only the record's
bytes, so no seal reached the Host and nothing on the Host checked a later record at all. Proved here, end to end, with
the real API and the Host's own code (oap_host/sealed_list.py), using a test publisher's key made for the test, never a
real seal:

  * the hand-in takes the record's exact bytes AND its seal's exact bytes; one without its seal is refused and kept
    nowhere;
  * once a different site administrator approves it, the Host reads it, checks its seal (a publisher that may seal
    records), its approval and that its bytes are the approved fingerprint, keeps the two files in its records folder's
    'later' folder (not active, R73 (3)), and reports 'checked'; LabLynx OAP then counts it approved;
  * when that record becomes the active one (R73 (4)), the Host's checked list naming it is taken;
  * a record whose seal doesn't hold is reported 'refused' with the reason, kept nowhere, and a checked list naming it
    is refused;
  * a record nobody approved yet is not checked, and a record the Host has reported on is not reported again.

Runs against this file's own scratch database and a scratch folder; touches no live system."""
import base64
import io
import json
import os
import shutil
import sys
import urllib.error

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap.audit import writer as audit  # noqa: E402
from oap.packages import sealed_records as SRec  # noqa: E402
from oap_host import package as pkg  # noqa: E402
from oap_host import sealed_list as SL  # noqa: E402

from test_d4118_host_sealed_list import _canon, _key, _records, _seal  # noqa: E402
from test_sealed_records import BASE, host, sys2  # noqa: E402,F401  (fixtures)
from test_write_lock import _as, _session  # noqa: E402


class _Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()
        return False


class _ApiHost:
    """The Host's own SealedList, calling the real API with the Host's key, as host.py's call() does."""

    def __init__(self, client, key, root, publishers):
        self.client, self.key, self.root, self._pub = client, key, root, publishers
        self.conf, self.state, self.sent = {"records_dir": "records"}, {}, []

    def path(self, rel):
        return os.path.join(self.root, rel)

    def publishers(self):
        return self._pub

    def call(self, method, route, body=None):
        self.sent.append((method, route, body))
        r = self.client.request(method, "/api/v2" + route, json=body, headers=self.key)
        if r.status_code >= 400:
            raise urllib.error.HTTPError(route, r.status_code, r.text, {}, io.BytesIO(r.content))
        return _Answer(r.content)


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


@pytest.fixture
def setup(client, pool, host, tmp_path):
    """The first pair in the Host's records folder, approved as the setup record approves it; a later stack record
    (3.0.4) whose active pair names the same OAP record, sealed by the same records publisher."""
    sk, entry = _key()
    oap_raw, stack_raw = _records()
    later_raw = _records(core_version="3.0.4")[1]
    folder = tmp_path / "records"
    folder.mkdir()
    for kind, raw in (("oap", oap_raw), ("stack", stack_raw)):
        (folder / (kind + ".json")).write_bytes(raw)
        (folder / (kind + ".seal.json")).write_bytes(_seal(sk, entry, raw))
    with pool.tx() as tx:
        audit.write(tx, audit.Actor(kind="system"), SRec.FIRST_RECORDS_AUDIT, target="setup_record",
                    detail={"oap_fingerprint": pkg.fingerprint(oap_raw), "stack_fingerprint": pkg.fingerprint(stack_raw),
                            "approved_by": "checker", "approved_at": "2026-12-10T00:00:00Z"})
    h = _ApiHost(client, host, str(tmp_path), {entry["key_id"]: entry})
    return {"sk": sk, "entry": entry, "folder": folder, "later": later_raw, "host": h, "sealed": SL.SealedList(h)}


def _hand_in_and_approve(client, pool, cfg, world, raw, seal_raw, approve=True):
    a = _session(client, pool, cfg, world, "sys", "C")
    b = _session(client, pool, cfg, world, "sys2", "C")
    r = _as(client, a, "POST", BASE, {"kind": "stack", "record": _b64(raw), "seal": _b64(seal_raw)})
    assert r.status_code == 201, r.text
    rid, fp = r.json()["id"], r.json()["fingerprint"]
    if approve:
        r = _as(client, b, "POST", "%s/%d/approval" % (BASE, rid), {"fingerprint": fp})
        assert r.status_code == 200, r.text
    return rid, fp


def _row(client, host, rid):
    return next(x for x in client.get(BASE, headers=host).json() if x["id"] == rid)


def _approved(pool, fp):
    with pool.tx(readonly=True) as tx:
        return fp in SRec.approved_fingerprints(tx, "stack")


def test_a_hand_in_without_its_seal_is_refused_and_kept_nowhere(client, pool, cfg, world, sys2):
    a = _session(client, pool, cfg, world, "sys", "C")
    raw = _canon({"kind": SL.RECORD_KINDS["stack"], "name": "lablynx-one-stack", "version": "9.9.9"})
    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT count(*) FROM oap.sealed_records")
    r = _as(client, a, "POST", BASE, {"kind": "stack", "record": _b64(raw)})
    assert r.status_code == 400 and "seal" in r.text, r.text
    for bad in ("not base64!", _b64(b"not json"), _b64(b"[1]")):
        r = _as(client, a, "POST", BASE, {"kind": "stack", "record": _b64(raw), "seal": bad})
        assert r.status_code == 400 and "seal" in r.text, r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.sealed_records") == before


def test_the_route_keeps_and_answers_the_seals_exact_bytes(client, pool, cfg, world, sys2, host, setup):
    raw = _records(core_version="3.0.14")[1]
    seal_raw = _seal(setup["sk"], setup["entry"], raw)
    rid, fp = _hand_in_and_approve(client, pool, cfg, world, raw, seal_raw, approve=False)
    got = _row(client, host, rid)
    assert base64.b64decode(got["record"]) == raw and base64.b64decode(got["seal"]) == seal_raw
    assert fp == pkg.fingerprint(raw)


def test_the_host_checks_keeps_and_reports_a_later_record_and_its_list_is_then_taken(client, pool, cfg, world, sys2,
                                                                                     host, setup):
    seal_raw = _seal(setup["sk"], setup["entry"], setup["later"])
    rid, fp = _hand_in_and_approve(client, pool, cfg, world, setup["later"], seal_raw)
    assert not _approved(pool, fp)
    done = setup["sealed"].check_later()
    assert done == [{"id": rid, "fingerprint": fp, "result": "checked"}]
    row = _row(client, host, rid)
    assert row["state"] == "accepted" and row["host_result"] == "checked"
    assert _approved(pool, fp)
    kept = setup["folder"] / "later" / fp
    assert (kept / "stack.json").read_bytes() == setup["later"] and (kept / "stack.seal.json").read_bytes() == seal_raw
    # not active yet (#111 R73 (3)): the checked list is still the first pair's
    assert setup["sealed"].report()["records"]["stack"] != fp
    # once the update makes it the active one (R73 (4)), the Host's checked list names it, and LabLynx OAP takes it
    shutil.copyfile(kept / "stack.json", setup["folder"] / "stack.json")
    shutil.copyfile(kept / "stack.seal.json", setup["folder"] / "stack.seal.json")
    sent = setup["sealed"].report()
    assert sent is not None and sent["records"]["stack"] == fp
    assert setup["sealed"].status()["result"] == "reported", setup["sealed"].status()
    with pool.tx(readonly=True) as tx:
        assert SRec.listed(tx, "lablynx-core", "3.0.4") is not None
    # reported once: the next pass sends nothing about it
    n = len(setup["host"].sent)
    assert setup["sealed"].check_later() == []
    assert [s for s in setup["host"].sent[n:] if s[0] == "POST"] == []


def test_a_record_whose_seal_does_not_hold_is_refused_with_its_reason(client, pool, cfg, world, sys2, host, setup):
    other_sk, other_entry = _key()                     # a publisher the Host doesn't know
    raw = _records(core_version="3.0.5")[1]
    rid, fp = _hand_in_and_approve(client, pool, cfg, world, raw, _seal(other_sk, other_entry, raw))
    tampered = _records(core_version="3.0.6")[1]
    good_seal_for_other_bytes = _seal(setup["sk"], setup["entry"], _records(core_version="3.0.7")[1])
    rid2, fp2 = _hand_in_and_approve(client, pool, cfg, world, tampered, good_seal_for_other_bytes)
    done = {d["id"]: d for d in setup["sealed"].check_later()}
    assert done[rid]["result"] == "refused" and done[rid2]["result"] == "refused"
    assert "unknown publisher" in _row(client, host, rid)["host_reason"]
    assert "seal does not match" in _row(client, host, rid2)["host_reason"]
    for f in (fp, fp2):
        assert not _approved(pool, f) and not (setup["folder"] / "later" / f).exists()
    # a checked list naming a refused record is refused
    oap_fp = pkg.fingerprint((setup["folder"] / "oap.json").read_bytes())
    body = {"records": {"oap": oap_fp, "stack": fp},
            "list": [{"app": "lablynx-oap", "version": "1.0.0", "manifest_fingerprint": None, "permissions": []}]}
    assert client.put(BASE + "/checked-list", headers=host, json=body).status_code == 409


def test_a_publisher_that_may_seal_only_packages_cannot_seal_a_later_record(client, pool, cfg, world, sys2, host, setup):
    raw = _records(core_version="3.0.8")[1]
    rid, fp = _hand_in_and_approve(client, pool, cfg, world, raw, _seal(setup["sk"], setup["entry"], raw))
    setup["host"]._pub = {k: {x: y for x, y in v.items() if x != "records"} for k, v in setup["host"]._pub.items()}
    setup["sealed"].check_later()
    row = _row(client, host, rid)
    assert row["state"] == "refused" and "may not seal records" in row["host_reason"]


def test_a_record_nobody_approved_is_not_checked(client, pool, cfg, world, sys2, host, setup):
    raw = _records(core_version="3.0.9")[1]
    rid, fp = _hand_in_and_approve(client, pool, cfg, world, raw, _seal(setup["sk"], setup["entry"], raw), approve=False)
    assert all(d["id"] != rid for d in setup["sealed"].check_later())
    assert _row(client, host, rid)["state"] == "handed_in"
    assert not (setup["folder"] / "later" / fp).exists()


def test_bytes_that_are_not_the_approved_fingerprint_are_refused():
    """The Host's own comparison, apart from the API (which never answers other bytes for a fingerprint)."""
    sk, entry = _key()
    raw = _records(core_version="3.1.0")[1]
    row = {"id": 1, "kind": "stack", "state": "approved", "approved_by": 2, "fingerprint": "0" * 64,
           "record": _b64(raw), "seal": _b64(_seal(sk, entry, raw))}
    with pytest.raises(SL.Refused) as e:
        SL.check_handed_in(row, {entry["key_id"]: entry})
    assert "fingerprint" in e.value.reason
