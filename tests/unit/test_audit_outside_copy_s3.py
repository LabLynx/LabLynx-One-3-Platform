# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The outside copy's S3 side (#103 R86, R87, R89) spoken to a local S3-compatible stand-in with Object Lock.

The stand-in is moto's server on 127.0.0.1 (tests/s3_local.py); OAP_TEST_MOTO names it, and without it these tests are
skipped. No cloud account is ever used. moto keeps S3's object rules (versions, deletion marks, Object Lock retention,
If-None-Match) but not per-key permissions, so the setup test is shown here to FAIL on storage whose keys can do
everything, which is what it must do; the key rules themselves are proved on the in-process stand-in."""
import datetime as dt
import hashlib
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from s3_local import LocalS3  # noqa: E402
from oap import db, settings as settings_mod  # noqa: E402
from oap.audit import compare, copier, copycheck, outside as O, verify as V  # noqa: E402
from oap.db import scratch  # noqa: E402

MOTO = os.environ.get("OAP_TEST_MOTO")
IDENTITY = "s3test0000000001"


@pytest.fixture(scope="module")
def s3():
    if not MOTO:
        pytest.skip("OAP_TEST_MOTO does not name the S3 stand-in")
    with LocalS3(MOTO) as s:
        yield s


def _link(s3, bucket, base="%s/" % IDENTITY):
    return O._Link(s3.endpoint, bucket, "us-east-1", base, s3.access_key, s3.secret_key, _plain_http_for_tests=True)


@pytest.fixture
def place(s3, request):
    bucket = "audit-copy-%d" % (abs(hash(request.node.name)) % 10 ** 8)
    st, _h, _d = _link(s3, bucket, "").request("PUT", headers={"x-amz-bucket-object-lock-enabled": "true"})
    assert st == 200
    return O.Place(identity=IDENTITY, adder=O.AddOnly(_link(s3, bucket)), verifier=O.Verifier(_link(s3, bucket)),
                   where="local/%s" % bucket, add_probe=O.Probe(_link(s3, bucket)), verify_probe=O.Probe(_link(s3, bucket)))


ROW = {"id": 3, "upto_id": 40, "upto_hash": bytes(range(32)), "verified_ok": True, "tsa_token": None}


def test_add_once_lock_ten_years_list_and_read_back(place):
    data = O.copy_bytes(IDENTITY, ROW)
    name = O.checkpoint_name(3, data)
    assert place.adder.add(name, data) == "added"
    assert place.adder.add(name, data) == "exists"                      # a used name is refused by the storage
    listing = place.verifier.listing()
    assert list(listing) == [name] and listing[name].versions == 1 and not listing[name].delete_marker
    assert place.verifier.read(name) == data
    lock = place.verifier.lock(name)
    assert lock.mode == "COMPLIANCE" and lock.holds(listing[name].received_at)
    assert lock.until > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3650 - 1)


def test_a_second_version_and_a_deletion_mark_show_in_the_list(place, s3):
    data = O.copy_bytes(IDENTITY, ROW)
    name = O.checkpoint_name(3, data)
    place.adder.add(name, data)
    raw = place.add_probe
    assert raw.overwrite(name, b"{}") is False          # moto, like storage set up wrongly, lets an overwrite through
    e = place.verifier.listing()[name]
    assert e.versions == 2
    assert raw.delete(name) is False                    # a plain DELETE on versioned storage leaves a deletion mark
    assert place.verifier.listing()[name].delete_marker is True


def test_a_long_list_is_read_page_by_page(place, monkeypatch):
    names = []
    for i in range(1, 8):
        data = O.copy_bytes(IDENTITY, dict(ROW, id=i))
        names.append(O.checkpoint_name(i, data))
        place.adder.add(names[-1], data)
    link = place.verifier._link
    real = link.request

    def paged(method, name=None, query=None, **kw):
        if query and "versions" in query:
            query = dict(query, **{"max-keys": "2"})
        return real(method, name, query=query, **kw)
    monkeypatch.setattr(link, "request", paged)
    assert sorted(place.verifier.listing()) == sorted(names)


def test_an_unreadable_list_is_never_a_full_one(place, monkeypatch):
    link = place.verifier._link
    monkeypatch.setattr(link, "request", lambda *a, **k: (200, {}, b"<ListVersionsResult><IsTruncated>true</IsTruncated>"
                                                                   b"</ListVersionsResult>"))
    with pytest.raises(O.Unreachable):
        place.verifier.listing()
    monkeypatch.setattr(link, "request", lambda *a, **k: (403, {}, b""))
    with pytest.raises(O.Unreachable):
        place.verifier.listing()


def test_the_setup_test_fails_on_storage_whose_keys_can_do_everything(place):
    res = copycheck.run(place)
    assert res["passed"] is False
    assert res["checks"]["add_only_key_adds"] == "pass" and res["checks"]["locked_ten_years"] == "pass"
    assert res["checks"]["add_only_key_cannot_list"] == "fail" and res["checks"]["verification_key_cannot_add"] == "fail"


def test_copy_and_compare_over_s3(place, base_params, tmp_path):
    with scratch.scratch(base_params, suffix="ocs3_%d" % os.getpid()) as name:
        cfg = settings_mod.Settings(database_url="postgresql:///%s" % name, api_key_pepper_file=str(tmp_path / "p"),
                                    files_root=str(tmp_path / "f"), base_url="http://testserver", pool_size=2, rate_burst=0)
        pool = db.Pool(cfg.db_params(), size=2)
        try:
            with pool.tx() as tx:
                for i in range(3):
                    tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))", p=db.jsonb({
                        "actor_kind": "system", "category": "test.event", "target": "t", "new_value": str(i)}))
            with pool.tx(readonly=True) as tx:
                res = V.verify(tx)
            with pool.tx() as tx:
                V.checkpoint(tx, res)
            assert compare.whole(pool, place)["result"] == "INCOMPLETE"
            out = copier.copy_pending(pool, place)
            assert out["worked"] and out["copied"] == 1
            ans = compare.whole(pool, place)
            assert ans["result"] == "PASS", ans["reason"]
            cp = next(iter(place.verifier.listing()))
            assert hashlib.sha256(place.verifier.read(cp)).hexdigest() == O.parse_name(cp)[2]
            place.add_probe.overwrite(cp, b"{}")                         # storage that allows a second version
            assert compare.whole(pool, place)["result"] == "FAIL"
        finally:
            pool.close()
