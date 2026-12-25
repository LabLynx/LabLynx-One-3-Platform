# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""`oap files-copy-to-s3` (D.5778): disk blobs are copied to S3, read back and hashed before their row says s3; a
blob whose disk bytes changed or are missing stays on disk and is listed; a second run copies nothing new; a dry run
writes nothing; one audit row per run. A fake S3 on this machine stands in for the bucket."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from oap.files import copys3, s3 as s3mod, store as store_mod  # noqa: E402
from test_s3_instance_role import FakeS3  # noqa: E402


@pytest.fixture
def fake():
    f = FakeS3()
    yield f
    f.close()


def _blob(pool, disk, data):
    sha, size = disk.put_bytes(data)
    with pool.tx() as tx:
        store_mod.register(tx, disk, sha, size)
    return sha


def _backend(pool, sha):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT backend FROM oap.file_blobs WHERE sha256 = :s", s=sha)


def test_copy_checks_every_blob_and_moves_only_good_ones(cfg, pool, fake, tmp_path):
    disk = store_mod.DiskStore(str(tmp_path / "files"))
    target = s3mod.S3Store(fake.endpoint, "bkt", "us-east-2", access_key="AK", secret_key="SK", prefix="t/",
                           spool_dir=str(tmp_path))
    tag = os.urandom(8)
    good = [_blob(pool, disk, b"good %d " % i + tag) for i in range(3)]
    changed = _blob(pool, disk, b"to be changed " + tag)
    with open(os.path.join(disk.root, store_mod.location(changed)), "wb") as fh:
        fh.write(b"changed on disk")
    missing = _blob(pool, disk, b"to go missing " + tag)
    os.remove(os.path.join(disk.root, store_mod.location(missing)))
    only = good + [changed, missing]

    dry = copys3.copy(pool, cfg, dry_run=True, disk=disk, target=target, only=only)
    assert dry["copied"] == 3 and dry["problems"] == 2 and not fake.objects
    assert all(_backend(pool, s) == "disk" for s in only)

    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT max(id) FROM oap.audit_events")
    out = copys3.copy(pool, cfg, disk=disk, target=target, only=only)
    assert out["copied"] == 3 and out["already_in_s3"] == 0 and out["problems"] == 2
    reasons = {p["sha256"]: p["reason"] for p in out["first_problems"]}
    assert reasons[changed.hex()].startswith("the disk bytes") and reasons[missing.hex()] == "missing on disk"
    for s in good:
        assert _backend(pool, s) == "s3" and target.rehash(s) == s
        assert os.path.exists(os.path.join(disk.root, store_mod.location(s)))      # nothing removed from disk
    assert _backend(pool, changed) == "disk" and _backend(pool, missing) == "disk"
    with pool.tx(readonly=True) as tx:
        a = tx.all("SELECT * FROM oap.audit_events WHERE id > :b AND category = 'upload.copy_to_s3'", b=before)
    assert len(a) == 1 and a[0]["actor_kind"] == "system" and a[0]["detail"]["copied"] == 3

    again = copys3.copy(pool, cfg, disk=disk, target=target, only=only)
    assert again["blobs_on_disk"] == 2 and again["copied"] == 0 and again["problems"] == 2


def test_s3_that_gives_back_other_bytes_is_refused(cfg, pool, fake, tmp_path):
    disk = store_mod.DiskStore(str(tmp_path / "files"))
    target = s3mod.S3Store(fake.endpoint, "bkt", "us-east-2", access_key="AK", secret_key="SK", prefix="t/",
                           spool_dir=str(tmp_path))
    sha = _blob(pool, disk, b"bytes S3 will spoil " + os.urandom(8))
    real_put = target.put

    def spoiling_put(chunks, max_size=None):
        got = real_put(chunks, max_size)
        for k in list(fake.objects):
            fake.objects[k] = b"spoiled"
        return got
    target.put = spoiling_put
    out = copys3.copy(pool, cfg, disk=disk, target=target, only=[sha])
    assert out["copied"] == 0 and out["problems"] == 1
    assert out["first_problems"][0]["reason"] == "S3 did not give back the same bytes"
    assert _backend(pool, sha) == "disk"
