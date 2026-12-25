# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Copy the file store from disk to S3 (D.5778): `oap files-copy-to-s3 [--dry-run]`.

Every blob oap.file_blobs lists with backend 'disk' is read from the disk store (cfg.files_root), written to the S3
store (the OAP_S3_* settings; OAP_FILES_BACKEND may still be disk while this runs), read back from S3 and hashed,
and only when that hash equals the blob's name is its row changed to backend 's3'. A blob whose disk bytes no longer
hash to its name, or that is missing on disk, is left as it is and listed; nothing is deleted from disk, so going
back is setting OAP_FILES_BACKEND=disk again. Running it again copies only what is still on disk (rows with backend
'disk'), so it is safe to run before the switch and once more after it for anything uploaded in between.

One audit row (upload.copy_to_s3, actor system) records the run: counts, bytes, and the first problems.
"""
import hashlib

from ..audit import writer as audit
from . import s3
from . import store as fstore

SYSTEM = audit.Actor(kind="system")
MAX_LISTED = 50


def _disk_hash(disk, sha):
    h = hashlib.sha256()
    size = 0
    with disk.open(sha) as fh:
        for chunk in iter(lambda: fh.read(fstore.CHUNK), b""):
            h.update(chunk)
            size += len(chunk)
    return h.digest(), size


def copy(pool, cfg, dry_run=False, disk=None, target=None, only=None):
    """only: a list of blob hashes to limit the run to (tests); None copies every disk blob."""
    disk = disk or fstore.DiskStore(cfg.files_root)
    target = target or s3.from_settings(cfg)
    with pool.tx(readonly=True) as tx:
        rows = [(bytes(r["sha256"]), int(r["size"] or 0)) for r in
                tx.all("SELECT sha256, size FROM oap.file_blobs WHERE backend = 'disk' ORDER BY sha256")]
    if only is not None:
        wanted = set(only)
        rows = [r for r in rows if r[0] in wanted]
    copied = already = 0
    nbytes = 0
    problems = []
    for sha, _size in rows:
        try:
            got, size = _disk_hash(disk, sha)
        except FileNotFoundError:
            problems.append({"sha256": sha.hex(), "reason": "missing on disk"})
            continue
        if got != sha:
            problems.append({"sha256": sha.hex(), "reason": "the disk bytes no longer hash to the blob's name"})
            continue
        if dry_run:
            copied += 1
            nbytes += size
            continue
        if target.exists(sha) and target.rehash(sha) == sha:
            already += 1
        else:
            with disk.open(sha) as fh:
                put_sha, _ = target.put(fstore.iter_file(fh, close=False))
            if put_sha != sha or target.rehash(sha) != sha:
                problems.append({"sha256": sha.hex(), "reason": "S3 did not give back the same bytes"})
                continue
            copied += 1
            nbytes += size
        with pool.tx() as tx:
            tx.run("UPDATE oap.file_blobs SET backend = 's3' WHERE sha256 = :s AND backend = 'disk'", s=sha)
    result = {"blobs_on_disk": len(rows), "copied": copied, "already_in_s3": already, "bytes_copied": nbytes,
              "problems": len(problems), "first_problems": problems[:MAX_LISTED], "dry_run": bool(dry_run)}
    if not dry_run:
        with pool.tx() as tx:
            audit.write(tx, SYSTEM, "upload.copy_to_s3", target="file_store",
                        detail={k: v for k, v in result.items() if k != "dry_run"})
    return result
