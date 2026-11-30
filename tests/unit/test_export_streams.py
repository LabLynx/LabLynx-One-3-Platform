# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: record-kind - the stored kind code a record carries, as render.py reads it (Charter 7.3)
"""Security code review of the 0.3.0 test copy (run 36039987), F-003's remainder: a ZIP, ZIP-A or .eln export is
written to a temporary file and its attachments are copied in pieces, so the memory an export takes stays flat
however large its attachments are. Measured with tracemalloc on a synthetic export of 36 MB of attachments; the
code before this change read each attachment whole and built the archive in memory, so it peaked above 36 MB."""
import hashlib
import os
import sys
import tracemalloc
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap.exports import eln, render  # noqa: E402

MB = 1024 * 1024
SIZE = 12 * MB                         # three attachments of 12 MB: 36 MB in all
LIMIT = 8 * MB                         # what an export may hold in memory at its peak: well under one attachment


class _Store:
    """A file store holding the synthetic attachments on disk, read the way the disk store reads them."""

    def __init__(self, folder, blobs):
        self.root = str(folder)
        self.paths = {}
        for i, size in enumerate(blobs):
            path = os.path.join(self.root, "blob-%d" % i)
            h = hashlib.sha256()
            with open(path, "wb") as fh:
                left = size
                while left:
                    piece = os.urandom(min(MB, left))        # incompressible, so the archive is as large as its files
                    h.update(piece)
                    fh.write(piece)
                    left -= len(piece)
            self.paths[h.digest()] = path

    def open(self, sha):
        return open(self.paths[sha], "rb")


class _Tx:
    def __init__(self, files):
        self.files = files

    def all(self, _sql, **params):
        return self.files.get(params.get("rid"), [])


@pytest.fixture(scope="module")
def big(tmp_path_factory):
    folder = tmp_path_factory.mktemp("f003-stream")
    store = _Store(folder, [SIZE, SIZE, SIZE])
    shas = list(store.paths)
    rec = {"id": 1, "_rid": 1, "_kind": "experiments", "title": "F-003 large export", "body": "", "type": "experiments",
           "elabid": "20261126-f003", "userid": 1, "firstname": "Alice", "lastname": "Test"}
    files = {1: [{"id": i + 1, "real_name": "data-%d.bin" % i, "sha256": sha, "size": SIZE,
                  "mime": "application/octet-stream"} for i, sha in enumerate(shas)]}
    return store, _Tx(files), [rec], folder


def _peak(fn):
    tracemalloc.start()
    try:
        fn()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("fmt", ["zip", "eln"])
def test_f003_an_archive_export_holds_far_less_than_its_attachments_in_memory(big, fmt):
    store, tx, recs, folder = big
    path = os.path.join(str(folder), "out-" + fmt)
    with open(path, "w+b") as out:
        if fmt == "zip":
            peak = _peak(lambda: render.to_zip(tx, store, recs, "F-003", out=out))
        else:
            peak = _peak(lambda: eln.build(tx, store, recs, "2026-11-26", "https://f003.test", render.files_of, out=out))
        assert peak < LIMIT, "an export of %d MB of attachments peaked at %.1f MB in memory" % (3 * SIZE // MB, peak / MB)
        size = out.seek(0, 2)
        assert size > 3 * SIZE                                             # everything is in it
        out.seek(0)
        with zipfile.ZipFile(out) as z:
            members = [i for i in z.infolist() if i.filename.endswith(".bin")]
            assert len(members) == 3 and all(i.file_size == SIZE for i in members)
            for i, sha in zip(members, store.paths):                       # each byte for byte
                h = hashlib.sha256()
                with z.open(i) as fh:
                    for piece in iter(lambda: fh.read(MB), b""):
                        h.update(piece)
                assert h.digest() == sha
    os.remove(path)


def test_f003_a_rendered_archive_is_a_spool_file_sent_in_pieces(big):
    store, _tx, _recs, folder = big
    fh = render.spool(store)
    assert os.path.isdir(os.path.join(store.root, "tmp"))                   # the store's own spool folder
    fh.write(b"x" * (2 * render.CHUNK + 5))
    fh.seek(0)
    pieces = list(render.chunks(fh))
    assert [len(p) for p in pieces] == [render.CHUNK, render.CHUNK, 5] and fh.closed
    # bytes still come back when a caller asks for bytes (the 2.x way-back export)
    data = render._archive(store, False, lambda out: out.write(b"PK"))          # noqa: SLF001
    assert data == b"PK"
    f2 = render._archive(store, True, lambda out: out.write(b"PK"))            # noqa: SLF001
    assert f2.read() == b"PK"
    f2.close()
