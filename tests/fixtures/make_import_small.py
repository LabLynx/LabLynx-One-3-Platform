# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Writes tests/fixtures/import-small.eln, the one hand-made import file of tests/unit/test_import_small.py.

The file is in LabLynx OAP's own import format (an .eln crate, as oap/exports/eln.py reads it) and every value in it
is made up here: three records, three attached files, tags, a date each way the reader takes one, and extra fields
with and without a unit. Two entries are there to be left out: a file the root lists directly (not a record) and a
file a record names that the archive does not hold. The archive is written with fixed times and order, so running
this again gives the same bytes; the test checks that and pins the file's SHA-256.

    python3 tests/fixtures/make_import_small.py            writes the file
    python3 tests/fixtures/make_import_small.py --check    exit 1 when the committed file differs
"""
import io
import json
import os
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "import-small.eln")
ROOT = "import-small/"
FIXED = (2026, 12, 3, 12, 0, 0)

FILES = {
    "buffer/buffer.csv": b"step,ph\n1,7.38\n2,7.41\n",
    "calibration/before.txt": b"balance reads 100.0002 g against the 100 g weight\n",
    "calibration/after.txt": b"balance reads 100.0000 g against the 100 g weight\n",
    "loose.txt": b"a file the root lists directly: not a record\n",
}

GRAPH = [
    {"@id": "ro-crate-metadata.json", "@type": "CreativeWork", "about": {"@id": "./"},
     "conformsTo": {"@id": "https://w3id.org/ro/crate/1.1"}},
    {"@id": "./", "@type": "Dataset", "name": "Three made-up records",
     "hasPart": [{"@id": "./buffer/"}, {"@id": "./calibration/"}, {"@id": "./notes/"}, {"@id": "./loose.txt"}]},
    {"@id": "./buffer/", "@type": "Dataset", "name": "Buffer prep, lot 7", "text": "<p>Phosphate buffer, pH 7.4</p>",
     "temporal": "2026-11-02", "keywords": "buffer,prep",
     "variableMeasured": [{"@type": "PropertyValue", "propertyID": "pH", "value": "7.4"},
                          {"@type": "PropertyValue", "propertyID": "Volume", "value": "500", "unitText": "mL"}],
     "hasPart": [{"@id": "./buffer/buffer.csv"}]},
    {"@id": "./buffer/buffer.csv", "@type": "File", "name": "buffer.csv", "encodingFormat": "text/csv"},
    {"@id": "./calibration/", "@type": "Dataset", "name": "Balance calibration check",
     "text": "<p>Before and after adjustment</p>", "dateCreated": "2026-11-03T09:30:00Z",
     "keywords": ["calibration"],
     "hasPart": [{"@id": "./calibration/before.txt"}, {"@id": "./calibration/after.txt"},
                 {"@id": "./calibration/missing.txt"}]},
    {"@id": "./calibration/before.txt", "@type": "File", "name": "before.txt", "encodingFormat": "text/plain"},
    {"@id": "./calibration/after.txt", "@type": "File", "name": "after.txt", "encodingFormat": "text/plain"},
    {"@id": "./calibration/missing.txt", "@type": "File", "name": "missing.txt", "encodingFormat": "text/plain"},
    {"@id": "./notes/", "@type": "Dataset", "name": "Notes only", "text": "<p>No files, no tags</p>"},
    {"@id": "./loose.txt", "@type": "File", "name": "loose.txt", "encodingFormat": "text/plain"},
]


def build():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        def put(name, data):
            info = zipfile.ZipInfo(ROOT + name, date_time=FIXED)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
        put("ro-crate-metadata.json", json.dumps({"@context": "https://w3id.org/ro/crate/1.1/context",
                                                  "@graph": GRAPH}, indent=1, sort_keys=True).encode())
        for name in sorted(FILES):
            put(name, FILES[name])
    return buf.getvalue()


def main(argv):
    data = build()
    if "--check" in argv:
        with open(OUT, "rb") as fh:
            same = fh.read() == data
        print("same" if same else "DIFFERS")
        return 0 if same else 1
    with open(OUT, "wb") as fh:
        fh.write(data)
    print("wrote %s (%d bytes)" % (OUT, len(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
