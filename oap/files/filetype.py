# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What a stored file really is, decided from its first bytes (SE13: ASVS V5.2.2, CWE-434).

The type a browser states for an upload is never stored: it is whatever the sender says. The type kept with an
attachment, and sent when it is downloaded, comes from the file's own bytes and its name:

* A name whose type has a fixed signature (PDF, PNG, JPEG, GIF, WebP, TIFF, BMP, ZIP and the Office and .eln
  formats built on it, gzip, 7-Zip, HDF5, the older Office files) must start with that signature. An upload that
  does not is refused (415), naming what its name claims: an HTML page called result.png never becomes an image.
* A file whose name says nothing fixed (.txt, .csv, .dat, no extension) keeps the type its name gives, unless its
  bytes start with a known signature (then that type is kept), or a text type is named over binary bytes (then
  application/octet-stream).
* An SVG must hold an <svg element near its start.
* Anything unknown is application/octet-stream.

Downloads still go out as attachments with nosniff (uploads.download_headers), so this is a second fence, not the
only one. A laboratory's files are of every kind, so no extension is refused for its own sake.
"""
import mimetypes
import os
import re

from .. import errors

HEAD = 4096                       # bytes read to decide

OCTET = "application/octet-stream"

# family -> (the type kept when only the family is known, the signatures it may start with)
_ZIP = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
FAMILIES = {
    "pdf": ("application/pdf", (b"%PDF-",)),
    "png": ("image/png", (b"\x89PNG\r\n\x1a\n",)),
    "jpeg": ("image/jpeg", (b"\xff\xd8\xff",)),
    "gif": ("image/gif", (b"GIF87a", b"GIF89a")),
    "webp": ("image/webp", ()),                                    # RIFF....WEBP, checked below
    "tiff": ("image/tiff", (b"II*\x00", b"MM\x00*")),
    "bmp": ("image/bmp", (b"BM",)),
    "zip": ("application/zip", _ZIP),
    "gzip": ("application/gzip", (b"\x1f\x8b",)),
    "7z": ("application/x-7z-compressed", (b"7z\xbc\xaf\x27\x1c",)),
    "hdf5": ("application/x-hdf5", (b"\x89HDF\r\n\x1a\n",)),
    "ole": ("application/x-ole-storage", (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",)),
}

# extension -> family. Only names whose type has a fixed signature are here.
EXTENSIONS = {
    "pdf": "pdf", "png": "png", "jpg": "jpeg", "jpeg": "jpeg", "jpe": "jpeg", "gif": "gif", "webp": "webp",
    "tif": "tiff", "tiff": "tiff", "bmp": "bmp",
    "zip": "zip", "docx": "zip", "xlsx": "zip", "pptx": "zip", "odt": "zip", "ods": "zip", "odp": "zip",
    "eln": "zip", "epub": "zip", "jar": "zip", "kmz": "zip",
    "gz": "gzip", "tgz": "gzip", "7z": "7z", "h5": "hdf5", "hdf5": "hdf5", "he5": "hdf5",
    "doc": "ole", "xls": "ole", "ppt": "ole", "msg": "ole",
}

# Signatures strong enough to name a file whose name says nothing (BMP's two letters are not).
_STRONG = ("pdf", "png", "jpeg", "gif", "webp", "tiff", "zip", "7z", "hdf5", "ole")
_SVG = re.compile(rb"^\s*(?:<\?xml[^>]*>\s*)?(?:<!--.*?-->\s*|<!DOCTYPE[^>]*>\s*)*<svg[\s>]", re.I | re.S)
_EXTRA = {"eln": "application/vnd.eln+zip", "h5": "application/x-hdf5", "hdf5": "application/x-hdf5",
          "he5": "application/x-hdf5", "7z": "application/x-7z-compressed", "msg": "application/vnd.ms-outlook"}


def _ext(name):
    return os.path.splitext(str(name or ""))[1].lstrip(".").lower()


def matches(family, head):
    if family == "webp":
        return len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    return any(head.startswith(sig) for sig in FAMILIES[family][1])


def sniff(head):
    """The family the first bytes prove, from the strong signatures only; None when none."""
    for fam in _STRONG:
        if matches(fam, head):
            return fam
    return None


def _by_name(ext):
    if ext in _EXTRA:
        return _EXTRA[ext]
    return mimetypes.guess_type("x." + ext)[0] if ext else None


def decide(name, head, strict=True):
    """The type to keep for a file called `name` whose first bytes are `head`.

    strict (an upload or a replacement): a name that claims a signed type over other bytes is refused with 415.
    Not strict (a file unpacked from an import, which arrives as one archive): it is kept, as application/octet-stream.
    """
    head = bytes(head or b"")[:HEAD]
    ext = _ext(name)
    claimed = EXTENSIONS.get(ext)
    if claimed:
        if matches(claimed, head):
            return _by_name(ext) or FAMILIES[claimed][0]
        if not strict:
            return OCTET
        raise errors.OAPError(415, "The file's contents are not a .%s file." % ext,
                              "Its name says .%s, but its first bytes are not what a .%s file starts with. "
                              "Rename it to what it really is, or attach the real file." % (ext, ext))
    if ext == "svg":
        if _SVG.match(head):
            return "image/svg+xml"
        if not strict:
            return OCTET
        raise errors.OAPError(415, "The file's contents are not a .svg file.",
                              "An SVG drawing starts with an <svg element; this file does not.")
    found = sniff(head)
    if found:
        return FAMILIES[found][0]
    by_name = _by_name(ext)
    if by_name and (by_name.startswith("text/") or by_name in ("application/json", "application/xml")) \
            and b"\x00" in head:
        return OCTET
    return by_name or OCTET
