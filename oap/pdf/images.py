# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Raster images for the LabLynx PDF writer (ISO 32000-1, the clause on images).

A JPEG is embedded as it is (DCTDecode): re-encoding it would only lose quality. Everything
else Pillow can open (PNG, GIF, BMP, TIFF, WEBP) is decoded to 8-bit samples and stored with
Flate compression. Transparency becomes a soft mask: a grayscale image of the alpha channel
the reader multiplies the picture by, so a logo's transparent corners stay transparent.

One file used twice in a document is stored once.
"""
import io
import os


def load(pdf, name):
    """The image's record in this document, registering it on first use."""
    from PIL import Image

    if hasattr(name, "read"):
        raw = name.read()
        key = ("bytes", hash(raw))
    elif isinstance(name, (bytes, bytearray)):
        raw = bytes(name)
        key = ("bytes", hash(raw))
    elif hasattr(name, "mode") and hasattr(name, "size"):
        raw = None
        key = ("pil", id(name))
    else:
        path = os.fspath(name)
        key = ("file", os.path.abspath(path), os.path.getmtime(path))
        with open(path, "rb") as fh:
            raw = fh.read()
    got = pdf.images.get(key)
    if got is not None:
        return got

    im = name if raw is None else Image.open(io.BytesIO(raw))
    info = {"i": len(pdf.images) + 1, "smask": None}
    if raw is not None and im.format == "JPEG" and im.mode in ("RGB", "L", "CMYK"):
        info.update(w=im.size[0], h=im.size[1], filter="DCTDecode", data=raw,
                    cs={"RGB": "DeviceRGB", "L": "DeviceGray", "CMYK": "DeviceCMYK"}[im.mode],
                    adobe_invert="adobe" in im.info)
    else:
        if getattr(im, "n_frames", 1) > 1:
            im.seek(0)
        has_alpha = (im.mode in ("RGBA", "LA", "PA")
                     or (im.mode == "P" and "transparency" in im.info)
                     or (im.mode in ("RGB", "L") and "transparency" in im.info))
        if im.mode in ("L", "1", "I", "I;16", "F") and not has_alpha:
            base, cs = im.convert("L"), "DeviceGray"
        elif im.mode in ("LA",) or (im.mode in ("L", "1") and has_alpha):
            la = im.convert("LA")
            base, cs = la.getchannel("L"), "DeviceGray"
            info["smask"] = la.getchannel("A").tobytes()
        elif has_alpha:
            rgba = im.convert("RGBA")
            base, cs = rgba.convert("RGB"), "DeviceRGB"
            info["smask"] = rgba.getchannel("A").tobytes()
        else:
            base, cs = im.convert("RGB"), "DeviceRGB"
        info.update(w=base.size[0], h=base.size[1], filter="FlateDecode", data=base.tobytes(),
                    cs=cs)
        if info["smask"] is not None and all(b == 255 for b in info["smask"][:4096]) \
                and info["smask"].count(255) == len(info["smask"]):
            info["smask"] = None                     # fully opaque: no mask needed
    pdf.images[key] = info
    return info
