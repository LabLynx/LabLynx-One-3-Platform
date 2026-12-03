#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Check a release image's build context, or every layer of the built image, against its list (#114 R48 (4)).

    layer_check.py --context CTX                          a folder image_context.py staged
    layer_check.py --context CTX --image-tar IMAGE.tar --base-layers BASE.txt
                                                          the image, exported as an image archive (manifest.json,
                                                          its config and its layers, as an image engine's save writes it)

BASE.txt lists the layer IDs (sha256:..., one a line) of the pinned base images, read from those images' own configs
when they are pulled by digest; it is a recorded input of the build. Those layers are the base system's: only keys,
secrets and forbidden paths are looked for there. Every other layer is LabLynx's build, and each file in it must be
(a) a listed file at the place its COPY puts it, byte for byte, (b) under a path the build's own steps make, where a
Python package must be one the image's lock names, or (c) a system file outside every LabLynx place. Whatever a later
layer deletes still counts: a file in any layer is in the image. Every listed file must reach the final image unchanged.

Refused: a file not on its list, a changed or missing listed file, a migration tool, a 2.x file or driver, a Studio
tool, a key or secret, held work in a release. Exit 2 with every finding; exit 0 with a one-line summary."""
import argparse, io, json, os, posixpath, re, sys, tarfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import imagelib as L


def load_manifest(ctx):
    m = L.load_json(os.path.join(ctx, "context-manifest.json"))
    L.validate_spec(m["image"], m["spec"])
    return m


def check_context(ctx, m):
    bad = []
    seen = {}
    for dp, dn, fn in os.walk(ctx):
        for d in dn:
            if os.path.islink(os.path.join(dp, d)):
                bad.append("%s is a link" % os.path.relpath(os.path.join(dp, d), ctx))
        for f in fn:
            full = os.path.join(dp, f)
            rel = os.path.relpath(full, ctx).replace(os.sep, "/")
            if rel == "context-manifest.json":
                continue
            if os.path.islink(full):
                bad.append("%s is a link" % rel)
                continue
            with open(full, "rb") as fh:
                data = fh.read()
            seen[rel] = L.sha256_bytes(data)
            if rel not in m["spec"]["files"]:
                bad.append("%s is in the context but not on the list of %s" % (rel, m["image"]))
            for why in L.path_reasons(rel):
                bad.append("%s: %s" % (rel, why))
            for why in L.text_reasons(data, owned=True) + L.markers_text(data, m.get("held_markers", [])):
                bad.append("%s %s" % (rel, why))
    for rel, h in m["files"].items():
        if rel not in seen:
            bad.append("%s is missing from the context" % rel)
        elif seen[rel] != h:
            bad.append("%s changed after it was staged" % rel)
    for rel in seen:
        if rel not in m["files"]:
            bad.append("%s was added after staging" % rel)
    return bad


def under(path, prefixes):
    """In a made place: the path itself, or inside it when it ends with /."""
    return any(path == p.rstrip("/") or (p.endswith("/") and path.startswith(p)) for p in prefixes)


def owned_place(path, roots):
    """In a LabLynx place: any path that starts with one of them (/usr/local/lib/lablynx covers lablynx-runner/)."""
    return any(path.startswith(r) for r in roots)


def image_layers(tar_path):
    """[(diff_id, [(path, kind, data_or_target)])] in order, from an image archive."""
    out = []
    with tarfile.open(tar_path) as t:
        man = json.load(t.extractfile("manifest.json"))
        if not isinstance(man, list) or len(man) != 1:
            raise L.Refused("the archive must hold exactly one image")
        cfg = json.load(t.extractfile(man[0]["Config"]))
        diff_ids = cfg.get("rootfs", {}).get("diff_ids", [])
        layers = man[0]["Layers"]
        if len(diff_ids) != len(layers):
            raise L.Refused("the image's config and its layer list disagree")
        for did, lp in zip(diff_ids, layers):
            raw = t.extractfile(lp).read()
            entries = []
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as lt:
                for e in lt.getmembers():
                    p = "/" + posixpath.normpath(e.name.lstrip("./")).lstrip("/")
                    if e.isfile():
                        entries.append((p, "file", lt.extractfile(e).read()))
                    elif e.issym() or e.islnk():
                        entries.append((p, "link", e.linkname))
            out.append((did, entries))
    return out


def check_image(tar_path, m, base_ids):
    spec = m["spec"]
    dests = L.destinations(spec, list(m["files"]))
    made = spec.get("made", [])
    owned = list(L.OWNED_ROOTS) + spec.get("owned", [])
    pins = None
    if spec.get("lock"):
        with open(os.path.join(m["_ctx"], spec["lock"]), encoding="utf-8") as fh:
            pins = L.lock_pins(fh.read())
    markers = m.get("held_markers", [])
    known = {e["path"]: e for e in spec.get("known_base_keys", [])}       # imagelib.validate_spec: exact path and bytes
    known_seen = set()
    bad, final, ever = [], {}, {}
    layers = image_layers(tar_path)
    if not any(did in base_ids for did, _ in layers):
        bad.append("no layer of the image is one of the recorded base layers; the base is not the pinned one")
    seen_base_end = False
    for n, (did, entries) in enumerate(layers):
        base = did in base_ids
        if base and seen_base_end:
            bad.append("layer %d is a base layer after LabLynx's own layers" % n)
        if not base:
            seen_base_end = True
        where = "layer %d (%s)" % (n, "base" if base else "build")
        for path, kind, val in entries:
            name = posixpath.basename(path)
            if name.startswith(".wh."):
                gone = posixpath.join(posixpath.dirname(path), name[4:])
                for k in [k for k in final if k == gone or k.startswith(gone + "/")]:
                    final.pop(k)
                continue
            final[path] = (kind, val)
            for why in L.path_reasons(path):
                bad.append("%s %s: %s" % (where, path, why))
            if kind == "link":
                continue
            if path.endswith(L.KEY_ENDINGS) and not base and not path.startswith("/etc/ssl/"):
                bad.append("%s %s: a key file (only a link to %s is allowed)" % (where, path, L.SECRET_LINK))
            in_owned = owned_place(path, owned)
            reasons = L.text_reasons(val, owned=(not base and (in_owned or path in dests)))
            if base and path in known and L.sha256_bytes(val) == known[path]["sha256"]:
                known_seen.add(path)          # the named public key, in a base layer, byte for byte: only that is excused
                reasons = [r for r in reasons if r != "a private key"]
            for why in reasons:
                bad.append("%s %s %s" % (where, path, why))
            for why in L.markers_text(val, markers):
                bad.append("%s %s %s" % (where, path, why))
            if base:
                continue
            if path in dests:
                ever[path] = L.sha256_bytes(val)
                if L.sha256_bytes(val) != m["files"][dests[path]]:
                    bad.append("%s %s differs from the listed file %s" % (where, path, dests[path]))
            elif under(path, made):
                if pins is not None and re.search(r"\.dist-info/METADATA$", path):
                    nm = re.search(rb"^Name:\s*(\S+)", val, re.M)
                    vr = re.search(rb"^Version:\s*(\S+)", val, re.M)
                    nm = L.norm_pkg(nm.group(1).decode()) if nm else "?"
                    vr = vr.group(1).decode() if vr else "?"
                    if pins.get(nm) != vr:
                        bad.append("%s %s: Python package %s %s is not in the lock %s" % (where, path, nm, vr, spec["lock"]))
            elif in_owned:
                bad.append("%s %s is not on the list of %s and no build step of it makes it" % (where, path, m["image"]))
    for path, e in known.items():
        if path not in known_seen:
            bad.append("known base key %s is in no base layer with its listed SHA-256: the base changed, so review it again"
                       % path)
        elif e["removed"] and path in final:
            bad.append("final image still holds %s, a known base key it must remove" % path)
    for path, rel in dests.items():
        if path.startswith("/tmp/"):
            if ever.get(path) != m["files"][rel]:
                bad.append("no layer holds %s as the listed file %s" % (path, rel))
            continue
        got = final.get(path)
        if not got or got[0] != "file":
            bad.append("final image lacks %s (listed file %s)" % (path, rel))
        elif L.sha256_bytes(got[1]) != m["files"][rel]:
            bad.append("final image's %s differs from the listed file %s" % (path, rel))
    return bad, len(layers)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--context", required=True)
    ap.add_argument("--image-tar")
    ap.add_argument("--base-layers")
    a = ap.parse_args(argv)
    try:
        m = load_manifest(a.context)
        m["_ctx"] = a.context
        bad = check_context(a.context, m)
        what = "context of %s: %d files" % (m["image"], len(m["files"]))
        if a.image_tar:
            if not a.base_layers:
                raise L.Refused("an image is checked against its recorded base layers (--base-layers)")
            base_ids = {x.strip() for x in open(a.base_layers, encoding="utf-8") if x.strip()}
            more, n = check_image(a.image_tar, m, base_ids)
            bad += more
            what += ", image: %d layers" % n
    except (L.Refused, KeyError, OSError, ValueError, tarfile.TarError) as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 2
    if bad:
        for b in bad:
            print("REFUSED: " + b, file=sys.stderr)
        return 2
    print("ok: %s" % what)
    return 0


if __name__ == "__main__":
    sys.exit(main())
