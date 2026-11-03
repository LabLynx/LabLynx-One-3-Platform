# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The package: reading one, sealing one, and checking a seal.

A package is a gzip tar with manifest.json and seal.json at its top and the payload under files/. The
seal is an Ed25519 signature over the exact bytes of manifest.json, and the manifest lists the SHA-256 of
every file, so changing anything breaks the seal. The seal names a key by its id and carries no key:
whoever checks it looks the id up in a file of its own.

A publisher's entry in that file also says what it may seal. "kinds" lists the kinds of package, from KINDS,
and "names", when present, lists the package names. An entry with no "kinds" may seal applications only, so
an existing file keeps installing applications and no key on it can seal the platform or the Host until root
says so. An entry whose "kinds" or "names" is not a list of known values may seal nothing.

Nothing here trusts an archive before its seal holds. Reading is by stream with limits, members that are
not plain files are refused, a name seen twice is refused, and unpacking writes only the names the sealed
manifest lists, each checked against its fingerprint again as it is written.
"""
import base64
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import tarfile

MANIFEST_KEYS = ("format", "kind", "name", "version", "publisher", "requires", "depends", "permissions", "health", "files")
KINDS = ("application", "platform", "host")
TOP_FOLDERS = ("server", "browser", "docs")
PERMISSION = re.compile(r"^api:[a-z][a-z0-9_]*\.(read|write)\Z")
NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\Z")
VERSION = re.compile(r"^\d{1,6}(\.\d{1,6}){0,3}\Z", re.ASCII)
SHA256 = re.compile(r"^[0-9a-f]{64}\Z")
HEALTH = re.compile(r"^/[A-Za-z0-9._/-]{0,200}\Z")
MAX_MEMBERS = 50000
MAX_BYTES = 4 * 1024 ** 3
MAX_META = 1024 * 1024
CHUNK = 1024 * 1024


class Refused(Exception):
    """The package or the request stops here, on purpose. step is where, reason is for a person."""

    def __init__(self, step, reason):
        super().__init__(reason)
        self.step, self.reason = step, reason


def parts(version):
    """A version as numbers, so 1.10 is newer than 1.9."""
    return tuple(int(x) for x in str(version).split("."))


def safe_name(rel):
    """A file's name inside a package: under one of the three folders and nowhere else."""
    bits = rel.split("/") if isinstance(rel, str) else []
    return len(bits) >= 2 and bits[0] in TOP_FOLDERS and all(b and b not in (".", "..") for b in bits) and "\\" not in rel


def beyond_api(manifest):
    """What this manifest asks for beyond API access: a list a person can read, empty when it asks for nothing."""
    asked = manifest.get("permissions")
    out = [p for p in asked if not (isinstance(p, str) and PERMISSION.match(p))] if isinstance(asked, list) else ["permissions that are not a list"]
    return [str(x) for x in out] + ["manifest key %s" % k for k in sorted(set(manifest) - set(MANIFEST_KEYS))]


def _hash_stream(fh):
    h, size = hashlib.sha256(), 0
    while True:
        chunk = fh.read(CHUNK)
        if not chunk:
            return h.hexdigest(), size
        size += len(chunk)
        if size > MAX_BYTES:
            raise Refused("seal", "this package is too large")
        h.update(chunk)


def read_archive(path):
    """(manifest bytes, seal bytes, {file name: fingerprint}), or Refused."""
    meta, found, total = {}, {}, 0
    try:
        with tarfile.open(path, "r:gz") as tar:
            for count, member in enumerate(tar):
                if count >= MAX_MEMBERS:
                    raise Refused("seal", "this package holds too many files")
                name = member.name
                if not member.isfile():
                    raise Refused("seal", "this package holds something that is not a plain file: %s" % name)
                if name in ("manifest.json", "seal.json"):
                    if name in meta or member.size > MAX_META:
                        raise Refused("seal", "this package has a second or an oversized %s" % name)
                    meta[name] = tar.extractfile(member).read()
                    continue
                if not name.startswith("files/") or name[len("files/"):] in found:
                    raise Refused("seal", "the files of this package are not the sealed ones: %s" % name)
                digest, size = _hash_stream(tar.extractfile(member))
                total += size
                if total > MAX_BYTES:
                    raise Refused("seal", "this package is too large")
                found[name[len("files/"):]] = digest
    except (tarfile.TarError, OSError, EOFError):
        raise Refused("seal", "this is not a package archive")
    if "manifest.json" not in meta or "seal.json" not in meta:
        raise Refused("seal", "this package is unsealed")
    return meta["manifest.json"], meta["seal.json"], found


DEFAULT_KINDS = ("application",)


def may_seal(entry, manifest):
    """Whether a publisher's entry allows it to seal this manifest's kind and name. The reason when it does not."""
    kinds = entry.get("kinds", list(DEFAULT_KINDS))
    if not isinstance(kinds, list) or not kinds or not all(isinstance(k, str) and k in KINDS for k in kinds):
        return "the publisher file does not say which kinds of package this publisher may seal"
    if manifest.get("kind") not in kinds:
        return "this publisher may not seal a package of kind %s" % manifest.get("kind")
    if "names" in entry:
        names = entry["names"]
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            return "the publisher file does not say which packages this publisher may seal"
        if manifest.get("name") not in names:
            return "this publisher may not seal a package named %s" % manifest.get("name")
    return None


def verify(path, publishers):
    """The manifest of the package at path, or Refused. publishers: {key_id: {public_key, kinds, names, ...}}."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    raw, seal_raw, found = read_archive(path)
    try:
        seal = json.loads(seal_raw)
    except ValueError:
        raise Refused("seal", "the seal of this package cannot be read")
    if not isinstance(seal, dict) or seal.get("algorithm") != "ed25519":
        raise Refused("seal", "this package is not sealed the way LabLynx OAP Host checks")
    entry = publishers.get(seal.get("key_id"))
    if entry is None:
        raise Refused("seal", "this package is sealed by an unknown publisher")
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(entry["public_key"])).verify(
            base64.b64decode(seal.get("signature") or "", validate=True), raw)
    except (InvalidSignature, ValueError, KeyError, TypeError):
        raise Refused("seal", "the seal does not match this package")
    try:
        manifest = json.loads(raw)
        listed = manifest["files"]
    except (ValueError, KeyError, TypeError):
        raise Refused("seal", "the manifest of this package cannot be read")
    beyond = may_seal(entry, manifest)
    if beyond:
        raise Refused("seal", beyond)
    if not isinstance(listed, dict) or not all(isinstance(v, str) and SHA256.match(v) for v in listed.values()):
        raise Refused("seal", "the manifest of this package does not list its files")
    outside = sorted(n for n in listed if not safe_name(n))
    if outside:
        raise Refused("seal", "the package names a file outside itself: %s" % outside[0])
    if set(listed) != set(found):
        raise Refused("seal", "the files of this package are not the sealed ones")
    for name, digest in found.items():
        if listed[name] != digest:
            raise Refused("seal", "the file %s was changed after sealing" % name)
    return manifest


def unpack(path, manifest, dest):
    """Into dest whole, or not at all: written beside it and renamed. A dest already there is the finished work
    of an earlier run, so the step can be repeated."""
    if os.path.isdir(dest):
        return
    listed, tmp = manifest["files"], dest + ".tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    with tarfile.open(path, "r:gz") as tar:
        for member in tar:
            if not member.name.startswith("files/"):
                continue
            rel = member.name[len("files/"):]
            if rel not in listed or not safe_name(rel) or not member.isfile():
                raise Refused("unpack", "the files of this package are not the sealed ones: %s" % member.name)
            out = os.path.join(tmp, *rel.split("/"))
            os.makedirs(os.path.dirname(out), exist_ok=True)
            h, src = hashlib.sha256(), tar.extractfile(member)
            with open(out, "wb") as fh:
                while True:
                    chunk = src.read(CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
                    fh.write(chunk)
                fh.flush()
                os.fsync(fh.fileno())
            if h.hexdigest() != listed[rel]:
                raise Refused("unpack", "the file %s was changed after sealing" % rel)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    os.rename(tmp, dest)
    fsync_dir(os.path.dirname(dest))


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, text, mode):
    """A file that must not replace one already there, with its mode set from the first byte."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def keygen(publisher, private_path, public_path):
    """A publisher's key pair. Neither file is overwritten: a sealing key is not replaced by accident."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
    sk = Ed25519PrivateKey.generate()
    raw = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    entry = {"name": publisher, "key_id": hashlib.sha256(raw).hexdigest()[:16], "public_key": base64.b64encode(raw).decode()}
    private = base64.b64encode(sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode()
    write_new(private_path, json.dumps(dict(entry, private_key=private)), 0o600)
    write_new(public_path, json.dumps(entry), 0o644)
    return entry


def _source_files(source):
    files = {}
    for top in TOP_FOLDERS:
        for folder, dirs, names in os.walk(os.path.join(source, top)):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for name in sorted(names):
                full = os.path.join(folder, name)
                if os.path.islink(full):
                    raise Refused("seal", "a package holds plain files, and this is a link: %s" % full)
                with open(full, "rb") as fh:
                    files[os.path.relpath(full, source).replace(os.sep, "/")] = fh.read()
    return files


def seal(key_path, source, out):
    """Build and seal a package from a source folder: manifest.json without its files key, and the three folders."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    with open(os.path.join(source, "manifest.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)
    if "files" in manifest:
        raise Refused("seal", "the source manifest must not list its files: sealing writes that list")
    files = _source_files(source)
    manifest["files"] = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())}
    missing = sorted(set(MANIFEST_KEYS) - set(manifest))
    beyond = beyond_api(manifest)
    if missing or beyond:
        raise Refused("seal", "this package cannot be sealed: %s" % ", ".join(["no %s" % m for m in missing] + beyond))
    if manifest["kind"] not in KINDS or not NAME.match(str(manifest["name"])) or not VERSION.match(str(manifest["version"])):
        raise Refused("seal", "this package cannot be sealed: its kind, name or version is not valid")
    if not any(name.startswith(("server/", "browser/")) for name in files):
        raise Refused("seal", "this package cannot be sealed: it has neither server code nor browser files")
    raw = json.dumps(manifest, sort_keys=True).encode()
    with open(key_path, encoding="utf-8") as fh:
        key = json.load(fh)
    signature = Ed25519PrivateKey.from_private_bytes(base64.b64decode(key["private_key"])).sign(raw)
    body = {"format": 1, "publisher": manifest["publisher"], "key_id": key["key_id"], "algorithm": "ed25519",
            "signature": base64.b64encode(signature).decode()}
    members = [("manifest.json", raw), ("seal.json", json.dumps(body).encode())] + [("files/" + n, d) for n, d in sorted(files.items())]
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)        # no owner, no time: the same input seals to the same bytes
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with open(out, "wb") as fh:
        fh.write(buffer.getvalue())
    return manifest
