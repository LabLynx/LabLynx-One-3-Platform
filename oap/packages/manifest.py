# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A package's manifest, read as data, and whether LabLynx OAP will keep it.

Only manifest.json is read, into memory, from the stored bytes. Nothing is written out. The seal is not
checked here: this program holds no publisher keys, and the Host is what checks (Charter 12.10). So a
refusal here is a courtesy and a first line, never the only line: the Host refuses all of this again.
"""
import json
import re
import tarfile

from .. import errors

MANIFEST_KEYS = ("format", "kind", "name", "version", "publisher", "requires", "depends", "permissions", "health", "files")
KINDS = ("application", "platform", "host")
TOP_FOLDERS = ("server", "browser", "docs")
PLATFORM = "lablynx-oap"
HOST = "oap-host"
RESERVED = ("oap-api", "oap-web-apply")
PERMISSION = re.compile(r"^api:[a-z][a-z0-9_]*\.(read|write)\Z")
NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\Z")
VERSION = re.compile(r"^\d{1,6}(\.\d{1,6}){0,3}\Z", re.ASCII)
SHA256 = re.compile(r"^[0-9a-f]{64}\Z")
HEALTH = re.compile(r"^/[A-Za-z0-9._/-]{0,200}\Z")
MAX_MANIFEST = 1024 * 1024
MAX_MEMBERS = 50000


def refuse(reason):
    return errors.OAPError(422, reason)


def parts(version):
    """Numbers, so that 1.10 is newer than 1.9."""
    return tuple(int(x) for x in str(version).split("."))


def read(fileobj):
    """The manifest of an archive open for reading. Anything that is not a package is a plain refusal."""
    try:
        with tarfile.open(fileobj=fileobj, mode="r:gz") as tar:
            for count, member in enumerate(tar):
                if count >= MAX_MEMBERS:
                    raise refuse("This package holds too many files.")
                if member.name == "manifest.json":
                    manifest_member = member
                    break
            else:
                raise refuse("This package has no manifest, so it cannot be read.")
            if not manifest_member.isfile() or manifest_member.size > MAX_MANIFEST:
                raise refuse("This package's manifest cannot be read.")
            raw = tar.extractfile(manifest_member).read()
    except (tarfile.TarError, EOFError, OSError):
        raise refuse("That is not a package: it is not an archive LabLynx OAP can read.")
    try:
        manifest = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise refuse("This package's manifest is not valid JSON.")
    if not isinstance(manifest, dict):
        raise refuse("This package's manifest is not valid.")
    return manifest


def check(m):
    """Refuses what LabLynx OAP will not keep, naming what is wrong. Returns the manifest."""
    beyond = sorted(set(m) - set(MANIFEST_KEYS))
    if beyond:
        raise refuse("This package asks for more than API access: the manifest key %s is not allowed." % ", ".join(beyond))
    missing = [k for k in MANIFEST_KEYS if k not in m]
    if missing:
        raise refuse("This package's manifest has no %s." % ", ".join(missing))
    if m["format"] != 1:
        raise refuse("This package's format is not one this LabLynx OAP reads.")
    if m["kind"] not in KINDS:
        raise refuse("This package's kind must be application, platform or host.")
    if not isinstance(m["name"], str) or not NAME.match(m["name"]) or len(m["name"]) > 64 or m["name"] in RESERVED:
        raise refuse("That is not a package name: lowercase letters, digits and single hyphens, and not a name LabLynx OAP keeps for itself.")
    if (m["name"] == PLATFORM) != (m["kind"] == "platform") or (m["name"] == HOST) != (m["kind"] == "host"):
        raise refuse("The names %s and %s are kept for the platform's and the Host's own packages." % (PLATFORM, HOST))
    if not isinstance(m["version"], str) or not VERSION.match(m["version"]):
        raise refuse("That is not a version: numbers separated by dots, such as 1.2.0.")
    if not isinstance(m["publisher"], str) or not m["publisher"].strip():
        raise refuse("This package's manifest names no publisher.")
    if not isinstance(m["requires"], dict) or not isinstance(m["depends"], list):
        raise refuse("This package's requires or depends is not valid.")
    if not isinstance(m["health"], str) or not HEALTH.match(m["health"]):
        raise refuse("This package's health is not a path, such as /healthz.")
    if not isinstance(m["permissions"], list):
        raise refuse("This package's permissions are not a list.")
    bad = [str(p).strip() for p in m["permissions"] if not (isinstance(p, str) and PERMISSION.match(p))]
    if bad:
        raise refuse("This package asks for more than API access: %s." % ", ".join(bad))
    files = m["files"]
    if not isinstance(files, dict) or not all(isinstance(v, str) and SHA256.match(v) for v in files.values()):
        raise refuse("This package's manifest does not list its files.")
    outside = sorted(n for n in files if n.split("/")[0] not in TOP_FOLDERS or len(n.split("/")) < 2 or ".." in n.split("/"))
    if outside:
        raise refuse("Files of a package sit under server/, browser/ or docs/, and these do not: %s." % ", ".join(outside))
    if not any(n.split("/")[0] in ("server", "browser") for n in files):
        raise refuse("This package has neither server code nor browser files.")
    return m
