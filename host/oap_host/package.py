# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The package: reading one, sealing one, and checking a seal.

A package is a gzip tar with manifest.json and seal.json at its top and the payload under files/. The
manifest lists the SHA-256 of every file, and the seal is an Ed25519 signature that binds the manifest, so
changing anything breaks the seal. The seal names a key by its id and carries no key: whoever checks it
looks the id up in a file of its own.

A seal states its format. Format 1 signs the exact bytes of manifest.json. Format 2 signs a
statement of four lines, each ending in a newline, that the checker builds for itself from the manifest it
read and never takes from the package:

    lablynx-oap-seal/2
    name=<the manifest's name>
    version=<the manifest's version>
    sha256=<the SHA-256 of the manifest's exact bytes, lowercase hex>

so a signer that takes only a short message, LabLynx's key in AWS KMS among them, can seal a package of any
size, and the signature itself says which package and version it is for. Any other format is refused. A
new seal is made in format 2, whichever signer makes it; format 1 stays accepted for packages sealed before.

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
# Keys a manifest may carry or leave out, read as the platform's oap/packages/manifest.py reads them, word for word: a
# package sealed before them keeps its seal and its meaning.
OPTIONAL_KEYS = ("key", "runtime", "route", "data_change", "source_commit", "outside", "outside_purposes", "units", "backup",
                 "brand", "storage")
# brand: the name people see, at most BRAND_MOST characters; the manifest's name stays the permanent ID.
BRAND_MOST = 60
ACT_FOR = ("team", "site")
LANGUAGES = ("python", "node")
RUNTIME_KEYS = ("language", "version", "memory_mb", "tasks")
ROUTE_FLAGS = ("streaming", "websockets")
ROUTE_NUMBERS = {"upload_mb": 10240, "read_timeout_seconds": 86400}
MOST_MEMORY_MB, MOST_TASKS = 1024 * 1024, 1000000
RANGE = re.compile(r"^(>=|<=|==|<|>)\d{1,6}(\.\d{1,6}){0,3}(,(>=|<=|==|<|>)\d{1,6}(\.\d{1,6}){0,3}){0,3}\Z", re.ASCII)
COMMIT = re.compile(r"^[0-9a-f]{40}\Z")
STOPS_OLD = "stops_old"
KINDS = ("application", "platform", "host")
TOP_FOLDERS = ("server", "browser", "docs")
# api:<area>.<read|write>, and app storage's storage:<collection>:<read|write> (3.0.3, D.5805, R3), as the platform reads them
PERMISSION = re.compile(r"^(api:[a-z][a-z0-9_]*\.(read|write)|storage:[a-z][a-z0-9_]{0,62}:(read|write))\Z")
NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\Z")
VERSION = re.compile(r"^\d{1,6}(\.\d{1,6}){0,3}\Z", re.ASCII)
SHA256 = re.compile(r"^[0-9a-f]{64}\Z")
HEALTH = re.compile(r"^/[A-Za-z0-9._/-]{0,200}\Z")
SEAL_FORMATS = (1, 2)
SEAL_KEYS = ("format", "publisher", "key_id", "algorithm", "signature")
STATEMENT_HEAD = "lablynx-oap-seal/2"
MAX_MEMBERS = 50000
MAX_BYTES = 4 * 1024 ** 3
MAX_META = 1024 * 1024
CHUNK = 1024 * 1024


class Refused(Exception):
    """The package or the request stops here, on purpose. step is where, reason is for a person."""

    def __init__(self, step, reason):
        super().__init__(reason)
        self.step, self.reason = step, reason


def statement(name, version, fingerprint):
    """The format 2 statement for a package's name, version and manifest fingerprint, as bytes, or Refused. The
    three are checked first, so no value can carry a newline or an equals sign into a line of its own."""
    if not (isinstance(name, str) and NAME.match(name)) or not (isinstance(version, str) and VERSION.match(version)):
        raise Refused("seal", "the package's name or version is not well formed, so no seal statement can be built")
    if not (isinstance(fingerprint, str) and SHA256.match(fingerprint)):
        raise Refused("seal", "a manifest fingerprint is the 64 lowercase hex digits of its SHA-256")
    return ("%s\nname=%s\nversion=%s\nsha256=%s\n" % (STATEMENT_HEAD, name, version, fingerprint)).encode("ascii")


def fingerprint(raw):
    """The manifest's fingerprint: the SHA-256 of its exact bytes, lowercase hex."""
    return hashlib.sha256(raw).hexdigest()


def statement_of(raw):
    """The format 2 statement of a manifest's exact bytes: its own name and version, and the fingerprint of those
    bytes. Built here, from what was read, every time; or Refused."""
    try:
        manifest = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise Refused("seal", "the manifest of this package cannot be read")
    if not isinstance(manifest, dict):
        raise Refused("seal", "the manifest of this package cannot be read")
    return statement(manifest.get("name"), manifest.get("version"), fingerprint(raw))


def seal_body(publisher, key_id, signature):
    """seal.json for a format 2 signature, from whichever signer made it: a key file here, or LabLynx's sealing
    service, which returns the signature and the key id and never a key."""
    if not isinstance(key_id, str) or not re.match(r"^[0-9a-f]{16}\Z", key_id):
        raise Refused("seal", "a publisher key id is 16 lowercase hex digits")
    try:
        raw = base64.b64decode(signature or "", validate=True)
    except (ValueError, TypeError):
        raw = b""
    if len(raw) != 64:
        raise Refused("seal", "an Ed25519 signature is 64 bytes")
    return {"format": 2, "publisher": publisher, "key_id": key_id, "algorithm": "ed25519",
            "signature": base64.b64encode(raw).decode()}


def parts(version):
    """A version as numbers, so 1.10 is newer than 1.9."""
    return tuple(int(x) for x in str(version).split("."))


def safe_name(rel):
    """A file's name inside a package: under one of the three folders and nowhere else."""
    bits = rel.split("/") if isinstance(rel, str) else []
    return len(bits) >= 2 and bits[0] in TOP_FOLDERS and all(b and b not in (".", "..") for b in bits) and "\\" not in rel


# Outside addresses. A named address is a host name and a port, lowercase, with no scheme, path or wildcard,
# and never a bare IP address or a name of this machine. An installation's own address, approved under a purpose, may also
# be an IP address, because an instrument often is one, but never one of this machine or a link-local one.
OUTSIDE_KEYS = ("address", "reason", "for")
PURPOSE_KEYS = ("purpose", "reason", "for")
HOST_PORT = re.compile(r"^(?=.{1,253}:)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?:(?P<port>[1-9][0-9]{0,4})\Z", re.ASCII)
IP_PORT = re.compile(r"^(?P<ip>[0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9a-f:.]{2,45}\]):(?P<port>[1-9][0-9]{0,4})\Z", re.ASCII)
THIS_MACHINE = ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback")


def _this_machine(name):
    return name in THIS_MACHINE or name.endswith(".localhost")


def named_address_ok(text):
    """Whether a manifest may name this address: a host name and a port, and nothing else."""
    m = HOST_PORT.match(text) if isinstance(text, str) else None
    return bool(m) and int(m.group("port")) <= 65535 and not _this_machine(text.rsplit(":", 1)[0])


def installation_address_ok(text):
    """Whether an administrator may approve this address under a purpose: a named address, or an IP address and a port
    that is not this machine's, not link-local, not unspecified and not multicast. A private network address may be."""
    if named_address_ok(text):
        return True
    m = IP_PORT.match(text) if isinstance(text, str) else None
    if not m or int(m.group("port")) > 65535:
        return False
    import ipaddress
    try:
        ip = ipaddress.ip_address(m.group("ip").strip("[]"))
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved)


def _purpose_name(v):
    return isinstance(v, str) and bool(NAME.match(v)) and len(v) <= 64


def _reasoned(entry, keys, name_key, ok):
    """An entry of outside or outside_purposes: its own keys only, a value that is one, a reason, and for, when it is there, a
    list of unit kinds, each once."""
    if not isinstance(entry, dict) or set(entry) - set(keys) or not ok(entry.get(name_key)):
        return False
    if not isinstance(entry.get("reason"), str) or not entry["reason"].strip():
        return False
    if "for" not in entry:
        return True
    kinds = entry["for"]
    return isinstance(kinds, list) and bool(kinds) and all(_purpose_name(k) for k in kinds) and len(set(kinds)) == len(kinds)


def outside_problems(m):
    """What is wrong with outside and outside_purposes, in words: empty when nothing is."""
    out = []
    named = m.get("outside", [])
    if not isinstance(named, list) or not all(_reasoned(e, OUTSIDE_KEYS, "address", named_address_ok) for e in named) \
            or len({e["address"] for e in named}) != len(named):
        out.append("outside is a list of {\"address\": \"host.name:port\", \"reason\": \"why\"}, each address once, a host name and a "
                   "port with no scheme, path, wildcard or IP address, and never this machine; for may list unit kinds")
    purposes = m.get("outside_purposes", [])
    if not isinstance(purposes, list) or not all(_reasoned(e, PURPOSE_KEYS, "purpose", _purpose_name) for e in purposes) \
            or len({e["purpose"] for e in purposes}) != len(purposes):
        out.append("outside_purposes is a list of {\"purpose\": \"a-name\", \"reason\": \"why\"}, each purpose once; for may list unit kinds")
    return out


def outside_asks(m):
    """outside:<address> for each address a manifest names, and purpose:<purpose> for each purpose it declares."""
    if outside_problems(m):
        return set()
    return {"outside:" + e["address"] for e in m.get("outside", [])} | {"purpose:" + e["purpose"] for e in m.get("outside_purposes", [])}


def outside_entry(m, address, purpose=None):
    """The manifest's entry an address may be approved under: the named address, or the declared purpose. None when neither."""
    if outside_problems(m):
        return None
    if purpose is None:
        return next((e for e in m.get("outside", []) if e["address"] == address), None)
    return next((e for e in m.get("outside_purposes", []) if e["purpose"] == purpose), None)


def may_be_approved_for(entry, kind=None):
    """Whether a manifest's entry may be approved for a caller: the application's own service (kind None) always, and a unit
    only of a kind the entry's for names."""
    return kind is None or kind in (entry.get("for") or [])


def _whole(v, most):
    return isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= most


# Units. A kind of service the application asks the Host to start and stop, one unit per team or per group of teams
# a site administrator approved sharing one. Each kind states its name, for (team), its runtime with its memory and task
# limits, the file it starts at inside the package's server folder, its health path and the ceiling it suggests; key may
# ask for act-for in the unit's own team and for a job's reach. The administrator approves the real ceiling. backup:
# quiesced asks the Host to pause the application's writes before it copies the data folder.
UNIT_KEYS = ("kind", "for", "runtime", "entry", "health", "ceiling", "key")
UNIT_KEY_KEYS = ("act_for", "jobs")
UNIT_FOR = ("team",)
UNIT_ENTRY = {"python": (".py",), "node": (".js", ".mjs", ".cjs")}
MOST_CEILING = 10000
MOST_UNIT_KIND = 24
BACKUP_MODES = ("quiesced",)


def safe_entry(rel):
    bits = rel.split("/")
    return len(bits) >= 2 and bits[0] == "server" and all(b and b not in (".", "..") for b in bits) and "\\" not in rel


def _unit_kind_problem(u, files):
    if not isinstance(u, dict) or set(u) - set(UNIT_KEYS):
        return "a unit kind has only kind, for, runtime, entry, health, ceiling and key"
    if not (isinstance(u.get("kind"), str) and NAME.match(u["kind"]) and len(u["kind"]) <= MOST_UNIT_KIND):
        return "a unit kind's name is lowercase letters, digits and single hyphens, %d at most" % MOST_UNIT_KIND
    rt = u.get("runtime")
    if not isinstance(rt, dict) or set(rt) - set(RUNTIME_KEYS) or rt.get("language") not in LANGUAGES \
            or ("version" in rt and not (isinstance(rt["version"], str) and RANGE.match(rt["version"]))) \
            or not _whole(rt.get("memory_mb"), MOST_MEMORY_MB) or not _whole(rt.get("tasks"), MOST_TASKS):
        return "the unit kind %s states its runtime: python or node, and whole numbers for memory_mb and tasks" % u["kind"]
    entry = u.get("entry")
    if not (isinstance(entry, str) and safe_entry(entry) and entry.endswith(UNIT_ENTRY[rt["language"]]) and entry in files):
        return "the unit kind %s starts at a %s file of the package's server folder, which it lists" % (u["kind"], rt["language"])
    if u.get("for") not in UNIT_FOR:
        return "the unit kind %s is for a team" % u["kind"]
    if not (isinstance(u.get("health"), str) and HEALTH.match(u["health"])):
        return "the unit kind %s has a health path, such as /healthz" % u["kind"]
    if not _whole(u.get("ceiling"), MOST_CEILING):
        return "the unit kind %s suggests a ceiling, a whole number from 1 to %d" % (u["kind"], MOST_CEILING)
    key = u.get("key", {})
    if not isinstance(key, dict) or set(key) - set(UNIT_KEY_KEYS) or ("act_for" in key and key["act_for"] != "team") \
            or not isinstance(key.get("jobs", False), bool):
        return "the unit kind %s's key may only say act_for team and jobs true or false" % u["kind"]
    return None


def units_problems(m):
    """What is wrong with units and backup, in words: empty when nothing is."""
    out = []
    files = m.get("files") if isinstance(m.get("files"), dict) else {}
    kinds = m.get("units", [])
    if not isinstance(kinds, list):
        out.append("units is a list of unit kinds")
    else:
        for u in kinds:
            problem = _unit_kind_problem(u, files)
            if problem:
                out.append(problem)
                break
        else:
            if len({u["kind"] for u in kinds}) != len(kinds):
                out.append("each unit kind is named once")
    if "backup" in m and m["backup"] not in BACKUP_MODES:
        out.append("backup may only be quiesced")
    return out


def unit_kinds(m):
    """The unit kinds a manifest declares, by name, or {} when it declares none or they cannot be kept."""
    if units_problems(m):
        return {}
    return {u["kind"]: u for u in m.get("units", [])}


def units_asks(m):
    """What each unit kind asks, as words an administrator approves: the kind, its runtime and limits per unit, and its key."""
    out = set()
    for kind, u in unit_kinds(m).items():
        rt = u["runtime"]
        out |= {"unit:" + kind, "unit:%s:runtime:%s" % (kind, rt["language"]), "unit:%s:memory:%d" % (kind, rt["memory_mb"]),
                "unit:%s:tasks:%d" % (kind, rt["tasks"])}
        if rt["language"] == "node":
            out.add("unit:%s:opens:MemoryDenyWriteExecute" % kind)
        if (u.get("key") or {}).get("act_for") == "team":
            out.add("unit:%s:act-for:team" % kind)
        if (u.get("key") or {}).get("jobs") is True:
            out.add("unit:%s:jobs" % kind)
    return out


def brand_ok(v):
    """Whether a manifest's brand is a name a screen can show as it is: text of 1 to BRAND_MOST characters, every one
    printable, none of them a space at either end."""
    return isinstance(v, str) and 1 <= len(v) <= BRAND_MOST and v.isprintable() and v == v.strip()


def extras_problems(m):
    """What is wrong with the optional keys this manifest carries, each in words: empty when nothing is."""
    out = []
    key = m.get("key", {})
    if not isinstance(key, dict) or set(key) - {"site_wide", "act_for"} or not isinstance(key.get("site_wide", False), bool) \
            or ("act_for" in key and key["act_for"] not in ACT_FOR):
        out.append("key must be {\"site_wide\": true or false, \"act_for\": \"team\" or \"site\"}")
    runtime = m.get("runtime", {"language": "python"})
    if not isinstance(runtime, dict) or set(runtime) - set(RUNTIME_KEYS) or runtime.get("language") not in LANGUAGES \
            or ("version" in runtime and not (isinstance(runtime["version"], str) and RANGE.match(runtime["version"]))) \
            or ("memory_mb" in runtime and not _whole(runtime["memory_mb"], MOST_MEMORY_MB)) \
            or ("tasks" in runtime and not _whole(runtime["tasks"], MOST_TASKS)):
        out.append("runtime must name python or node, and may give a version such as >=3.11 and whole numbers for memory_mb and tasks")
    route = m.get("route", {})
    if not isinstance(route, dict) or set(route) - set(ROUTE_FLAGS) - set(ROUTE_NUMBERS) \
            or any(not isinstance(route[k], bool) for k in ROUTE_FLAGS if k in route) \
            or any(not _whole(route[k], most) for k, most in ROUTE_NUMBERS.items() if k in route):
        out.append("route may say streaming and websockets, true or false, and upload_mb and read_timeout_seconds, whole numbers of 1 or more")
    if "data_change" in m and m["data_change"] != STOPS_OLD:
        out.append("data_change may only be stops_old")
    if "source_commit" in m and not (isinstance(m["source_commit"], str) and COMMIT.match(m["source_commit"])):
        out.append("source_commit must be the 40 hex digits of a commit")
    if "brand" in m and not brand_ok(m["brand"]):
        out.append("brand must be the name people see: 1 to %d characters, with no line break, control character or space at either end" % BRAND_MOST)
    return out + outside_problems(m) + units_problems(m) + storage_problems(m)

STORAGE_COLLECTION = re.compile(r"^[a-z][a-z0-9_]{0,62}\Z")
STORAGE_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}\Z")
STORAGE_ENTRY_KEYS = ("scope", "searchable", "reason", "write")


def storage_problems(m):
    """What is wrong with a manifest's app storage declaration (3.0.3, D.5805, R3), in words: empty when nothing is.
    storage is {"collections": {name: {"scope": "team" or "lab", "searchable": [field, ...], "reason": true or false,
    "write": "member" or "admin"}}}; each collection declared is asked for by storage:<name>:read or :write."""
    if "storage" not in m:
        return []
    s = m["storage"]
    words = ("storage must be {\"collections\": {name: {\"scope\": \"team\" or \"lab\", \"searchable\": [field names], "
             "\"reason\": true or false, \"write\": \"member\" or \"admin\"}}}, each name asked for in permissions")
    if not isinstance(s, dict) or set(s) != {"collections"} or not isinstance(s["collections"], dict) or not s["collections"]:
        return [words]
    asked = set(p for p in m.get("permissions") or [] if isinstance(p, str))
    for name, e in s["collections"].items():
        if not STORAGE_COLLECTION.match(str(name)) or not isinstance(e, dict) or set(e) - set(STORAGE_ENTRY_KEYS) \
                or e.get("scope", "team") not in ("team", "lab") or e.get("write", "member") not in ("member", "admin") \
                or not isinstance(e.get("reason", False), bool) or not isinstance(e.get("searchable", []), list) \
                or not all(isinstance(f, str) and STORAGE_FIELD.match(f) for f in e.get("searchable", [])) \
                or not ({"storage:%s:read" % name, "storage:%s:write" % name} & asked):
            return [words]
    return []


def asks(m):
    """What a package asks for beyond its permissions, as sorted words an administrator approves along with them. The
    platform's oap.packages.manifest.asks says the same of the same manifest."""
    out = set()
    key = m.get("key") if isinstance(m.get("key"), dict) else {}
    if key.get("site_wide") is True:
        out.add("key:site-wide")
    if key.get("act_for") in ACT_FOR:
        out.add("key:act-for:" + key["act_for"])
    runtime = m.get("runtime") if isinstance(m.get("runtime"), dict) else {}
    if runtime.get("language") == "node":
        out |= {"runtime:node", "opens:MemoryDenyWriteExecute"}
    for name, word in (("memory_mb", "memory"), ("tasks", "tasks")):
        if _whole(runtime.get(name), MOST_MEMORY_MB if name == "memory_mb" else MOST_TASKS):
            out.add("%s:%d" % (word, runtime[name]))
    if m.get("data_change") == STOPS_OLD:
        out.add("data:stops-old")
    return sorted(out | outside_asks(m) | units_asks(m))


def beyond_api(manifest):
    """What this manifest asks for beyond API access: a list a person can read, empty when it asks for nothing. What
    asks() lists is within it: a package may ask for those, and an administrator approves them."""
    asked = manifest.get("permissions")
    out = [p for p in asked if not (isinstance(p, str) and PERMISSION.match(p))] if isinstance(asked, list) else ["permissions that are not a list"]
    unknown = sorted(set(manifest) - set(MANIFEST_KEYS) - set(OPTIONAL_KEYS))
    return [str(x) for x in out] + ["manifest key %s" % k for k in unknown] + extras_problems(manifest)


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
    form = seal.get("format")
    if type(form) is not int or form not in SEAL_FORMATS:
        raise Refused("seal", "this package's seal is of a format LabLynx OAP Host does not check: %r" % (form,))
    if form == 2 and set(seal) != set(SEAL_KEYS):
        raise Refused("seal", "a format 2 seal carries its format, publisher, key id, algorithm and signature, and nothing else")
    entry = publishers.get(seal.get("key_id"))
    if entry is None:
        raise Refused("seal", "this package is sealed by an unknown publisher")
    signed = raw if form == 1 else statement_of(raw)
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(entry["public_key"])).verify(
            base64.b64decode(seal.get("signature") or "", validate=True), signed)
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


def _sealable(manifest, files_listed):
    """Refuses a whole manifest, files listed, that a package may not have: what sealing checks, in one place."""
    missing = sorted(set(MANIFEST_KEYS) - set(manifest))
    beyond = beyond_api(manifest)
    if missing or beyond:
        raise Refused("seal", "this package cannot be sealed: %s" % ", ".join(["no %s" % m for m in missing] + beyond))
    if manifest["kind"] not in KINDS or not NAME.match(str(manifest["name"])) or not VERSION.match(str(manifest["version"])):
        raise Refused("seal", "this package cannot be sealed: its kind, name or version is not valid")
    listed = manifest["files"]
    if not isinstance(listed, dict) or not listed or not all(isinstance(v, str) and SHA256.match(v) for v in listed.values()):
        raise Refused("seal", "this package cannot be sealed: its manifest lists no files")
    if not all(safe_name(n) for n in listed):
        raise Refused("seal", "this package cannot be sealed: it names a file outside itself")
    if not any(name.startswith(("server/", "browser/")) for name in files_listed):
        raise Refused("seal", "this package cannot be sealed: it has neither server code nor browser files")


def _source_manifest(source):
    try:
        with open(os.path.join(source, "manifest.json"), encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, ValueError) as e:
        raise Refused("seal", "the source has no manifest that can be read: %s" % e)
    if not isinstance(manifest, dict):
        raise Refused("seal", "the source manifest is not a manifest")
    if "files" in manifest:
        raise Refused("seal", "the source manifest must not list its files: sealing writes that list")
    return manifest


def _listed(files):
    return {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())}


def _signed(key_path, manifest, raw):
    """A format 2 seal by a publisher's own key file, over the statement of the manifest's exact bytes."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    signed = statement_of(raw)
    try:
        with open(key_path, encoding="utf-8") as fh:
            key = json.load(fh)
        signature = Ed25519PrivateKey.from_private_bytes(base64.b64decode(key["private_key"])).sign(signed)
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Refused("seal", "the sealing key cannot be read: %s" % e)
    return seal_body(manifest["publisher"], key["key_id"], base64.b64encode(signature).decode())


def _pack(raw, seal_raw, files, out):
    """The package's bytes: the manifest's exact bytes, the seal, and the files, with no owner and no time, so the same
    input always makes the same bytes."""
    members = [("manifest.json", raw), ("seal.json", seal_raw)] + [("files/" + n, d) for n, d in sorted(files.items())]
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with open(out, "wb") as fh:
        fh.write(buffer.getvalue())


def seal(key_path, source, out):
    """Build and seal a package from a source folder in one step: manifest.json without its files key, and the three
    folders. prepare, sign and join do the same in three, so the key never meets the code."""
    manifest = _source_manifest(source)
    files = _source_files(source)
    manifest["files"] = _listed(files)
    _sealable(manifest, files)
    raw = json.dumps(manifest, sort_keys=True).encode()
    _pack(raw, json.dumps(_signed(key_path, manifest, raw)).encode(), files, out)
    return manifest


# ------------------------------------------------------------------------- sealing in three steps
def prepare(source, commit, out, statement_out=None):
    """The first step, where the package is built, with no key: the package checked as sealing checks it, its complete
    manifest written, with every file's fingerprint and the commit it was built from, and the format 2 statement of that
    manifest written beside it (statement_out, or the manifest's name with .statement added)."""
    if not isinstance(commit, str) or not COMMIT.match(commit):
        raise Refused("seal", "the commit must be the 40 lowercase hex digits of the commit the package is built from")
    manifest = _source_manifest(source)
    files = _source_files(source)
    manifest["files"], manifest["source_commit"] = _listed(files), commit
    _sealable(manifest, files)
    raw = json.dumps(manifest, sort_keys=True).encode()
    with open(out, "wb") as fh:
        fh.write(raw)
    with open(statement_out or out + ".statement", "wb") as fh:
        fh.write(statement_of(raw))
    return manifest


def what_it_asks(manifest):
    """What the signer is shown: who publishes it, what it asks for, and how much it holds."""
    lines = ["Publisher: %s" % manifest["publisher"], "Package: %s %s (%s)" % (manifest["name"], manifest["version"], manifest["kind"]),
             "Permissions: %s" % (", ".join(manifest["permissions"]) or "none"), "Also asks for: %s" % (", ".join(asks(manifest)) or "nothing"),
             "Files: %d" % len(manifest["files"]), "Built from commit: %s" % manifest["source_commit"]]
    return lines


def sign(key_path, manifest_path, review, build_record, out):
    """The second step, on the offline machine that holds the key, given the manifest alone. It checks the manifest for
    itself, shows the signer who publishes it and what it asks for, and what the signer relies on, since the code is not
    here to read: the independent review on record and the build record. It signs the format 2 statement of the file's
    exact bytes, which it builds itself."""
    review, build_record = (review or "").strip(), (build_record or "").strip()
    if not review or not build_record:
        raise Refused("seal", "name the independent review and the build record this signature relies on")
    try:
        with open(manifest_path, "rb") as fh:
            raw = fh.read(MAX_META + 1)
        manifest = json.loads(raw) if len(raw) <= MAX_META else None
    except (OSError, ValueError, UnicodeDecodeError):
        manifest = None
    if not isinstance(manifest, dict):
        raise Refused("seal", "that is not a manifest: give the manifest the first step wrote, alone")
    if "files" not in manifest:
        raise Refused("seal", "this manifest lists no files, so the first step did not write it")
    if not isinstance(manifest.get("source_commit"), str) or not COMMIT.match(manifest["source_commit"]):
        raise Refused("seal", "this manifest names no commit it was built from")
    _sealable(manifest, manifest["files"] if isinstance(manifest["files"], dict) else {})
    body = _signed(key_path, manifest, raw)
    for line in what_it_asks(manifest) + ["Independent review: %s" % review, "Build record: %s" % build_record]:
        print(line)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(body))
    return manifest


def join(source, manifest_path, seal_path, out):
    """The third step, back where the code is: the package the Host checks, the manifest's exact bytes included. Every
    file must be the one the manifest lists, and no file may be missing or added."""
    try:
        with open(manifest_path, "rb") as fh:
            raw = fh.read()
        manifest = json.loads(raw)
        with open(seal_path, "rb") as fh:
            seal_raw = fh.read()
        body = json.loads(seal_raw)
        if not isinstance(body, dict):
            raise ValueError("the seal is not one")
    except (OSError, ValueError, UnicodeDecodeError) as e:
        raise Refused("seal", "the manifest or the seal cannot be read: %s" % e)
    listed = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(listed, dict):
        raise Refused("seal", "that manifest lists no files")
    if type(body.get("format")) is not int or body.get("format") not in SEAL_FORMATS or body.get("algorithm") != "ed25519" \
            or (body["format"] == 2 and set(body) != set(SEAL_KEYS)):
        raise Refused("seal", "that is not a seal LabLynx OAP Host checks")
    files = _source_files(source)
    found = _listed(files)
    wrong = sorted(n for n in set(listed) | set(found) if listed.get(n) != found.get(n))
    if wrong:
        raise Refused("seal", "these files are not the ones the manifest lists: %s" % ", ".join(wrong))
    _pack(raw, seal_raw, files, out)
    return manifest
