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
# Keys a manifest may carry or leave out. Each is new since packages were first sealed, so a package without them keeps its
# seal and its meaning. oap_host/package.py reads them the same way, word for word, because the Host checks again.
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
PLATFORM = "lablynx-oap"
HOST = "oap-host"
RESERVED = ("oap-api", "oap-web-apply")
# api:<area>.<read|write>, and app storage's storage:<collection>:<read|write> (3.0.3, D.5805, R3)
PERMISSION = re.compile(r"^(api:[a-z][a-z0-9_]*\.(read|write)|storage:[a-z][a-z0-9_]{0,62}:(read|write))\Z")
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
    """What a package asks for beyond its permissions, as sorted words an administrator approves along with them. The Host's
    oap_host.package.asks says the same of the same manifest."""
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


def check(m):
    """Refuses what LabLynx OAP will not keep, naming what is wrong. Returns the manifest."""
    beyond = sorted(set(m) - set(MANIFEST_KEYS) - set(OPTIONAL_KEYS))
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
    wrong = extras_problems(m)
    if wrong:
        raise refuse("This package's manifest cannot be kept: %s." % "; ".join(wrong))
    return m
