#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TOUCHES NO LIVE SYSTEM. Reads one local Git checkout and a finished build's record files; writes one file, or nothing.
"""LabLynx OAP's release record (#111 R67 (1) (a), R73 (1); #114 R52 (4); #103 R93 (12); work list D.4124).

    oap_record.py make --platform DIR --platform-commit SHA --job-record OUT/build-job-record.json
                       --digests OUT/image-digests.json --version X.Y.Z [--starting-version X.Y.Z ...]
                       (--out FILE | --dry-run) [--expect HEX]
    oap_record.py fingerprint FILE

WHAT IT IS. The one sealed record of LabLynx OAP's own build inputs and fixed build results, all from this repository at
one commit and from locked outside inputs (R67 (1) (a)): its version; the full commit; its boundary file and image file
lists; the builders (each image's Dockerfile); the build settings (build/images.json, the build command's fixed options);
the locked packages and the release tools; the locked base images, by digest; the removal step for #123 (the hold tool,
the held work it takes out and the images it takes it out of); the exact digest of each OAP image (the API, the worker,
LabLynx OAP Admin, the Host, the two runners, the gateway and the database, with the database's PostgreSQL version
(#114 R48 (3), work list D.4134)); the database structure version and the changes it makes to data (every migration, by
fingerprint); OAP's own build record (what each image was built from); each supported starting version of LabLynx OAP;
and its component list, made from those locked inputs alone, so a restart of the same attempt makes the same list.

WHAT IT NEVER HOLDS. Anything from LabLynx.One 3's commit or files: no 3 commit, no shared build ID, no front image, no 3
image (the runners, the gateway and the database are LabLynx OAP's, built from this repository alone, #114 R48 (3): the
Platform and 3 ship separately, so 3's stack record names them by digest as OAP's, D.4134), no Core or app version
and no pair list. No specification, AI model, scan or check result: those stay in the Studio's release record, so a
record sealed for testing and the one sealed at the press are the same bytes (#114 R52 (4) step (4)). No time. No image
tag: every image, base images included, is named by digest. Two builds from the same Platform commit that pushed the
same OAP digests give the same record, whatever LabLynx.One 3 commit they were built with.

THE FINGERPRINT is the SHA-256 of the record's exact bytes, as the Host computes a manifest's (oap_host/package.py
fingerprint). The record carries a name and a version, so seal format 2's statement can be built from it.

WHAT IT REFUSES (exit 2, nothing written): a short or unknown commit; a checkout with a remote that is not
LabLynx/LabLynx-One-3-Platform, or with none; a version that is not exact or is not the one the commit states (oap/__init__.py
and pyproject.toml); a starting version that is not exact or not below the version; a build that was a dry run, failed,
pushed nothing or was made from another Platform commit or for another OAP version; a missing or unpushed OAP image, one
whose digest the build's own record does not agree with, one not tagged with the commit's own build ID, or one built
from another commit; a boundary file that does not mark an OAP image as OAP's record; a lock line that is not
name==version; and any value from 3's build, or any tagged image reference, anywhere in the finished record."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

NAME = "lablynx-oap"
KIND = "lablynx-oap-release-record"
REPOSITORY = "LabLynx/LabLynx-One-3-Platform"
# R67 (1) (a) and #114 R48 (3) (D.4134): the API, the worker, LabLynx OAP Admin, the Host, the runners, the gateway, the database
OAP_IMAGES = ("api", "worker", "admin", "host", "runner-python", "runner-node", "gateway", "db")
RUNNERS = ("runner-python", "runner-node")              # tagged by their own files (ctx-<16 hex>), and reused when already pushed
CONTENT_TAG = re.compile(r"^ctx-[0-9a-f]{16}$")
PREFIX = "lablynx/lablynxone-"
BOUNDARY = "build/boundary.oap.json"
IMAGES_FILE = "build/images.json"
BASES_FILE = "build/base-images.json"
MIGRATIONS = "oap/migrations"
VERSION_FILES = ("oap/__init__.py", "pyproject.toml")
HOLD_TOOL = "tools/check_platform_holds.py"
TOOLS = ("tools/release/image_context.py", "tools/release/layer_check.py", "tools/release/imagelib.py", HOLD_TOOL)
BUILD_COMMAND = ["build", "--no-cache", "--pull", "-f", "<dockerfile>", "<staged context>"]
FROM_BUILD = ("files_sha256", "files", "boundary_sha256", "base_layers", "layers")   # build-job-record parts: what from what
SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
FULLSHA = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
TAGGED_REF = re.compile(r"^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
LOCK_LINE = re.compile(r"^([A-Za-z0-9._-]+)==([A-Za-z0-9.+!_-]+)$")


class Refused(Exception):
    """A rule stopped the record. The message says which one, in plain words."""


# ---------------------------------------------------------------- reading
def _git(repo, *args):
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if p.returncode != 0:
        raise Refused("git %s failed in %s: %s" % (" ".join(args[:2]), repo, p.stderr.decode("utf-8", "replace").strip()[-300:]))
    return p.stdout


def show(repo, commit, path):
    return _git(repo, "show", "%s:%s" % (commit, path))


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fingerprint(raw):
    """The manifest fingerprint: the SHA-256 of the record's exact bytes, lowercase hex (oap_host/package.py)."""
    return _sha(raw)


def canonical(record):
    return (json.dumps(record, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def semver(v, what):
    if not isinstance(v, str) or not SEMVER.match(v):
        raise Refused("%s %r is not an exact version (X.Y.Z, no range, no wildcard)" % (what, v))
    return tuple(int(x) for x in v.split("."))


def _json_file(path, what):
    try:
        with open(path, "rb") as fh:
            return json.loads(fh.read())
    except (OSError, ValueError) as e:
        raise Refused("the %s %s cannot be read: %s" % (what, path, e))


def _commit(repo, commit):
    if not FULLSHA.match(str(commit or "")):
        raise Refused("the Platform commit must be a full 40-character commit, not %r" % (commit,))
    if subprocess.run(["git", "-C", repo, "cat-file", "-e", commit + "^{commit}"], capture_output=True).returncode != 0:
        raise Refused("the Platform commit %s is not in %s" % (commit[:12], repo))
    return commit


def _remote_path(url):
    u = url.strip()
    m = re.match(r"^[\w.-]+@([\w.-]+):(.+)$", u) or re.match(r"^(?:https|ssh|git)://(?:[^@/]*@)?([\w.-]+)(?::\d+)?/(.+)$", u)
    if not m:
        return None
    if re.match(r"^https?://[^/@]*:[^/@]*@", u):
        raise Refused("a remote address carries a password; refused")
    path = m.group(2).strip("/")
    return path[:-4] if path.endswith(".git") else path


def guard_repo(repo):
    """Every remote of the checkout is LabLynx-One-3-Platform (any approved host alias), and there is at least one."""
    lines = [x.split() for x in _git(repo, "remote", "-v").decode().splitlines() if x.strip()]
    if not lines:
        raise Refused("%s has no remote, so its origin cannot be checked" % repo)
    for parts in lines:
        if _remote_path(parts[1]) != REPOSITORY:
            raise Refused("remote %s (%s) is not %s; LabLynx OAP's record is made only from its own repository"
                          % (parts[0], parts[1], REPOSITORY))


# ---------------------------------------------------------------- the parts
def _versions(repo, commit, version):
    init = show(repo, commit, VERSION_FILES[0]).decode("utf-8")
    m = re.search(r'^__version__\s*=\s*"([^"]+)"', init, re.M)
    if not m or m.group(1) != version:
        raise Refused("the commit says LabLynx OAP %s in %s, not %s" % (m.group(1) if m else "nothing", VERSION_FILES[0], version))
    m = re.search(r'^version\s*=\s*"([^"]+)"', show(repo, commit, VERSION_FILES[1]).decode("utf-8"), re.M)
    if not m or m.group(1) != version:
        raise Refused("the commit says LabLynx OAP %s in %s, not %s" % (m.group(1) if m else "nothing", VERSION_FILES[1], version))


def _build(job, digests, commit, version):
    """{part: (digest, the build record's entry)} for OAP's images, checked against the build's own record."""
    if job.get("job") != "build_job" or job.get("dry_run") is not False or job.get("engine") == "dry-run":
        raise Refused("the build record is a dry run's or not a build job's; only a build that pushed its images counts")
    if job.get("result") != "passed and pushed" or job.get("failures"):
        raise Refused("the build did not pass and push (%r); its digests are never used" % job.get("result"))
    if (job.get("platform") or {}).get("commit") != commit:
        raise Refused("the build was made from another Platform commit than the one named here")
    if job.get("oap_version") != version:
        raise Refused("the build says LabLynx OAP %r, not %s" % (job.get("oap_version"), version))
    out = {}
    for part in OAP_IMAGES:
        d, j = digests.get(part), (job.get("parts") or {}).get(part)
        if not d or not j:
            raise Refused("the build has no %s image" % part)
        if part in RUNNERS and all(x.get("reused") is True and x.get("pushed") is False for x in (d, j)):
            pass                # a runner's content tag already in the registry is that image for good (build_job.py)
        elif d.get("pushed") is not True or j.get("pushed") is not True:
            raise Refused("%s was not pushed by that build (a dry run's digests are never recorded)" % part)
        if not DIGEST.match(str(d.get("digest", ""))):
            raise Refused("%s has no registry digest (%r)" % (part, d.get("digest")))
        if d["digest"] != j.get("digest"):
            raise Refused("%s's digest differs between image-digests.json and the build's own record" % part)
        if d.get("image") != PREFIX + part:
            raise Refused("%s is recorded as image %r, not %s" % (part, d.get("image"), PREFIX + part))
        if part in RUNNERS:
            if not CONTENT_TAG.match(str(d.get("tag"))) or j.get("tag") != d.get("tag"):
                raise Refused("%s must carry its own content tag (ctx-<16 hex>), not %r" % (part, d.get("tag")))
        elif d.get("tag") != commit[:12] or j.get("tag") != commit[:12]:
            raise Refused("%s must carry the Platform commit's own build ID %s, not %r" % (part, commit[:12], d.get("tag")))
        if j.get("repository") not in (None, "platform") or j.get("commit") not in (None, commit):
            raise Refused("%s was built from another repository or commit" % part)
        missing = [k for k in FROM_BUILD if k not in j]
        if missing:
            raise Refused("the build's record of %s lacks %s" % (part, ", ".join(missing)))
        out[part] = (d["digest"], j)
    return out


def _postgres_version(bases):
    """The database image's PostgreSQL version, from its pinned base (D.4134: the database is OAP's image)."""
    ref = str((bases.get("postgres") or {}).get("ref") or "")
    m = re.match(r"^postgres:(\d+\.\d+)(-|$)", ref)
    if not m:
        raise Refused("%s names no exact PostgreSQL version for the database image (%r)" % (BASES_FILE, ref))
    return m.group(1)


def _locked(repo, commit, path):
    pins = {}
    for line in show(repo, commit, path).decode("utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        m = LOCK_LINE.match(line.split(";")[0].strip())
        if not m:
            raise Refused("lock line %r in %s is not name==version" % (line, path))
        pins[m.group(1)] = m.group(2)
    return pins


def _migrations(repo, commit):
    names = sorted(n for n in _git(repo, "ls-tree", "--name-only", commit, MIGRATIONS + "/").decode().split()
                   if re.match(r"^\d{4}_[a-z0-9_]+\.sql$", os.path.basename(n)))
    if not names:
        raise Refused("the Platform commit has no migrations, so the database structure version is unknown")
    rows = [{"name": os.path.basename(n), "sha256": _sha(show(repo, commit, n))} for n in names]
    return max(int(r["name"][:4]) for r in rows), rows


def _vendored(repo, commit, files_of):
    """[(name, version, parts)] of each vendored folder (a vendor.json beside <name>-<version>/) an OAP image holds."""
    out = []
    for path in sorted(x for x in _git(repo, "ls-tree", "-r", "--name-only", commit).decode().splitlines()
                       if os.path.basename(x) == "vendor.json"):
        v = json.loads(show(repo, commit, path))
        folder = "%s/%s-%s/" % (os.path.dirname(path), v.get("name"), v.get("version"))
        parts = sorted(p for p, files in files_of.items() if any(f.startswith(folder) for f in files))
        if parts:
            out.append((v["name"], v["version"], parts))
    return out


def no_tags(node, where="record"):
    if isinstance(node, dict):
        for k, v in node.items():
            no_tags(v, "%s.%s" % (where, k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            no_tags(v, "%s[%d]" % (where, i))
    elif isinstance(node, str) and TAGGED_REF.match(node) and not DIGEST.match(node):
        raise Refused("%s holds the tagged image reference %r; a sealed record names images by digest only" % (where, node))


def nothing_from_3(raw, job):
    """R67 (1) (a): no 3 commit and no shared build ID anywhere in the record's bytes."""
    text = raw.decode("ascii")
    for what, value in (("LabLynx.One 3's commit", (job.get("products") or {}).get("commit")),
                        ("the shared build ID", job.get("shared_build_id"))):
        if isinstance(value, str) and len(value) >= 12 and (value in text or value[:12] in text):
            raise Refused("the record holds %s (%s); LabLynx OAP's record holds nothing from 3" % (what, value[:12]))
    for name in sorted(set(re.findall(re.escape(PREFIX) + r"[a-z0-9-]+", text))):
        if name[len(PREFIX):] not in OAP_IMAGES:
            raise Refused("the record names the image %s, which is not one of LabLynx OAP's images" % name)


# ---------------------------------------------------------------- the record
def make(a):
    """(bytes, record). Raises Refused at the first rule that fails."""
    commit = _commit(a.platform, a.platform_commit)
    guard_repo(a.platform)
    semver(a.version, "the LabLynx OAP version")
    _versions(a.platform, commit, a.version)
    starting = sorted(set(a.starting_version or []), key=lambda v: semver(v, "a starting version"))
    for v in starting:
        if semver(v, "a starting version") >= semver(a.version, "the version"):
            raise Refused("starting version %s is not below %s" % (v, a.version))
    job = _json_file(a.job_record, "build record")
    digests = _json_file(a.digests, "image digests")
    built = _build(job, digests, commit, a.version)
    braw = show(a.platform, commit, BOUNDARY)
    boundary = json.loads(braw)
    images_spec = boundary.get("images") or {}
    bases = json.loads(show(a.platform, commit, BASES_FILE)).get("images") or {}
    iraw = show(a.platform, commit, IMAGES_FILE)
    images_file = json.loads(iraw).get("parts") or {}
    builders, base_used, locks, files_of = {}, {}, {}, {}
    for part in OAP_IMAGES:
        spec = images_spec.get(part)
        if not spec or spec.get("record") != "oap":
            raise Refused("the boundary file does not list %s as one of LabLynx OAP's images" % part)
        if (images_file.get(part) or {}).get("dockerfile") != spec.get("dockerfile"):
            raise Refused("build/images.json and the boundary file name different Dockerfiles for %s" % part)
        builders[part] = {"path": spec["dockerfile"], "sha256": _sha(show(a.platform, commit, spec["dockerfile"]))}
        for b in spec.get("bases") or []:
            if not DIGEST.match(str((bases.get(b) or {}).get("digest", ""))):
                raise Refused("base image %s of %s is not pinned by digest in %s" % (b, part, BASES_FILE))
            base_used.setdefault(b, set()).add(part)
        if spec.get("lock"):
            locks.setdefault(spec["lock"], set()).add(part)
        files_of[part] = spec.get("files") or []
    base_images = {}
    for b, parts in sorted(base_used.items()):
        ref = str(bases[b].get("ref") or "")
        repo_name, _sep, tag = ref.partition(":")
        m = re.match(r"^(\d+(?:\.\d+)*)", tag)
        base_images[b] = {"repository": repo_name, "version": m.group(1) if m else "", "digest": bases[b]["digest"],
                          "images": sorted(parts)}
    locked = {}
    components = set()
    for path, parts in sorted(locks.items()):
        pins = _locked(a.platform, commit, path)
        locked[path] = {"sha256": _sha(show(a.platform, commit, path)), "packages": len(pins), "images": sorted(parts)}
        for n, v in pins.items():
            components.add(("python", n, v, tuple(sorted(parts))))
    for b, info in base_images.items():
        components.add(("base-image", info["repository"], info["version"] or info["digest"], tuple(info["images"])))
    for n, v, parts in _vendored(a.platform, commit, files_of):
        components.add(("vendored", n, v, tuple(parts)))
    merged = {}
    for kind, n, v, parts in components:
        merged.setdefault((kind, n, v), set()).update(parts)
    held = boundary.get("held_back") or {}
    structure, migrations = _migrations(a.platform, commit)
    record = {
        "format": 1, "kind": KIND, "name": NAME, "version": a.version,
        "platform": {"repository": REPOSITORY, "commit": commit},
        "boundary": {"path": BOUNDARY, "fingerprint": _sha(braw), "file": boundary},
        "builders": builders,
        "build_settings": {"images_file": {"path": IMAGES_FILE, "fingerprint": _sha(iraw)}, "command": BUILD_COMMAND,
                           "context": "each image's listed files only, staged from the commit by tools/release/image_context.py "
                                      "--release %s" % a.version},
        "locked_packages": locked,
        "tools": {t: _sha(show(a.platform, commit, t)) for t in TOOLS},
        "base_images": {b: {k: v for k, v in info.items() if k != "version"} for b, info in base_images.items()},
        "held_work_removal": {"tool": HOLD_TOOL, "held": [{"id": k, "marker": v.get("marker", "")}
                                                          for k, v in sorted(held.items())],
                              "images": sorted(p for p in OAP_IMAGES if images_spec[p].get("strip_holds"))},
        "images": {p: {"image": PREFIX + p, "digest": built[p][0]} for p in OAP_IMAGES},
        "database": {"postgresql": _postgres_version(bases), "structure_version": structure, "migrations": migrations},
        "build_record": {p: {"from": {k: built[p][1][k] for k in FROM_BUILD}, "built": built[p][0]} for p in OAP_IMAGES},
        "starting_versions": starting,
        "components": [{"kind": k, "name": n, "version": v, "images": sorted(p)} for (k, n, v), p in sorted(merged.items())],
    }
    no_tags(record)
    raw = canonical(record)
    nothing_from_3(raw, job)
    if a.expect and fingerprint(raw) != a.expect:
        raise Refused("the record made now has fingerprint %s, not the expected %s: its content changed" % (fingerprint(raw), a.expect))
    return raw, record


def die(msg):
    print("REFUSED: " + msg, file=sys.stderr)
    sys.exit(2)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="action", required=True)
    m = sub.add_parser("make")
    for k in ("platform", "platform-commit", "job-record", "digests", "version"):
        m.add_argument("--" + k, required=True)
    m.add_argument("--starting-version", action="append", default=[])
    m.add_argument("--out")
    m.add_argument("--dry-run", action="store_true", help="print the record and its fingerprint; write nothing")
    m.add_argument("--expect", help="refuse unless the record's fingerprint is this one")
    f = sub.add_parser("fingerprint")
    f.add_argument("file")
    a = ap.parse_args(argv)
    if a.action == "fingerprint":
        with open(a.file, "rb") as fh:
            print(fingerprint(fh.read()))
        return 0
    if not a.dry_run and not a.out:
        die("give --out FILE, or --dry-run to print the record without writing")
    if a.expect and not HEX64.match(a.expect):
        die("--expect is a fingerprint: 64 lowercase hex digits")
    try:
        raw, rec = make(a)
    except Refused as e:
        die(str(e))
    except (KeyError, ValueError, TypeError, UnicodeDecodeError) as e:
        die("an input is not in the form this tool reads: %s" % e)
    if a.dry_run:
        sys.stdout.write(raw.decode("ascii"))
        print("DRY RUN: nothing written; fingerprint %s" % fingerprint(raw))
        return 0
    if os.path.exists(a.out):
        with open(a.out, "rb") as fh:
            if fh.read() != raw:
                die("%s already holds a different record; a record is never overwritten" % a.out)
    with open(a.out, "wb") as fh:
        fh.write(raw)
    print("LabLynx OAP release record %s %s written: %s (fingerprint %s; Platform %s)" % (
        NAME, rec["version"], a.out, fingerprint(raw), rec["platform"]["commit"][:12]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
