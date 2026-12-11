#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Stage one release image's build context from a commit, with exactly the files on its list (#114 R48 (1), (4); R49).

    image_context.py --repo REPO --boundary BOUNDARY --image PART --out EMPTY_DIR
                     [--commit FULL_SHA] [--base-images build/base-images.json]
                     [--release N.N.N --hold-tool tools/check_platform_holds.py] [--input LISTED_PATH=FILE ...]

BOUNDARY, --base-images and --hold-tool are paths inside REPO, read from the commit, never from the working tree. The
repository must have no uncommitted change. Only the listed files are taken from the commit (git archive), so the build
cannot read a file that is not on the list: the image engine is pointed at EMPTY_DIR, never at the repository. With
--release and an image marked strip_holds, held work is taken out HERE, before any layer exists, so no layer of the
image ever holds it (the old images copied it in and removed it in a later layer, which R48 (4) forbids). Writes
EMPTY_DIR/context-manifest.json: the commit, the boundary's SHA-256, and each staged file's SHA-256. --input replaces a
listed file the image's list names under "inputs" with a recorded input (the Host's runner digests, which the build
writes after it pushes the runners); a release must supply every one, and each is recorded. Exit 2 if refused."""
import argparse, io, json, os, shutil, subprocess, sys, tarfile, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import imagelib as L


def release_flag_text(dev):
    """The staged release image's oap/release_flag.txt (#103 R93 (1); D.3992): the development file's own copyright and
    licence lines, a line saying who wrote the word, and the word release."""
    head = [x for x in dev.splitlines() if x.startswith(("# SPDX-License-Identifier:", "# Copyright"))]
    return "\n".join(head + ["# release: tools/release/image_context.py wrote this word when it staged this release "
                              "image (#103 R93 (1)).", "release"]) + "\n"


def git(repo, *args, binary=False):
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if p.returncode != 0:
        raise L.Refused("git %s failed: %s" % (" ".join(args), p.stderr.decode(errors="replace").strip()))
    return p.stdout if binary else p.stdout.decode()


def from_commit(repo, commit, paths, dest):
    data = git(repo, "archive", "--format=tar", commit, "--", *paths, binary=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        for m in t.getmembers():
            if m.issym() or m.islnk():
                raise L.Refused("%s is a link in the commit; a release context takes no links" % m.name)
            if m.isfile():
                if not L.plain(m.name):
                    continue
                target = os.path.join(dest, m.name)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as fh:
                    fh.write(t.extractfile(m).read())
                os.chmod(target, 0o755 if m.mode & 0o111 else 0o644)


def show(repo, commit, path):
    return git(repo, "show", "%s:%s" % (commit, path), binary=True)


def stage(repo, boundary, image, out, commit=None, base_images="build/base-images.json", release=None, hold_tool=None,
          inputs=None):
    commit = commit or git(repo, "rev-parse", "HEAD").strip()
    if len(commit) != 40:
        raise L.Refused("the commit must be a full 40-character commit, not %r" % commit)
    if git(repo, "status", "--porcelain", "--untracked-files=no").strip():
        raise L.Refused("%s has uncommitted changes; a release context is staged only from a clean commit (R49 (1))" % repo)
    if os.path.exists(out) and os.listdir(out):
        raise L.Refused("%s is not empty" % out)
    os.makedirs(out, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="imgctx-")
    try:
        bpath = os.path.join(tmp, "boundary.json")
        with open(bpath, "wb") as fh:
            fh.write(show(repo, commit, boundary))
        b, imgs = L.load_images(bpath)
        if image not in imgs:
            raise L.Refused("%s has no list for image %s" % (boundary, image))
        spec = imgs[image]
        tracked = set(git(repo, "ls-tree", "-r", "--name-only", commit).splitlines())
        missing = [f for f in spec["files"] if f not in tracked]
        if missing:
            raise L.Refused("image %s lists files the commit does not have: %s" % (image, ", ".join(missing)))
        bases = json.loads(show(repo, commit, base_images))
        bad = L.dockerfile_reasons(image, spec, show(repo, commit, spec["dockerfile"]).decode(), bases)
        if bad:
            raise L.Refused("; ".join(bad))
        from_commit(repo, commit, spec["files"], out)
        inputs = dict(inputs or {})
        for rel in inputs:
            if rel not in spec.get("inputs", []):
                raise L.Refused("image %s takes no recorded input for %s" % (image, rel))
        if release:
            lacking = [rel for rel in spec.get("inputs", []) if rel not in inputs]
            if lacking:
                raise L.Refused("a release of image %s needs its recorded inputs: %s" % (image, ", ".join(lacking)))
        recorded = {}
        for rel, src in sorted(inputs.items()):
            with open(src, "rb") as fh:
                data = fh.read()
            with open(os.path.join(out, rel), "wb") as fh:
                fh.write(data)
            recorded[rel] = L.sha256_bytes(data)
        flag = os.path.join(out, "oap", "release_flag.txt")
        if release and os.path.exists(flag):
            with open(flag, encoding="utf-8") as fh:           # read BEFORE opening it to write, which empties it (D.3992)
                dev = fh.read()
            with open(flag, "w", encoding="utf-8") as fh:      # #103 R93 (1): a release image knows it is one
                fh.write(release_flag_text(dev))
        markers, removed = [], []
        if release and spec.get("strip_holds"):
            if not hold_tool:
                raise L.Refused("image %s strips held work in a release; name the hold tool (--hold-tool)" % image)
            tool = os.path.join(tmp, "holds.py")
            with open(tool, "wb") as fh:
                fh.write(show(repo, commit, hold_tool))
            before = set(walk(out))
            p = subprocess.run([sys.executable, "-I", tool, out, "--boundary", bpath, "--strip", "--version", release],
                               capture_output=True, text=True)
            if p.returncode != 0:
                raise L.Refused("held work could not be taken out: %s" % (p.stdout + p.stderr).strip())
            removed = sorted(before - set(walk(out)))
            markers = sorted({h.get("marker") for h in (b.get("held_back") or {}).values() if h.get("marker")})
        files = {}
        for rel in sorted(walk(out)):
            with open(os.path.join(out, rel), "rb") as fh:
                files[rel] = L.sha256_bytes(fh.read())
        man = {"image": image, "record": spec["record"], "commit": commit,
               "boundary": boundary, "boundary_sha256": L.sha256_bytes(show(repo, commit, boundary)),
               "release": release or "", "recorded_inputs": recorded, "removed_held_files": removed, "held_markers": markers,
               "spec": spec, "files": files}
        with open(os.path.join(out, "context-manifest.json"), "w", encoding="utf-8") as fh:
            json.dump(man, fh, indent=1, sort_keys=True)
        return man
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def walk(root):
    for dp, dn, fn in os.walk(root):
        for f in fn:
            rel = os.path.relpath(os.path.join(dp, f), root).replace(os.sep, "/")
            if rel != "context-manifest.json":
                yield rel


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--boundary", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--commit")
    ap.add_argument("--base-images", default="build/base-images.json")
    ap.add_argument("--release")
    ap.add_argument("--hold-tool")
    ap.add_argument("--input", action="append", default=[], help="LISTED_PATH=FILE, a recorded input")
    a = ap.parse_args(argv)
    try:
        inputs = {}
        for x in a.input:
            if "=" not in x:
                raise L.Refused("--input is LISTED_PATH=FILE")
            k, v = x.split("=", 1)
            inputs[k] = v
        m = stage(a.repo, a.boundary, a.image, a.out, a.commit, a.base_images, a.release, a.hold_tool, inputs)
    except L.Refused as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 2
    print("staged %s: %d files from %s%s" % (a.image, len(m["files"]), m["commit"][:12],
                                             (", %d held files taken out" % len(m["removed_held_files"])) if m["removed_held_files"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
