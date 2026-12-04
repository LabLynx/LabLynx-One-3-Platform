#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (temporary folders and Git repositories it makes itself; no image engine, no network, no server)
"""Tests for the release image tools (#114 R48, R49, R53): imagelib.py, image_context.py, layer_check.py.

    python3 -I tests/release/test_images.py            (LabLynx-One-3-Products)
    python3 -I tools/release/test_images.py            (LabLynx-One-3-Platform)

  real       every image list in this repository's boundary files loads, names only committed files the boundary lets
             ship, and agrees with its Dockerfile; each real image's context is staged from a clean clone of HEAD and
             passes the context check
  bites      made-up repositories, contexts and image archives (built here as an image engine's save writes them) that
             must be refused: an uncommitted change, a migration tool on a list, COPY of the whole repository, an
             unpinned base, ADD, a file added, changed or removed after staging, a key, a 2.x setting or driver import in a
             listed file, an extra file in an image layer, a changed listed file, a migration tool deleted in a later
             layer (still refused), a 2.x driver package or one the lock does not name, a key file, a private key in a
             base layer, a listed file whited out of the final image, and an image with no recorded base layer
  passes     the matching good cases pass, and a link to a Swarm secret is not taken for a key"""
import hashlib, io, json, os, shutil, subprocess, sys, tarfile, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if os.path.isfile(os.path.join(HERE, "imagelib.py")):                       # Platform: tools/release/
    TOOLS = HERE
    REPO = os.path.dirname(os.path.dirname(HERE))
    BOUNDARIES = ["build/boundary.oap.json"]
else:                                                                       # Products: tests/release/
    REPO = os.path.dirname(os.path.dirname(HERE))
    TOOLS = os.path.join(REPO, "build", "tools", "release")
    BOUNDARIES = ["build/release/boundary.3.json", "build/release/boundary.license-server.json"]
sys.path.insert(0, TOOLS)
import imagelib as L  # noqa: E402

def imported_files(path, src, pkgs):
    """The modules a Python file imports from its own packages (pkgs), as (module.py, module/__init__.py) pairs.
    Imports anywhere in the file count, inside functions too. A name that is an attribute rather than a module gives
    a pair no repository file matches; callers keep only pairs that name a committed file."""
    import ast
    here = path.split("/")[:-1]
    out = []

    def pair(parts):
        p = "/".join(parts)
        return (p + ".py", p + "/__init__.py")

    for node in ast.walk(ast.parse(src, path)):
        if isinstance(node, ast.Import):
            for a in node.names:
                parts = a.name.split(".")
                if parts[0] in pkgs:
                    out += [pair(parts[:i]) for i in range(1, len(parts) + 1)]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = here[:len(here) - (node.level - 1)] if node.level > 1 else list(here)
            elif node.module and node.module.split(".")[0] in pkgs:
                base = []
            else:
                continue
            mod = base + (node.module.split(".") if node.module else [])
            if node.module:
                out += [pair(mod[:i]) for i in range(len(base) + 1, len(mod) + 1)]
            out += [pair(mod + [a.name]) for a in node.names if a.name != "*"]
    return out


def start_programs(dockerfile):
    """The first word of each ENTRYPOINT and CMD (JSON or shell form), outside HEALTHCHECK lines."""
    out = []
    for line in dockerfile.splitlines():
        w = line.strip().split(None, 1)
        if len(w) == 2 and w[0] in ("ENTRYPOINT", "CMD"):
            arg = w[1].strip()
            first = json.loads(arg)[0] if arg.startswith("[") else arg.split()[0]
            out.append(first)
    return out


CTX_TOOL = os.path.join(TOOLS, "image_context.py")
LAYER_TOOL = os.path.join(TOOLS, "layer_check.py")
ID = ["-c", "user.name=test", "-c", "user.email=test@example.invalid"]
PY = "python-platform"
BASES = {"images": {PY: {"ref": "python:3.14.10-slim-trixie", "digest": "sha256:" + "a" * 64}}}
FROM = "FROM python:3.14.10-slim-trixie@sha256:" + "a" * 64


def readb(path):
    with open(path, "rb") as fh:
        return fh.read()


def readj(path):
    return json.loads(readb(path))


def run(*cmd, cwd=None):
    return subprocess.run(list(cmd), capture_output=True, text=True, cwd=cwd)


def base_images_for(repo, name, spec):
    for p in ("license-server/build/base-images.json", "build/base-images.json"):
        if spec["dockerfile"].startswith("license-server/") != p.startswith("license-server/"):
            continue
        if os.path.isfile(os.path.join(repo, p)):
            return p
    return "build/base-images.json"


# Key-shaped text is built here from pieces, so no key-shaped text is stored in this file.
FAKE_BEGIN = "-----" + "BEGIN"
FAKE_END = "-----" + "END"


def fake_key(kind="RSA PRIVATE KEY", lines=3):
    """A made-up, complete, real-looking key block, built from pieces so no key-shaped text is stored."""
    import base64
    body = base64.b64encode(bytes((i * 37 + 11) % 256 for i in range(48 * lines))).decode()
    wrapped = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return "%s %s-----\n%s\n%s %s-----\n" % (FAKE_BEGIN, kind, wrapped, FAKE_END, kind)


class Fake:
    """A made-up repository with one image, app, built from app/ and a lock."""

    def __init__(self, tmp, dockerfile=None, files=None, spec=None):
        self.repo = os.path.join(tmp, "repo")
        os.makedirs(os.path.join(self.repo, "app"))
        os.makedirs(os.path.join(self.repo, "build", "app"))
        self.w("app/main.py", "print('hello')\n")
        self.w("app/util.py", "X = 1\n")
        self.w("requirements.lock", "fastapi==0.162.0\nstarlette==1.10.0\n")
        self.w("build/base-images.json", json.dumps(BASES))
        self.w("build/app/Dockerfile", dockerfile or (FROM + "\nCOPY requirements.lock /tmp/requirements.txt\n"
                                                     "RUN true\nCOPY app/ /opt/lablynx/app/\n"))
        for k, v in (files or {}).items():
            self.w(k, v)
        self.spec = spec or {"record": "stack", "dockerfile": "build/app/Dockerfile", "bases": [PY],
                             "lock": "requirements.lock",
                             "files": ["build/app/Dockerfile", "requirements.lock", "app/main.py", "app/util.py"],
                             "copies": [{"from": "requirements.lock", "to": "/tmp/requirements.txt"},
                                        {"from": "app/", "to": "/opt/lablynx/app/"}],
                             "made": ["/opt/lablynx/venv/"]}
        self.w("boundary.json", json.dumps({"images": {"app": self.spec}}))
        run("git", "init", "-q", self.repo)
        run("git", *ID, "-C", self.repo, "add", "-A")
        run("git", *ID, "-C", self.repo, "commit", "-q", "-m", "x")

    def w(self, rel, text):
        p = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)

    def stage(self, out, **kw):
        cmd = [sys.executable, "-I", CTX_TOOL, "--repo", self.repo, "--boundary", "boundary.json", "--image", "app",
               "--out", out]
        for k, v in kw.items():
            cmd += ["--" + k.replace("_", "-"), v]
        return run(*cmd)


def layer(entries):
    """entries: [(path, bytes) | (path, ('link', target))] -> (tar bytes, diff_id)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for path, val in entries:
            ti = tarfile.TarInfo(path.lstrip("/"))
            if isinstance(val, tuple):
                ti.type, ti.linkname = tarfile.SYMTYPE, val[1]
                t.addfile(ti)
            else:
                ti.size = len(val)
                t.addfile(ti, io.BytesIO(val))
    raw = buf.getvalue()
    return raw, "sha256:" + hashlib.sha256(raw).hexdigest()


def image_tar(path, layers):
    raws = [layer(e) for e in layers]
    cfg = json.dumps({"rootfs": {"type": "layers", "diff_ids": [d for _, d in raws]}}).encode()
    with tarfile.open(path, "w") as t:
        def add(name, data):
            ti = tarfile.TarInfo(name); ti.size = len(data); t.addfile(ti, io.BytesIO(data))
        add("config.json", cfg)
        names = []
        for i, (raw, _) in enumerate(raws):
            add("layer%d/layer.tar" % i, raw); names.append("layer%d/layer.tar" % i)
        add("manifest.json", json.dumps([{"Config": "config.json", "Layers": names}]).encode())
    return [d for _, d in raws]


BASE_LAYER = [("/usr/bin/python3", b"\x7fELF"), ("/etc/os-release", b"ID=debian\n")]


def dist(name, ver):
    return ("/opt/lablynx/venv/lib/python3.14/site-packages/%s-%s.dist-info/METADATA" % (name, ver),
            ("Metadata-Version: 2.1\nName: %s\nVersion: %s\n" % (name, ver)).encode())


def good_layers(ctx):
    files = readj(os.path.join(ctx, "context-manifest.json"))["files"]
    rd = lambda r: readb(os.path.join(ctx, r))  # noqa: E731
    return [BASE_LAYER,
            [("/tmp/requirements.txt", rd("requirements.lock"))],
            [dist("fastapi", "0.162.0"), dist("starlette", "1.10.0"), ("/tmp/.wh.requirements.txt", b""),
             ("/usr/lib/x86_64-linux-gnu/libz.so.1", b"\x7fELF updated")],
            [("/opt/lablynx/app/main.py", rd("app/main.py")), ("/opt/lablynx/app/util.py", rd("app/util.py"))]], files


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="imgtest-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ctx(self, fake=None):
        fake = fake or Fake(self.tmp)
        out = os.path.join(self.tmp, "ctx")
        p = fake.stage(out)
        self.assertEqual(p.returncode, 0, p.stderr)
        return fake, out

    def check(self, ctx, layers=None, base=None):
        cmd = [sys.executable, "-I", LAYER_TOOL, "--context", ctx]
        if layers is not None:
            t = os.path.join(self.tmp, "img.tar")
            ids = image_tar(t, layers)
            b = os.path.join(self.tmp, "base.txt")
            with open(b, "w") as fh:
                fh.write("\n".join(base if base is not None else ids[:1]) + "\n")
            cmd += ["--image-tar", t, "--base-layers", b]
        return run(*cmd)

    def refused(self, p, words):
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn(words, p.stderr)


class Real(Base):
    def test_real_lists(self):
        tracked = set(run("git", "-C", REPO, "ls-files").stdout.split())
        n = 0
        for bpath in BOUNDARIES:
            b, imgs = L.load_images(os.path.join(REPO, bpath))
            for name, spec in imgs.items():
                n += 1
                for f in spec["files"]:
                    self.assertIn(f, tracked, "%s: %s is not committed" % (name, f))
                bi = readj(os.path.join(REPO, base_images_for(REPO, name, spec)))
                text = readb(os.path.join(REPO, spec["dockerfile"])).decode()
                self.assertEqual(L.dockerfile_reasons(name, spec, text, bi), [])
        self.assertGreater(n, 0)

    def test_real_lists_take_every_file_of_a_copied_folder(self):
        # 2026-12-03: 33 Platform files written after the lists were approved (oap/db/lockwait.py, eight migrations, ...)
        # were never added to the api and worker lists; both images were built without them and the worker stopped at
        # start ("cannot import name 'lockwait' ... circular import"). A list that copies a folder must name all of it;
        # held work stays on the list and is taken out while staging (strip_holds), so it is no exception here.
        tracked = run("git", "-C", REPO, "ls-files").stdout.split()
        for bpath in BOUNDARIES:
            _, imgs = L.load_images(os.path.join(REPO, bpath))
            for name, spec in imgs.items():
                for d in [c["from"] for c in spec.get("copies", []) if c["from"].endswith("/")]:
                    left = [f for f in tracked if f.startswith(d) and f not in spec["files"]]
                    self.assertEqual(left, [], "%s copies %s but its list leaves out %s" % (name, d, left))

    def test_real_contexts_import_only_staged_modules(self):
        # Every Python import inside a staged image that names the image's own package must resolve to a staged file,
        # including imports written inside functions (the worker loads several only when it starts).
        clone = os.path.join(self.tmp, "clone-imports")
        self.assertEqual(run("git", "clone", "-q", REPO, clone).returncode, 0)
        tracked = set(run("git", "-C", clone, "ls-files").stdout.split())
        n = 0
        for bpath in BOUNDARIES:
            _, imgs = L.load_images(os.path.join(clone, bpath))
            for name, spec in sorted(imgs.items()):
                staged = set(spec["files"])
                pys = [f for f in staged if f.endswith(".py")]
                pkgs = {f.split("/")[0] for f in pys if "/" in f}
                for f in sorted(pys):
                    for target in imported_files(f, readb(os.path.join(clone, f)).decode(), pkgs):
                        if not any(t in tracked for t in target):
                            continue            # an attribute, not a module
                        n += 1
                        self.assertTrue(any(t in staged for t in target),
                                        "%s: %s imports %s, which is not on the list" % (name, f, " or ".join(target)))
        self.assertGreater(n, 0)

    def test_real_start_programs_are_executable(self):
        # 2026-12-03: the api image's ENTRYPOINT was copied from build/api/entry.sh, committed without its executable
        # bit, and the container could not start ("OCI runtime create failed"). A program an image starts directly
        # that a COPY puts there must be copied with --chmod=0755.
        n = 0
        for bpath in BOUNDARIES:
            _, imgs = L.load_images(os.path.join(REPO, bpath))
            for name, spec in imgs.items():
                text = readb(os.path.join(REPO, spec["dockerfile"])).decode()
                for prog in start_programs(text):
                    for line in text.splitlines():
                        w = line.split()
                        if w[:1] == ["COPY"] and w[-1] == prog:
                            n += 1
                            self.assertIn("--chmod=0755", w, "%s starts %s, copied without --chmod=0755" % (name, prog))
        self.assertGreater(n, 0)

    def test_start_program_check_bites(self):
        text = 'FROM x\nCOPY build/api/entry.sh /usr/local/bin/e\nENTRYPOINT ["/usr/local/bin/e"]\nCMD ["uvicorn"]\n'
        self.assertEqual(start_programs(text), ["/usr/local/bin/e", "uvicorn"])

    def test_import_check_bites(self):
        repo = {"oap/__init__.py", "oap/db/__init__.py", "oap/db/lockwait.py", "oap/people/handover.py"}
        src = "from . import lockwait\n\ndef go():\n    from ..people import handover\n    import oap.db.lockwait\n"

        def missing(listed):
            return sorted({t for t in imported_files("oap/db/__init__.py", src, {"oap"})
                           if any(x in repo for x in t) and not any(x in listed for x in t)})
        self.assertEqual(missing({"oap/__init__.py", "oap/db/__init__.py"}),
                         [("oap/db/lockwait.py", "oap/db/lockwait/__init__.py"),
                          ("oap/people/handover.py", "oap/people/handover/__init__.py")])
        self.assertEqual(missing(repo), [])

    def test_real_contexts(self):
        clone = os.path.join(self.tmp, "clone")
        self.assertEqual(run("git", "clone", "-q", REPO, clone).returncode, 0)
        for bpath in BOUNDARIES:
            _, imgs = L.load_images(os.path.join(clone, bpath))
            for name, spec in sorted(imgs.items()):
                out = os.path.join(self.tmp, "ctx-" + name)
                cmd = [sys.executable, "-I", CTX_TOOL, "--repo", clone, "--boundary", bpath, "--image", name, "--out", out,
                       "--base-images", base_images_for(clone, name, spec)]
                p = run(*cmd)
                self.assertEqual(p.returncode, 0, name + ": " + p.stderr)
                c = self.check(out)
                self.assertEqual(c.returncode, 0, name + ": " + c.stderr)
                staged = readj(os.path.join(out, "context-manifest.json"))["files"]
                self.assertEqual(sorted(staged), sorted(spec["files"]), name)


class Staging(Base):
    def test_good_context_passes(self):
        _, out = self.ctx()
        p = self.check(out)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_uncommitted_change_refused(self):
        f = Fake(self.tmp)
        f.w("app/main.py", "print('changed')\n")
        self.refused(f.stage(os.path.join(self.tmp, "ctx")), "uncommitted")

    def test_migration_tool_on_list_refused(self):
        spec = {"record": "stack", "dockerfile": "build/app/Dockerfile", "bases": [PY],
                "files": ["build/app/Dockerfile", "app/main.py", "scripts/one_package_migrate.py"],
                "copies": [{"from": "app/", "to": "/opt/lablynx/app/"}]}
        f = Fake(self.tmp, files={"scripts/one_package_migrate.py": "x\n"}, spec=spec,
                 dockerfile=FROM + "\nCOPY app/ /opt/lablynx/app/\n")
        self.refused(f.stage(os.path.join(self.tmp, "ctx")), "2.x migration tool")

    def test_whole_repository_copy_refused(self):
        f = Fake(self.tmp, dockerfile=FROM + "\nCOPY . /src/\n")
        self.refused(f.stage(os.path.join(self.tmp, "ctx")), "differ from the list")

    def test_whole_repository_in_list_refused(self):
        spec = {"record": "stack", "dockerfile": "build/app/Dockerfile", "bases": [PY],
                "files": ["build/app/Dockerfile", "app/main.py"], "copies": [{"from": ".", "to": "/src/"}]}
        f = Fake(self.tmp, spec=spec, dockerfile=FROM + "\nCOPY . /src/\n")
        self.refused(f.stage(os.path.join(self.tmp, "ctx")), "whole repository")

    def test_unpinned_base_refused(self):
        f = Fake(self.tmp, dockerfile="FROM python:3.14-slim\nCOPY requirements.lock /tmp/requirements.txt\n"
                                      "COPY app/ /opt/lablynx/app/\n")
        self.refused(f.stage(os.path.join(self.tmp, "ctx")), "not one of its pinned bases")

    def test_add_refused(self):
        f = Fake(self.tmp, dockerfile=FROM + "\nCOPY requirements.lock /tmp/requirements.txt\nCOPY app/ /opt/lablynx/app/\n"
                                             "ADD https://example.invalid/x.tgz /opt/x/\n")
        self.refused(f.stage(os.path.join(self.tmp, "ctx")), "uses ADD")

    def test_unlisted_file_never_staged(self):
        f = Fake(self.tmp, files={"app/secret_tool.py": "print(1)\n"})
        _, out = self.ctx(f)
        self.assertFalse(os.path.exists(os.path.join(out, "app", "secret_tool.py")))

    def test_file_added_after_staging_refused(self):
        _, out = self.ctx()
        with open(os.path.join(out, "app", "extra.py"), "w") as fh:
            fh.write("x = 1\n")
        self.refused(self.check(out), "not on the list")

    def test_file_changed_after_staging_refused(self):
        _, out = self.ctx()
        with open(os.path.join(out, "app", "main.py"), "a") as fh:
            fh.write("# changed\n")
        self.refused(self.check(out), "changed after it was staged")

    def test_file_removed_after_staging_refused(self):
        _, out = self.ctx()
        os.remove(os.path.join(out, "app", "util.py"))
        self.refused(self.check(out), "missing from the context")

    def test_key_in_listed_file_refused(self):
        f = Fake(self.tmp, files={"app/util.py": "K = '''" + fake_key() + "'''\n"})
        _, out = self.ctx(f)
        self.refused(self.check(out), "a private key")

    def test_text_that_only_mentions_a_key_header_passes(self):
        # npm's docs, cryptography's ssh.py source and its bytecode name the headers without holding a key (Umar's dry run, 2.x-free).
        mention = ("Set the key with a line that starts " + FAKE_BEGIN + " PRIVATE KEY-----, then the body, then " + FAKE_END
                   + " PRIVATE KEY-----.\n")
        code = ("_SK_START = b'" + FAKE_BEGIN + " OPENSSH PRIVATE KEY-----'\n_SK_END = b'" + FAKE_END + " OPENSSH PRIVATE KEY-----'\n"
                "m = re.compile(_SK_START + b'(.*?)' + _SK_END)\n")
        pyc = (FAKE_BEGIN + " OPENSSH PRIVATE KEY-----").encode() + b"\x00\xe3\x01" + (FAKE_END + " OPENSSH PRIVATE KEY-----").encode()
        header_only = FAKE_BEGIN + " PRIVATE KEY-----\n"
        short_body = FAKE_BEGIN + " PRIVATE KEY-----\nabc\n" + FAKE_END + " PRIVATE KEY-----\n"
        bad_body = FAKE_BEGIN + " PRIVATE KEY-----\n" + "!" * 80 + "\n" + FAKE_END + " PRIVATE KEY-----\n"
        mismatch = fake_key("RSA PRIVATE KEY").replace(FAKE_END + " RSA", FAKE_END + " EC")
        for text in (mention, code, header_only, short_body, bad_body, mismatch):
            self.assertEqual(L.text_reasons(text.encode(), owned=False), [], text[:40])
        self.assertEqual(L.text_reasons(pyc, owned=False), [])

    def test_every_real_looking_key_shape_refused(self):
        for kind in ("RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK"):
            self.assertEqual(L.text_reasons(("see below\n" + fake_key(kind, 5)).encode(), owned=False), ["a private key"], kind)
        crlf = fake_key().replace("\n", "\r\n")
        self.assertEqual(L.text_reasons(crlf.encode(), owned=False), ["a private key"])
        old = fake_key().replace("\n", "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n", 1)
        self.assertEqual(L.text_reasons(old.encode(), owned=False), ["a private key"])

    def test_two_x_setting_refused(self):
        f = Fake(self.tmp, files={"app/util.py": "import os\nH = os.environ.get('ELN_DB_HOST')\n"})
        _, out = self.ctx(f)
        self.refused(self.check(out), "2.x database setting")

    def test_driver_import_refused(self):
        f = Fake(self.tmp, files={"app/util.py": "import pymysql\n"})
        _, out = self.ctx(f)
        self.refused(self.check(out), "2.x database driver")


class Layers(Base):
    def test_good_image_passes(self):
        _, out = self.ctx()
        layers, _ = good_layers(out)
        p = self.check(out, layers)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_extra_file_refused(self):
        _, out = self.ctx()
        layers, _ = good_layers(out)
        layers[3].append(("/opt/lablynx/app/extra.py", b"x = 1\n"))
        self.refused(self.check(out, layers), "not on the list of app")

    def test_changed_listed_file_refused(self):
        _, out = self.ctx()
        layers, _ = good_layers(out)
        layers[3][0] = ("/opt/lablynx/app/main.py", b"print('other')\n")
        self.refused(self.check(out, layers), "differs from the listed file")

    def test_deleted_migration_tool_still_refused(self):
        _, out = self.ctx()
        layers, _ = good_layers(out)
        layers.insert(3, [("/opt/lablynx/migration-stores/scripts/one_package_migrate.py", b"x\n")])
        layers.insert(4, [("/opt/lablynx/.wh.migration-stores", b"")])
        self.refused(self.check(out, layers), "2.x migration tool")

    def test_driver_package_refused(self):
        _, out = self.ctx()
        layers, _ = good_layers(out)
        layers[2].append(dist("PyMySQL", "1.2.0"))
        p = self.check(out, layers)
        self.refused(p, "2.x database driver")
        self.assertIn("not in the lock", p.stderr)

    def test_unlocked_package_refused(self):
        _, out = self.ctx()
        layers, _ = good_layers(out)
        layers[2].append(dist("requests", "2.40.0"))
        self.refused(self.check(out, layers), "not in the lock")

    def test_key_file_refused_link_allowed(self):
        _, out = self.ctx()
        layers, _ = good_layers(out)
        layers[3].append(("/opt/lablynx/venv/host.key", ("link", "/run/secrets/host_key")))
        self.assertEqual(self.check(out, layers).returncode, 0)
        layers[3].append(("/opt/lablynx/venv/server.key", b"not really a key\n"))
        self.refused(self.check(out, layers), "a key file")

    def test_private_key_in_base_layer_refused(self):
        _, out = self.ctx()
        layers, _ = good_layers(out)
        layers[0] = BASE_LAYER + [("/etc/ssl/private/leak.txt", fake_key("OPENSSH PRIVATE KEY").encode())]
        self.refused(self.check(out, layers), "a private key")

    # KNOWN BASE-LAYER KEYS (task 1177, third dry run): the exact public key a pinned base carries may be named, with its
    # SHA-256, and is then excused in a base layer only; every other case is still refused.
    KNOWN_PATH = "/etc/ssl/private/ssl-cert-snakeoil.key"

    def known_ctx(self, removed, sha=None):
        key = fake_key("PRIVATE KEY").encode()
        fake = Fake(self.tmp)
        fake.spec["known_base_keys"] = [{"path": self.KNOWN_PATH, "sha256": sha or hashlib.sha256(key).hexdigest(),
                                         "why": "made when the pinned base was built; the same for everyone", "removed": removed}]
        fake.w("boundary.json", json.dumps({"images": {"app": fake.spec}}))
        run("git", *ID, "-C", fake.repo, "commit", "-q", "-am", "known key")
        _, out = self.ctx(fake)
        layers, _ = good_layers(out)
        layers[0] = BASE_LAYER + [(self.KNOWN_PATH, key)]
        return out, layers, key

    def test_known_base_key_exact_bytes_pass(self):
        out, layers, _ = self.known_ctx(removed=False)
        p = self.check(out, layers)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_known_base_key_other_bytes_refused(self):
        out, layers, _ = self.known_ctx(removed=False)
        layers[0] = BASE_LAYER + [(self.KNOWN_PATH, fake_key("PRIVATE KEY", 4).encode())]
        self.refused(self.check(out, layers), "a private key")

    def test_known_base_key_in_a_build_layer_refused(self):
        out, layers, key = self.known_ctx(removed=False)
        layers[2].append(("/etc/ssl/private/other.pem", key))
        self.refused(self.check(out, layers), "a private key")

    def test_known_base_key_to_remove_still_there_refused(self):
        out, layers, _ = self.known_ctx(removed=True)
        self.refused(self.check(out, layers), "a known base key it must remove")

    def test_known_base_key_removed_passes(self):
        out, layers, _ = self.known_ctx(removed=True)
        layers[2].append(("/etc/ssl/private/.wh.ssl-cert-snakeoil.key", b""))
        p = self.check(out, layers)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_known_base_key_absent_from_base_refused(self):
        out, layers, _ = self.known_ctx(removed=False)
        layers[0] = BASE_LAYER
        self.refused(self.check(out, layers), "is in no base layer")

    def test_known_base_key_entry_without_hash_refused(self):
        with self.assertRaises(L.Refused):
            L.validate_spec("app", dict(Fake(self.tmp).spec, known_base_keys=[
                {"path": self.KNOWN_PATH, "sha256": "not-a-hash", "why": "x", "removed": True}]))

    def test_listed_file_whited_out_refused(self):
        _, out = self.ctx()
        layers, _ = good_layers(out)
        layers.append([("/opt/lablynx/app/.wh.util.py", b"")])
        self.refused(self.check(out, layers), "final image lacks")

    def test_no_base_layer_refused(self):
        _, out = self.ctx()
        layers, _ = good_layers(out)
        self.refused(self.check(out, layers, base=["sha256:" + "0" * 64]), "no layer of the image")

    def test_studio_file_in_system_place_refused(self):
        _, out = self.ctx()
        layers, _ = good_layers(out)
        layers[2].append(("/usr/share/lablynx/qfix-store.json", b"{}"))
        self.refused(self.check(out, layers), "a Studio tool")


if os.path.isfile(os.path.join(REPO, "tools", "check_platform_holds.py")):
    class PlatformRelease(Base):
        """LabLynx OAP only: a release context has no held work, so no layer can hold it; the Host needs its digests."""

        def clone(self):
            c = os.path.join(self.tmp, "clone")
            self.assertEqual(run("git", "clone", "-q", REPO, c).returncode, 0)
            return c

        def version(self, clone):
            import re
            return re.search(r'__version__\s*=\s*"([^"]+)"', readb(os.path.join(clone, "oap", "__init__.py")).decode()).group(1)

        def stage(self, clone, image, *more):
            out = os.path.join(self.tmp, "ctx-" + image)
            return out, run(sys.executable, "-I", CTX_TOOL, "--repo", clone, "--boundary", "build/boundary.oap.json",
                            "--image", image, "--out", out, *more)

        def test_release_strips_held_work_before_any_layer(self):
            c = self.clone()
            for image in ("api", "worker"):
                out, p = self.stage(c, image, "--release", self.version(c), "--hold-tool", "tools/check_platform_holds.py")
                self.assertEqual(p.returncode, 0, p.stderr)
                man = readj(os.path.join(out, "context-manifest.json"))
                self.assertIn("oap/records/identifiers.py", man["removed_held_files"])
                self.assertIn("oap/api/platform/identifiers.py", man["removed_held_files"])
                self.assertEqual(man["held_markers"], ["lxnum-123"])
                for rel in man["files"]:
                    self.assertNotIn(b"lxnum-123", readb(os.path.join(out, rel)), rel)
                self.assertEqual(self.check(out).returncode, 0)

        def test_demo_context_keeps_held_work_and_the_check_sees_it(self):
            c = self.clone()
            out, p = self.stage(c, "api")
            self.assertEqual(p.returncode, 0, p.stderr)
            man = readj(os.path.join(out, "context-manifest.json"))
            self.assertIn("oap/records/identifiers.py", man["files"])
            man["held_markers"] = ["lxnum-123"]
            with open(os.path.join(out, "context-manifest.json"), "w") as fh:
                json.dump(man, fh)
            self.refused(self.check(out), "held-work marker lxnum-123")

        def test_release_with_wrong_version_refused(self):
            c = self.clone()
            out, p = self.stage(c, "api", "--release", "9.9.9", "--hold-tool", "tools/check_platform_holds.py")
            self.refused(p, "NOT RELEASABLE")

        def test_host_release_needs_runner_digests(self):
            c = self.clone()
            out, p = self.stage(c, "host", "--release", self.version(c))
            self.refused(p, "needs its recorded inputs")
            dig = os.path.join(self.tmp, "digests.json")
            with open(dig, "w") as fh:
                json.dump({"commit": "0" * 40, "images": {"runner-python": "sha256:" + "1" * 64}}, fh)
            out2 = os.path.join(self.tmp, "ctx-host2")
            p = run(sys.executable, "-I", CTX_TOOL, "--repo", c, "--boundary", "build/boundary.oap.json", "--image", "host",
                    "--out", out2, "--release", self.version(c), "--input", "build/host/runner-digests.json=" + dig)
            self.assertEqual(p.returncode, 0, p.stderr)
            man = readj(os.path.join(out2, "context-manifest.json"))
            self.assertEqual(man["recorded_inputs"]["build/host/runner-digests.json"],
                             hashlib.sha256(readb(dig)).hexdigest())
            self.assertEqual(self.check(out2).returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
