# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a made-up Git repository in a temporary folder holding copies of this tree's build files, and made-up
# build records; no registry, no network, no server)
"""LabLynx OAP's release record maker (work list D.4124; #111 R67 (1) (a)): tools/release/oap_record.py.

  same      the same inputs give the same bytes; the fingerprint is the SHA-256 of those bytes; the command line's record
            and its `fingerprint` agree; a dry run writes nothing; a different record is never overwritten; --expect
            refuses a changed record
  fields    every part #111 R67 (1) (a) lists is in the record, read back one by one against this tree's own files
  never     nothing from LabLynx.One 3 (its commit, the shared build ID, its images, the shared images), no test or check
            result and no image tag is in the record; a build of the same Platform commit with another 3 commit gives the
            same bytes
  changes   an OAP image digest, a lock, a Dockerfile, a migration or a starting version each change the record
  refused   each rule in the tool's header, one case each
  bites     each planted fault in a copy of the tool (a rule taken out) is caught"""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOL = os.path.join(ROOT, "tools", "release", "oap_record.py")
_spec = importlib.util.spec_from_file_location("oap_record", TOOL)
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)

GENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
REMOTE = "git@github.com:LabLynx/LabLynx-One-3-Platform.git"


def sh(repo, *a):
    p = subprocess.run(["git", "-C", repo, *a], capture_output=True, text=True, env=GENV)
    assert p.returncode == 0, p.stderr
    return p.stdout.strip()


def d(n):
    return "sha256:" + hashlib.sha256(("digest-%s" % n).encode()).hexdigest()


def tree_files():
    """The files the tool reads, copied from this tree: the build files, locks, release tools, migrations, versions."""
    with open(os.path.join(ROOT, R.BOUNDARY), encoding="utf-8") as fh:
        b = json.load(fh)
    want = {R.BOUNDARY, R.IMAGES_FILE, R.BASES_FILE, *R.VERSION_FILES, *R.TOOLS}
    for p in R.OAP_IMAGES:
        want.add(b["images"][p]["dockerfile"])
        if b["images"][p].get("lock"):
            want.add(b["images"][p]["lock"])
    for name in os.listdir(os.path.join(ROOT, R.MIGRATIONS)):
        want.add("%s/%s" % (R.MIGRATIONS, name))
    for folder in ("oap/pdf/mathjax", "oap/apidocs"):
        want.add(folder + "/vendor.json")
    out = {}
    for rel in sorted(want):
        with open(os.path.join(ROOT, rel), "rb") as fh:
            out[rel] = fh.read()
    return out


class World:
    def __init__(self, root, files=None):
        self.root = root
        self.repo = os.path.join(root, "platform")
        os.makedirs(self.repo)
        sh(self.repo, "init", "-q")
        sh(self.repo, "remote", "add", "origin", REMOTE)
        self.commit = self.put(files or tree_files())
        self.version = "1.0.0"
        self.products = hashlib.sha1(b"products").hexdigest()
        self.shared = hashlib.sha256(("%s\n%s\n" % (self.products, self.commit)).encode()).hexdigest()[:12]
        self.digests, self.job = self.build()

    def put(self, files):
        for rel, data in files.items():
            p = os.path.join(self.repo, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as fh:
                fh.write(data)
        sh(self.repo, "add", "-A")
        sh(self.repo, "commit", "-q", "-m", "x")
        return sh(self.repo, "rev-parse", "HEAD")

    def build(self):
        """A finished build's two records, as build_job.py writes them: OAP's images, 3's and the shared ones."""
        digests, parts = {}, {}
        for p in ("api", "worker", "admin", "host", "gateway", "db", "runner-python", "runner-node", "front", "alerts", "license"):
            tag = self.commit[:12] if p in ("api", "worker", "admin", "host", "gateway", "db") else \
                ("ctx-" + "1" * 16 if p.startswith("runner") else self.shared)
            repo = "products" if p in ("front", "alerts", "license") else "platform"
            digests[p] = {"image": "lablynx/lablynxone-" + p, "tag": tag, "digest": d(p), "pushed": True}
            parts[p] = {"image": "lablynx/lablynxone-" + p, "tag": tag, "repository": repo,
                        "commit": self.commit if repo == "platform" else self.products, "boundary_sha256": "b" * 64,
                        "files": 10, "files_sha256": hashlib.sha256(p.encode()).hexdigest(), "base_layers": [d("base-" + p)],
                        "layers": 7, "layer_check": "ok", "identity": d("id-" + p), "digest": d(p), "pushed": True}
        job = {"record_version": 1, "job": "build_job", "engine": "docker", "dry_run": False, "shared_build_id": self.shared,
               "products": {"commit": self.products}, "platform": {"commit": self.commit}, "oap_version": "1.0.0",
               "parts": parts, "failures": [], "pushed": sorted(parts), "result": "passed and pushed"}
        return digests, job

    def args(self, **kw):
        jp, dp = os.path.join(self.root, "job.json"), os.path.join(self.root, "digests.json")
        with open(jp, "w") as fh:
            json.dump(self.job, fh, indent=1, sort_keys=True)
        with open(dp, "w") as fh:
            json.dump(self.digests, fh, indent=1, sort_keys=True)
        a = types.SimpleNamespace(platform=self.repo, platform_commit=self.commit, job_record=jp, digests=dp,
                                  version=self.version, starting_version=[], expect=None)
        for k, v in kw.items():
            setattr(a, k, v)
        return a

    def argv(self, *extra):
        a = self.args()
        return ["make", "--platform", a.platform, "--platform-commit", a.platform_commit, "--job-record", a.job_record,
                "--digests", a.digests, "--version", a.version] + list(extra)


def run(mod, argv):
    err, out = io.StringIO(), io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
        try:
            rc = mod.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


@pytest.fixture
def w(tmp_path):
    return World(str(tmp_path))


# ---------------------------------------------------------------- same
def test_same_inputs_same_bytes_and_fingerprint(w):
    raw1, rec = R.make(w.args())
    raw2, _ = R.make(w.args())
    assert raw1 == raw2
    assert R.fingerprint(raw1) == hashlib.sha256(raw1).hexdigest()
    assert (rec["name"], rec["version"], rec["kind"]) == ("lablynx-oap", "1.0.0", "lablynx-oap-release-record")


def test_command_line_writes_fingerprints_and_never_overwrites(w):
    out = os.path.join(w.root, "oap-record.json")
    rc, _o, err = run(R, w.argv("--out", out))
    assert rc == 0, err
    raw = open(out, "rb").read()
    assert raw == R.make(w.args())[0]
    assert run(R, ["fingerprint", out])[1].strip() == hashlib.sha256(raw).hexdigest()
    assert run(R, w.argv("--out", out))[0] == 0                       # the same record again is fine
    rc, _o, err = run(R, w.argv("--out", out, "--starting-version", "0.9.0"))
    assert rc == 2 and "never overwritten" in err
    assert open(out, "rb").read() == raw


def test_dry_run_writes_nothing(w):
    argv = w.argv("--dry-run")
    before = sorted(os.listdir(w.root))
    rc, out, _e = run(R, argv)
    assert rc == 0
    assert sorted(os.listdir(w.root)) == before
    assert "DRY RUN: nothing written; fingerprint %s" % R.fingerprint(R.make(w.args())[0]) in out


def test_expect_refuses_a_changed_record(w):
    raw, _ = R.make(w.args())
    R.make(w.args(expect=R.fingerprint(raw)))
    with pytest.raises(R.Refused, match="content changed"):
        R.make(w.args(expect=R.fingerprint(raw), starting_version=["0.9.0"]))


# ---------------------------------------------------------------- fields
def test_every_part_r67_1_a_lists(w):
    _raw, r = R.make(w.args())
    b = json.load(open(os.path.join(ROOT, R.BOUNDARY), encoding="utf-8"))
    bases = json.load(open(os.path.join(ROOT, R.BASES_FILE), encoding="utf-8"))["images"]

    def fp(rel):
        return hashlib.sha256(open(os.path.join(ROOT, rel), "rb").read()).hexdigest()

    migs = sorted(n for n in os.listdir(os.path.join(ROOT, R.MIGRATIONS)) if n.endswith(".sql"))
    want = [
        ("its version", r["version"], "1.0.0"),
        ("the full commit of LabLynx-One-3-Platform", r["platform"], {"repository": "LabLynx/LabLynx-One-3-Platform", "commit": w.commit}),
        ("its boundary file", r["boundary"]["fingerprint"], fp(R.BOUNDARY)),
        ("and image file lists", {p: v["files"] for p, v in r["boundary"]["file"]["images"].items()},
         {p: v["files"] for p, v in b["images"].items()}),
        ("builders", {p: v["sha256"] for p, v in r["builders"].items()}, {p: fp(b["images"][p]["dockerfile"]) for p in R.OAP_IMAGES}),
        ("build settings", r["build_settings"]["images_file"]["fingerprint"], fp(R.IMAGES_FILE)),
        ("the build command", r["build_settings"]["command"][:3], ["build", "--no-cache", "--pull"]),
        ("locked packages", sorted(r["locked_packages"]), sorted({b["images"][p]["lock"] for p in R.OAP_IMAGES if b["images"][p].get("lock")})),
        ("and tools", r["tools"], {t: fp(t) for t in R.TOOLS}),
        ("locked base images, by digest", {k: v["digest"] for k, v in r["base_images"].items()},
         {k: bases[k]["digest"] for k in sorted({x for p in R.OAP_IMAGES for x in b["images"][p]["bases"]})}),
        ("the removal step for #123", ([h["id"] for h in r["held_work_removal"]["held"]], r["held_work_removal"]["tool"]),
         (sorted(b["held_back"]), "tools/check_platform_holds.py")),
        ("the images it takes held work out of", r["held_work_removal"]["images"],
         sorted(p for p in R.OAP_IMAGES if b["images"][p].get("strip_holds"))),
        ("the exact digest of each OAP image (D.4134: the runners, the gateway and the database are OAP's, #114 R48 (3))",
         {p: v["digest"] for p, v in r["images"].items()},
         {p: d(p) for p in ("api", "worker", "admin", "host", "runner-python", "runner-node", "gateway", "db")}),
        ("the database image's PostgreSQL version", r["database"]["postgresql"], "18.7"),
        ("the OAP database structure version", r["database"]["structure_version"], max(int(n[:4]) for n in migs)),
        ("and the changes it makes to data", [m["name"] for m in r["database"]["migrations"]], migs),
        ("OAP's own build record (what was built from what)", r["build_record"]["api"],
         {"from": {"files_sha256": hashlib.sha256(b"api").hexdigest(), "files": 10, "boundary_sha256": "b" * 64,
                   "base_layers": [d("base-api")], "layers": 7}, "built": d("api")}),
        ("each supported starting version (none: 1.0.0 is the first)", r["starting_versions"], []),
    ]
    for words, have, expected in want:
        assert have == expected, words


def test_component_list_from_the_locked_inputs(w):
    _raw, r = R.make(w.args())
    rows = {(c["kind"], c["name"]): c for c in r["components"]}
    pins = {}
    for line in open(os.path.join(ROOT, "requirements.txt"), encoding="utf-8"):
        m = re.match(r"^([A-Za-z0-9._-]+)==(\S+)$", line.strip())
        if m:
            pins[m.group(1)] = m.group(2)
    assert pins and all(rows[("python", n)]["version"] == v for n, v in pins.items())
    assert rows[("python", "fastapi")]["images"] == ["api", "worker"]
    assert rows[("vendored", "mathjax")]["images"] == ["api", "worker"]
    assert rows[("base-image", "python")]["version"] == "3.14.10"
    assert rows[("base-image", "nginx")]["images"] == ["admin"]
    assert r["components"] == sorted(r["components"], key=lambda c: (c["kind"], c["name"], c["version"]))


def test_a_runner_reused_from_the_registry_is_recorded(w):
    """D.4134: a runner's content tag already in the registry is reused, never pushed again (build_job.py), and is still
    one of OAP's images; an OAP image tagged with the commit must still have been pushed by this build."""
    for k in (w.digests, w.job["parts"]):
        k["runner-python"].update(pushed=False, reused=True)
    _raw, r = R.make(w.args())
    assert r["images"]["runner-python"]["digest"] == d("runner-python")
    for k in (w.digests, w.job["parts"]):
        k["gateway"].update(pushed=False, reused=True)
    with pytest.raises(R.Refused, match="not pushed"):
        R.make(w.args())


# ---------------------------------------------------------------- never
def test_nothing_from_3_no_result_no_tag(w):
    raw, r = R.make(w.args())
    text = raw.decode()
    for word in (w.products, w.products[:12], w.shared, "lablynx/lablynxone-front", "lablynx/lablynxone-alerts",
                 "lablynx/lablynxone-license",
                 '"layer_check":', '"ok"', '"passed', '"identity":', '"result":', '"tested', '"specification',
                 '"ai_model', '"scan'):
        assert word not in text, word
    assert set(r["images"]) == {"api", "worker", "admin", "host", "runner-python", "runner-node", "gateway", "db"}
    for v in r["base_images"].values():
        assert set(v) == {"repository", "digest", "images"}


def test_another_3_commit_gives_the_same_record(w):
    raw, _ = R.make(w.args())
    w.job["products"]["commit"] = "c" * 40
    w.job["shared_build_id"] = "0" * 12
    for p in ("front", "alerts", "license"):
        w.job["parts"][p].update(digest=d(p + "-again"))
        w.digests[p].update(digest=d(p + "-again"))
    assert R.make(w.args())[0] == raw


# ---------------------------------------------------------------- changes
def test_a_digest_or_a_starting_version_changes_the_record(w):
    base = R.fingerprint(R.make(w.args())[0])
    assert R.fingerprint(R.make(w.args(starting_version=["0.9.0"]))[0]) != base
    w.digests["api"]["digest"] = w.job["parts"]["api"]["digest"] = d("api-2")
    assert R.fingerprint(R.make(w.args())[0]) != base


@pytest.mark.parametrize("what,rel,data,where", [
    ("a lock", "requirements.txt", b"zzz-extra==1.0\n", lambda r: r["locked_packages"]["requirements.txt"]),
    ("a Dockerfile", "build/admin/Dockerfile", b"# changed\n", lambda r: r["builders"]["admin"]),
    ("a migration", "oap/migrations/0099_new_thing.sql", b"-- a new change to data\n", lambda r: r["database"]),
    ("a release tool", "tools/release/layer_check.py", b"# changed\n", lambda r: r["tools"]),
])
def test_each_build_input_changes_its_part_of_the_record(w, what, rel, data, where):
    _raw, before = R.make(w.args())
    old = open(os.path.join(w.repo, rel), "rb").read() if os.path.exists(os.path.join(w.repo, rel)) else b""
    _commit_file(rel, old + data)(w)
    _raw, after = R.make(w.args())
    assert where(after) != where(before), what


# ---------------------------------------------------------------- refused
def _job(path, value):
    def f(w):
        node = w.job
        for k in path[:-1]:
            node = node[k]
        node[path[-1]] = value
    return f


def _dig(part, key, value):
    def f(w):
        w.digests[part][key] = value
    return f


def _drop(part):
    def f(w):
        del w.digests[part]
    return f


def _commit_file(rel, data):
    def f(w):
        w.commit = w.put({rel: data})
        w.job["platform"]["commit"] = w.commit
        for p in ("api", "worker", "admin", "host", "gateway", "db"):
            w.job["parts"][p].update(tag=w.commit[:12], commit=w.commit)
            w.digests[p]["tag"] = w.commit[:12]
        for p in ("runner-python", "runner-node"):           # a runner keeps its content tag; it is built from the commit
            w.job["parts"][p].update(commit=w.commit)
    return f


def _remote(url):
    def f(w):
        sh(w.repo, "remote", "add", "other", url)
    return f


def _boundary_record(w):
    b = json.loads(tree_files()[R.BOUNDARY])
    b["images"]["admin"]["record"] = "stack"
    _commit_file(R.BOUNDARY, json.dumps(b, indent=1).encode())(w)


REFUSALS = [
    ("a dry run's build", _job(("dry_run",), True), {}, "dry run"),
    ("a build that did not pass", _job(("result",), "partial"), {}, "did not pass"),
    ("a build from another Platform commit", _job(("platform", "commit"), "f" * 40), {}, "another Platform commit"),
    ("a build for another OAP version", _job(("oap_version",), "1.0.1"), {}, "the build says LabLynx OAP"),
    ("an unpushed OAP image", _dig("host", "pushed", False), {}, "not pushed"),
    ("a missing OAP image", _drop("worker"), {}, "has no worker image"),
    ("digests that disagree with the build", _dig("admin", "digest", d("other")), {}, "differs"),
    ("an OAP image without the commit's build ID", _dig("api", "tag", "latest"), {}, "build ID"),
    ("an OAP image from another commit", _job(("parts", "api", "commit"), "e" * 40), {}, "another repository or commit"),
    ("a runner without its content tag", _dig("runner-node", "tag", "latest"), {}, "content tag"),
    ("the gateway without the commit's build ID", _dig("gateway", "tag", "latest"), {}, "build ID"),
    ("a database image the build did not make", _drop("db"), {}, "has no db image"),
    ("a version the commit does not state", None, {"version": "1.0.1"}, "the commit says LabLynx OAP 1.0.0"),
    ("pyproject.toml disagreeing", _commit_file("pyproject.toml", b'[project]\nname = "x"\nversion = "1.0.1"\n'), {},
     "pyproject.toml"),
    ("a version that is not exact", None, {"version": "1.0"}, "not an exact version"),
    ("a starting version not below", None, {"starting_version": ["1.0.0"]}, "not below"),
    ("a short commit", None, {"platform_commit": "abc123"}, "full 40-character"),
    ("a remote that is not the Platform", _remote("git@github.com:LabLynx/LabLynx-One-3-Products.git"), {},
     "is not LabLynx/LabLynx-One-3-Platform"),
    ("a remote with a password", _remote("https://u:pw@github.com/LabLynx/LabLynx-One-3-Platform"), {}, "password"),
    ("a lock line that is not name==version", _commit_file("requirements.txt", b"fastapi>=0.1\n"), {}, "not name==version"),
    ("an OAP image the boundary gives to another record", _boundary_record, {}, "does not list admin"),
    ("a tagged image reference", _commit_file("oap/migrations/0100_x.sql", b"--\n"), {}, None),
]
# The last row is the tag rule's own case: its world gets a migration whose name is fine, and the test plants the tag.


def refusal(mod, tmp, case):
    name, change, kw, _words = case
    w = World(tmp)
    if change:
        change(w)
    a = w.args(**kw)
    if name == "a tagged image reference":
        w.job["parts"]["api"]["files_sha256"] = "python:3.14.10-slim-trixie"
        a = w.args(**kw)
    try:
        mod.make(a)
    except mod.Refused as e:
        return str(e)
    return None


@pytest.mark.parametrize("case", REFUSALS, ids=[c[0] for c in REFUSALS])
def test_each_refusal(tmp_path, case):
    words = refusal(R, str(tmp_path), case)
    assert words is not None, "the record was made"
    assert (case[3] or "tagged image reference") in words


def test_no_remote_is_refused(w):
    sh(w.repo, "remote", "remove", "origin")
    with pytest.raises(R.Refused, match="no remote"):
        R.make(w.args())


def test_a_value_from_3s_build_is_refused(w):
    w.job["parts"]["api"]["files_sha256"] = w.shared
    with pytest.raises(R.Refused, match="holds nothing from 3"):
        R.make(w.args())


# ---------------------------------------------------------------- planted faults
BITES = [
    ("dry-run builds accepted", 'job.get("dry_run") is not False or ', "", "a dry run's build"),
    ("unpushed images accepted", 'd.get("pushed") is not True or j.get("pushed") is not True', "False", "an unpushed OAP image"),
    ("digest cross-check removed", 'if d["digest"] != j.get("digest"):', "if False:", "digests that disagree with the build"),
    ("build ID not checked", 'if d.get("tag") != commit[:12] or j.get("tag") != commit[:12]:', "if False:",
     "an OAP image without the commit's build ID"),
    ("Platform commit of the build not checked", 'if (job.get("platform") or {}).get("commit") != commit:', "if False:",
     "a build from another Platform commit"),
    ("pyproject.toml not compared", '    m = re.search(r\'^version\\s*=\\s*"([^"]+)"\', show(repo, commit, VERSION_FILES[1]).decode("utf-8"), re.M)\n'
     '    if not m or m.group(1) != version:\n', '    m = None\n    if False:\n', "pyproject.toml disagreeing"),
    ("remote not checked", "        if _remote_path(parts[1]) != REPOSITORY:\n", "        if False:\n",
     "a remote that is not the Platform"),
    ("tags not refused", "    no_tags(record)\n", "", "a tagged image reference"),
    ("a runner's content tag not checked", 'if not CONTENT_TAG.match(str(d.get("tag"))) or j.get("tag") != d.get("tag"):',
     "if False:", "a runner without its content tag"),
    ("the database not one of OAP's images", '"host", "runner-python", "runner-node", "gateway", "db")',
     '"host", "runner-python", "runner-node", "gateway")', "a database image the build did not make"),
    ("boundary record not checked", '        if not spec or spec.get("record") != "oap":\n', "        if not spec:\n",
     "an OAP image the boundary gives to another record"),
    ("starting versions not compared", '        if semver(v, "a starting version") >= semver(a.version, "the version"):\n',
     "        if False:\n", "a starting version not below"),
]


def mutant(tmp, old, new):
    src = open(TOOL, encoding="utf-8").read()
    assert src.count(old) == 1, "the planted fault's text must appear exactly once: %r" % old
    path = os.path.join(tmp, "mutant_oap_record_%d.py" % abs(hash(old)))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(src.replace(old, new))
    spec = importlib.util.spec_from_file_location("mutant_oap_record_%d" % abs(hash(old)), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("bite", BITES, ids=[b[0] for b in BITES])
def test_each_planted_fault_is_caught(tmp_path, bite):
    what, old, new, case_name = bite
    case = {c[0]: c for c in REFUSALS}[case_name]
    os.makedirs(str(tmp_path / "a"))
    os.makedirs(str(tmp_path / "b"))
    assert refusal(R, str(tmp_path / "a"), case) is not None
    assert refusal(mutant(str(tmp_path), old, new), str(tmp_path / "b"), case) is None, "planted fault not caught: %s" % what


def test_the_from_3_fault_is_caught(w, tmp_path):
    mod = mutant(str(tmp_path), "    nothing_from_3(raw, job)\n", "")
    w.job["parts"]["api"]["files_sha256"] = w.shared
    mod.make(w.args())          # the mutant makes the record: test_a_value_from_3s_build_is_refused would fail
