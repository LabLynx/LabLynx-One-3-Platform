# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a scratch database on the test run's private PostgreSQL cluster, scratch folders, and processes on
# 127.0.0.1 that this file starts and stops)
"""A stand-in installation for the update procedure (host/oap_host/stack_update.py): what the Swarm driver does to a
stack's services, done to processes and folders on this machine, so the whole procedure runs for real offline.

  * VERSIONS. Each "image" is a copy of the Platform's own code (oap/) named by a digest made from its contents:
    1.0.0 is this tree as it is; 1.0.1-test is the same with the version raised and a migration 0044 that adds a table,
    a column and rows; the planted failures are 1.0.1-test with one change each (see make_version).
  * SERVICES. api is uvicorn from the version's copy, answering /readyz on 127.0.0.1; worker is `oap worker`; notes is a
    small application with its own data folder, in two versions. A stopped service is a stopped process.
  * PLATFORM STEPS run `oap platform-step` from the copy of the version the procedure names, as the Swarm driver runs
    them from that version's image, with the backup sets in a folder that only this account can open.
  * THE MAINTENANCE PAGE is a file, as the front reads it from the routes volume.
"""
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "host"))
sys.path.insert(0, HERE)

# A later version's data change is numbered after this tree's last migration, whatever that is, so a migration added to
# the release (0046, D.4151) never leaves the test's change "below one already applied" (oap/db/migrate.py).
HEAD_MIGRATION = max(int(n[:4]) for n in os.listdir(os.path.join(ROOT, "oap", "migrations")) if re.match(r"^\d{4}_.*\.sql$", n))
UPDATE_TEST = "%04d_update_test.sql" % (HEAD_MIGRATION + 1)
PLANTED_FAILURE = "%04d_planted_failure.sql" % (HEAD_MIGRATION + 2)
MIGRATION_0044 = """-- 1.0.1-test only: what a later version's data change looks like (never shipped)
CREATE TABLE oap.update_test_marker (id serial PRIMARY KEY, note text NOT NULL);
INSERT INTO oap.update_test_marker (note) VALUES ('added by 1.0.1-test');
ALTER TABLE oap.teams ADD COLUMN update_test_col text;
UPDATE oap.teams SET update_test_col = 'set by 1.0.1-test';
INSERT INTO oap.site_config (name, value) VALUES ('update_test', '1.0.1-test');
"""
MIGRATION_0045_FAILS = """-- planted failure: the data change stops part way (0044 has been applied by then)
INSERT INTO oap.site_config (name, value) VALUES ('update_test_0045', 'x');
SELECT oap.no_such_function_planted_failure();
"""
# Planted into the bad version's oap/main.py: at its start it changes the file store (adds a file, removes a blob,
# rewrites another) as a broken release might, and its readiness never passes.
PLANTED_START = '''

def _planted_failure():  # 1.0.1-bad only (tests/unit/stack_update_world.py), never shipped
    import glob as _g
    root = os.environ.get("OAP_FILES_ROOT")
    if root and os.path.isdir(root):
        blobs = sorted(p for p in _g.glob(os.path.join(root, "*", "*", "*")) if os.path.isfile(p))
        with open(os.path.join(root, "added-by-bad-version"), "w") as fh:
            fh.write("should not survive the rollback")
        if blobs:
            os.remove(blobs[0])
        if len(blobs) > 1:
            with open(blobs[1], "w") as fh:
                fh.write("overwritten by the bad version")


_planted_failure()
'''

NOTES_APP = r'''
import http.server, json, os, sys
VERSION = %(version)r
FAIL = %(fail)r
data, port = sys.argv[1], int(sys.argv[2])
# version 2 changes its data on start: the format moves to notes.v2 and the old file goes
if VERSION.startswith("2"):
    old = os.path.join(data, "notes.txt")
    if os.path.exists(old):
        with open(old) as fh:
            body = fh.read()
        with open(os.path.join(data, "notes.v2"), "w") as fh:
            json.dump({"notes": body.splitlines()}, fh)
        os.remove(old)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code = 500 if FAIL else 200
        self.send_response(code); self.end_headers(); self.wfile.write(json.dumps({"version": VERSION}).encode())
    def log_message(self, *a):
        pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
'''


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def tree_digest(folder):
    """The folder's content, as the update set's own tree sum computes it."""
    from oap import update_set
    return update_set.tree_sum(update_set.tree(folder))


def _digest_folder(folder):
    h = hashlib.sha256()
    for here, dirs, files in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for f in sorted(files):
            p = os.path.join(here, f)
            h.update(os.path.relpath(p, folder).encode())
            with open(p, "rb") as fh:
                h.update(hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


class World:
    def __init__(self, base, params, url):
        self.base, self.params, self.url = base, params, url
        for d in ("images", "files", "keep", "shared", "routes", "state", "apps-data/notes", "run"):
            os.makedirs(os.path.join(base, d), exist_ok=True)
        os.chmod(os.path.join(base, "keep"), 0o700)
        self.images = {}          # image name -> folder
        self.oap_versions = {}    # an API image's name -> the LabLynx OAP version it is
        self.procs = {}           # service -> Popen
        self.spec = {}            # service -> image it is set to run (Swarm's service spec)
        self.ports = {}
        self.env_file = os.path.join(base, "oap.env")
        self.calls = []

    # --------------------------------------------------------------------------------------------- versions
    def make_version(self, version, migrations=(), planted_start=False, readyz_fails=False):
        folder = os.path.join(self.base, "images", "oap-" + version + ("-bad" if planted_start or readyz_fails else ""))
        if not os.path.exists(folder):
            shutil.copytree(os.path.join(ROOT, "oap"), os.path.join(folder, "oap"),
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "INSTALLED_VERSION"))
            init = os.path.join(folder, "oap", "__init__.py")
            s = open(init).read()
            s = re.sub(r'__version__ = "[^"]+"', '__version__ = "%s"' % version, s, count=1)
            open(init, "w").write(s)
            for name, sql in migrations:
                with open(os.path.join(folder, "oap", "migrations", name), "w") as fh:
                    fh.write(sql)
            if planted_start or readyz_fails:
                main = os.path.join(folder, "oap", "main.py")
                s = open(main).read()
                if readyz_fails:
                    s = s.replace("ready = all(str(v).startswith(\"ok\") for v in checks.values())",
                                  "ready = False  # planted failure (1.0.1-bad)")
                if planted_start:
                    s += PLANTED_START
                open(main, "w").write(s)
        name = "local/oap-api@sha256:" + _digest_folder(folder)
        self.images[name] = folder
        self.oap_versions[name] = version
        return name

    def make_app(self, version, fail=False):
        folder = os.path.join(self.base, "images", "notes-%s%s" % (version, "-bad" if fail else ""))
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "app.py"), "w") as fh:
            fh.write(NOTES_APP % {"version": version, "fail": fail})
        name = "local/notes@sha256:" + _digest_folder(folder)
        self.images[name] = folder
        return name

    # ------------------------------------------------------------------------------------------------ settings
    def settings(self):
        from test_r93_handover import complete
        record = os.path.join(self.base, "setup.json")
        with open(record, "w") as fh:
            json.dump(complete(), fh)
        wl = os.path.join(self.base, "write-lock-record.json")
        with open(wl, "w") as fh:
            fh.write('{"current": null, "ended": [1]}')
        with open(self.env_file, "w") as fh:
            # No setup record: a release installation's database link is TLS only (#103 R99), which the private
            # socket cluster is not; R99's own tests prove that link. Every update step here is the same either way.
            fh.write("OAP_DATABASE_URL=%s\nOAP_SETUP_RECORD_NOT_USED=%s\nOAP_BASE_URL=https://oap.customer.example\n"
                     "OAP_SESSION_COOKIE_HOST_PREFIX=1\nOAP_API_KEY_PEPPER_FILE=%s\nOAP_FILES_ROOT=%s\n"
                     "OAP_TIMEZONE=America/Chicago\nOAP_DB_WAIT_SECONDS=2\nOAP_WRITE_LOCK_RECORD_FILE=%s\n"
                     % (self.url, record, os.path.join(self.base, "pepper"), os.path.join(self.base, "files"), wl))

    def env(self, image):
        return {"PATH": "/usr/lib/postgresql/18/bin:" + os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.base,
                "OAP_ENV_FILE": self.env_file, "PYTHONPATH": self.images[image], "LANG": "C.UTF-8",
                "OAP_FILES_ROOT": os.path.join(self.base, "files"), "PYTHONDONTWRITEBYTECODE": "1"}

    def cli(self, image, *args, timeout=300):
        r = subprocess.run([sys.executable, "-m", "oap.cli", *args], cwd=self.images[image], env=self.env(image),
                           capture_output=True, text=True, timeout=timeout)
        self.calls.append(("cli", image, args, r.returncode))
        return r

    # ------------------------------------------------------------------------------------------------ services
    def _launch(self, svc, image):
        folder = self.images[image]
        log = open(os.path.join(self.base, "run", "%s.log" % svc), "a")
        if svc == "api":
            self.ports[svc] = free_port()
            argv = [sys.executable, "-m", "uvicorn", "oap.main:app", "--host", "127.0.0.1", "--port",
                    str(self.ports[svc]), "--log-level", "warning"]
            env = self.env(image)
        elif svc == "worker":
            argv, env = [sys.executable, "-m", "oap.cli", "worker"], self.env(image)
        elif svc == "notes":
            self.ports[svc] = free_port()
            argv = [sys.executable, "-I", os.path.join(folder, "app.py"), os.path.join(self.base, "apps-data", "notes"),
                    str(self.ports[svc])]
            env = {"PATH": "/usr/bin:/bin"}
        else:
            raise ValueError(svc)
        self.procs[svc] = subprocess.Popen(argv, cwd=folder, env=env, stdout=log, stderr=subprocess.STDOUT,
                                           start_new_session=True)
        log.close()

    def _kill(self, svc):
        p = self.procs.pop(svc, None)
        if p is None or p.poll() is not None:
            return
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()

    def stop_all(self):
        for svc in list(self.procs):
            self._kill(svc)


class LocalDriver:
    """The Swarm driver's acts, on the World."""

    def __init__(self, world, fail_restore=False, crash_after=None):
        self.w, self.fail_restore, self.crash_after = world, fail_restore, crash_after
        self.reports, self.alerts, self.snapshots = [], [], []

    def running(self):
        return {svc: img for svc, img in self.w.spec.items() if svc in self.w.procs and self.w.procs[svc].poll() is None}

    def writers(self):
        return list(self.w.spec)

    def image_of(self, svc):
        return self.w.spec[svc]

    def room(self):
        st = os.statvfs(self.w.base)
        return st.f_bavail * st.f_frsize, 1 << 20

    def stop(self, svc):
        self.w._kill(svc)
        return self.stopped(svc)

    def stopped(self, svc):
        p = self.w.procs.get(svc)
        return p is None or p.poll() is not None

    def start(self, svc, image):
        if svc == "api" and not self.running():
            # Everything is stopped: what the installation holds now is taken independently of the procedure's own
            # checks, so a test can compare it with the backup set (the rollback starts the API first).
            from oap import update_set
            self.snapshots.append({"db": update_set.db_sums(self.w.params),
                                   "files": tree_digest(os.path.join(self.w.base, "files")),
                                   "notes": tree_digest(os.path.join(self.w.base, "apps-data", "notes"))})
        self.w._kill(svc)
        self.w.spec[svc] = image
        self.w._launch(svc, image)
        if self.crash_after == ("start", svc):
            raise KeyboardInterrupt("planted crash after starting %s" % svc)
        time.sleep(0.3)
        return self.w.procs[svc].poll() is None

    def maintenance(self, on, notice):
        path = os.path.join(self.w.base, "routes", "maintenance.html")
        if on:
            with open(path, "w") as fh:
                fh.write(notice)
        elif os.path.exists(path):
            os.unlink(path)

    def _step(self, step, image, source=None):
        shared = os.path.join(self.w.base, "shared")
        for f in os.listdir(shared):
            os.unlink(os.path.join(shared, f))
        if self.fail_restore and step.startswith("restore-clean:"):
            raise RuntimeError("planted failure: the restore could not run")
        args = ["platform-step", step, "--dir", shared, "--keep", os.path.join(self.w.base, "keep")]
        if source:
            args += ["--source", source]
        r = self.w.cli(image, *args)
        if r.returncode != 0:
            from oap_host.stack_update import StepFailed
            raise StepFailed("platform-step", "%s: %s" % (step, (r.stdout + r.stderr).strip()[-400:]))
        found = sorted(os.listdir(shared))
        if not found:
            return {}
        with open(os.path.join(shared, found[0])) as fh:
            return json.load(fh)

    def platform_step(self, step, image):
        return self._step(step, image)

    def sealed_records(self):
        """6.2 review P62-01: the installation's two sealed records, sealed here with a test publisher's key made for
        the world (never a real seal). Each version of the Platform the world made is one complete allowed state: its
        API and worker at that image's digest, and every application image the world made listed beside them. The
        first is the active state."""
        return sealed_records_for(self.w)

    def folder_step(self, step, part, image):
        src = os.path.join(self.w.base, "files") if part == "files" else os.path.join(self.w.base, "apps-data", part)
        return self._step(step, image, src)

    def migrate(self, image):
        r = self.w.cli(image, "migrate")
        with open(os.path.join(self.w.base, "run", "migrate.log"), "a") as fh:
            fh.write(r.stdout + r.stderr)
        return r.returncode

    def health(self, svc):
        port = self.w.ports.get(svc)
        path = "/readyz" if svc == "api" else "/"
        end = time.monotonic() + (60 if svc == "api" else 10)
        while time.monotonic() < end:
            p = self.w.procs.get(svc)
            if p is None or p.poll() is not None:
                return False, "the process is not running"
            try:
                with urllib.request.urlopen("http://127.0.0.1:%d%s" % (port, path), timeout=3) as r:
                    body = json.loads(r.read() or b"{}")
                    return True, "ready" if svc == "api" else "answered %s" % body.get("version")
            except urllib.error.HTTPError as e:
                return False, "answered %d" % e.code
            except OSError:
                time.sleep(0.3)
        return False, "no answer"

    def audit_verify(self, image):
        r = self.w.cli(image, "audit-verify")
        return r.returncode, r.stdout.strip()[-300:]

    def report(self, row):
        self.reports.append(row)

    def write_lock_before_restore(self, image):
        r = self.w.cli(image, "write-lock-before-restore")
        with open(os.path.join(self.w.base, "run", "write-lock.log"), "a") as fh:
            fh.write(r.stdout + r.stderr)
        return r.returncode == 0

    def alert(self, text):
        self.alerts.append(text)


# ------------------------------------------------------------------------------- the sealed records (P62-01)
_SEALER = {}


def sealed_records_for(world):
    """(folder, publishers): two sealed records whose allowed states are the world's versions of the Platform."""
    apis = list(world.oap_versions.items())
    apps = sorted(n for n in world.images if n not in world.oap_versions)
    states = []
    for name, version in apis:
        parts = {"api": name.rpartition("@")[2], "worker": name.rpartition("@")[2]}
        for j, app in enumerate(apps):
            parts["app-%d" % j] = app.rpartition("@")[2]
        states.append((version, parts))
    return seal_states(os.path.join(world.base, "records"), states)


def seal_states(folder, states):
    """(folder, publishers): an OAP record and a stack record in FOLDER, sealed with a test key, whose allowed states are
    STATES [(LabLynx OAP version, {part: "sha256:..."})], all complete, the first with a plain X.Y.Z version active."""
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from oap_host import package as pkg
    from oap_host import sealed_list as SL
    if "sk" not in _SEALER:
        sk = Ed25519PrivateKey.generate()
        raw = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        _SEALER.update(sk=sk, entry={"name": "Test records publisher", "key_id": hashlib.sha256(raw).hexdigest()[:16],
                                     "public_key": base64.b64encode(raw).decode(), "records": True})
    sk, entry = _SEALER["sk"], _SEALER["entry"]

    def canon(obj):
        return json.dumps(obj, indent=1, sort_keys=True).encode() + b"\n"
    # the active state is the first whose version a sealed record can carry (a pre-release such as 1.0.0-rc.1 cannot)
    act = next((i for i, (v, _p) in enumerate(states) if re.fullmatch(r"\d+\.\d+\.\d+", v)), 0)
    first = states[act][0]
    oap = {"format": 1, "kind": SL.RECORD_KINDS["oap"], "name": "lablynx-oap", "version": first, "images": {}}
    oap_raw = canon(oap)
    oap_fp = pkg.fingerprint(oap_raw)
    allowed = []
    for i, (version, parts) in enumerate(states):
        allowed.append({"order": i + 1, "state": "complete",
                        "versions": {"core": "3.0.3", "entries": "3.0.3", "oap": version},
                        "packages": {"core": "c" * 64, "entries": "d" * 64},
                        "images": {p: {"digest": d} for p, d in parts.items()},
                        "active_records": {"oap": oap_fp, "stack": SL.THIS_RECORD} if i == act else
                        {"oap": "%064x" % (i + 1), "stack": "%064x" % (i + 100)}})
    stack = {"format": 1, "kind": SL.RECORD_KINDS["stack"], "name": "lablynx-one-stack", "version": "3.0.3",
             "packages": {"core": {"name": "lablynx-core", "version": "3.0.3", "manifest_fingerprint": "c" * 64,
                                   "permissions": ["api:entries.read"]},
                          "entries": {"name": "lablynx-entries", "version": "3.0.3", "manifest_fingerprint": "d" * 64,
                                      "permissions": ["api:entries.read"]}},
             "oap": [{"version": first, "release_record_fingerprint": oap_fp}], "allowed_states": allowed}
    os.makedirs(folder, exist_ok=True)
    for kind, raw in (("oap", oap_raw), ("stack", canon(stack))):
        rec = json.loads(raw)
        sig = sk.sign(pkg.statement(rec["name"], rec["version"], pkg.fingerprint(raw)))
        with open(os.path.join(folder, kind + ".json"), "wb") as fh:
            fh.write(raw)
        with open(os.path.join(folder, kind + ".seal.json"), "wb") as fh:
            fh.write(json.dumps(pkg.seal_body(entry["name"], entry["key_id"], base64.b64encode(sig).decode())).encode())
    return folder, {entry["key_id"]: entry}
