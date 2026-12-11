# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (the Swarm driver is given a recording stand-in for the docker command; nothing is run on any server)
"""The update procedure's Swarm driver (host/oap_host/stack_update.py, SwarmDriver), against a recording stand-in for
the docker command that keeps a small Swarm's state (services, images, replicas, volumes as scratch folders, one-off
tasks and their exit codes). It proves what the driver asks of Swarm, which the end-to-end tests
(test_stack_update.py) cannot see:

  * every command names only the stack's own services and volumes, and the applications the plan names;
  * Swarm is never left to roll a service back or carry on past a failed task by itself (R68 (5)): every image move
    carries --update-failure-action pause;
  * the platform's steps run as one-off tasks of the API image with the database owner's secret file (a clean restore
    remakes the whole schema), and the data change runs as the API's own account; the Host writes no database address;
  * the maintenance page file is written into the routes volume when the update closes and removed when it reopens;
  * a failed health check moves every changed service back to its earlier image.
"""
import json
import os

import pytest

import stack_update_world  # noqa: F401  (puts host/ on the path)
from oap_host import stack_update as SU

STACK = "lablynxone"
OLD = {s: "lablynx/lablynxone-%s@sha256:%s" % ("host" if s == "relay" else s, c * 64)
       for s, c in (("api", "1"), ("worker", "2"), ("admin", "3"), ("host", "4"), ("relay", "4"), ("front", "5"),
                    ("db", "6"))}
OLD["backup"] = OLD["db"]
OLD["backup-nightly"] = OLD["api"]
NEW = dict(OLD, api="lablynx/lablynxone-api@sha256:" + "a" * 64, worker="lablynx/lablynxone-worker@sha256:" + "b" * 64,
           **{"backup-nightly": "lablynx/lablynxone-api@sha256:" + "a" * 64})



@pytest.fixture(autouse=True)
def _no_real_chown(monkeypatch):
    """D.4777: the driver gives its own volumes to the steps' account with os.chown, which a test account can't do;
    here it is recorded instead (test_the_update_tools_own_volumes_belong_to_the_steps_account checks the calls)."""
    monkeypatch.setattr(SU.SwarmDriver, "own", lambda self, path: None)


class R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class FakeSwarm:
    def __init__(self, tmp, fail_health=False):
        self.calls, self.tasks, self.fail_health = [], [], fail_health
        self.svcs = {"%s_%s" % (STACK, s): {"image": img, "replicas": 1} for s, img in OLD.items()}
        self.svcs["srv1-lablynx-one--3.0.3"] = {"image": "lablynx/runner-python@sha256:" + "c" * 64, "replicas": 1}
        self.vols = {}
        for v in ("oap-files-1-0-0", "db-data-1-0-0", "host-routes", "update-sets", "update-shared", "app-one-data"):
            os.makedirs(os.path.join(tmp, v))
            self.vols["%s_%s" % (STACK, v)] = os.path.join(tmp, v)
        self.task_state = {}

    def __call__(self, argv, **kw):
        assert argv[0] == "docker"
        a = argv[1:]
        self.calls.append(a)
        if a[:2] == ["service", "ls"]:
            return R(out="\n".join(n for n in self.svcs if n.startswith(STACK + "_")))
        if a[:2] == ["service", "inspect"]:
            s = self.svcs[a[2]]
            spec = {"TaskTemplate": {"ContainerSpec": {"Image": s["image"], "Env": [
                "OAP_ENV_FILE=/run/secrets/oap.env",
                "OAP_DATABASE_URL=postgresql://oap_rt@db:5432/lablynx_one?sslmode=verify-full&sslrootcert=/etc/oap/db-tls/ca.crt",
                "OAP_DATABASE_PASSWORD_FILE=/run/secrets/lablynxone_db_password"],
                "Secrets": [{"SecretName": "lablynxone_db_runtime_password", "File": {"Name": "lablynxone_db_password"}}],
                "Configs": [{"ConfigName": "lablynxone_db_tls_ca", "File": {"Name": "/etc/oap/db-tls/ca.crt"}}]},
                "Networks": [{"Target": "lablynxone_db"}, {"Target": "lablynxone_edge"}]}}
            return R(out=json.dumps([{"Spec": spec}]))
        if a[:2] == ["service", "scale"]:
            name, n = a[-1].split("=")
            self.svcs[name]["replicas"] = int(n)
            return R()
        if a[:2] == ["service", "update"]:
            self.svcs[a[-1]]["image"] = a[a.index("--image") + 1]
            return R()
        if a[:2] == ["service", "ps"]:
            name = a[2]
            if name in self.task_state:
                return R(out=self.task_state[name])
            on = self.svcs[name]["replicas"] > 0
            if "-q" in a:
                return R(out="task1" if on else "")
            return R(out="Running 3 seconds ago" if on else "")
        if a[:2] == ["service", "rm"]:
            self.task_state.pop(a[2], None)
            return R()
        if a[:2] == ["service", "create"]:
            return self.create(a[2:])
        if a[:2] == ["volume", "inspect"]:
            name = a[-1]
            if name not in self.vols:
                return R(1, err="no such volume")
            return R(out=self.vols[name])
        if a[:2] == ["volume", "create"]:
            return R()
        if a[:2] == ["service", "logs"]:
            return R(out=getattr(self, "task_log", ""))
        # 5.7 (2026-12-11): the API's readiness is asked inside its own running container, on its loopback (D.3996)
        if a[0] == "ps" and "-q" in a:
            svc = [f.rsplit("=", 1)[1] for f in a if f.startswith("label=com.docker.swarm.service.name=")][0]
            return R(out=("c0ffee%x" % len(svc)) if self.svcs.get(svc, {}).get("replicas") else "")
        if a[0] == "exec":
            assert a[1] == "c0ffee%x" % len(STACK + "_api") and "127.0.0.1:8710/readyz" in a[-1]
            bad = self.fail_health and self.svcs[STACK + "_api"]["image"] == NEW["api"]
            return R(1, out='{"database": "ok", "migrations": "behind"}') if bad else R(out='{"database": "ok"}')
        raise AssertionError("unexpected docker call: %s" % a)

    def create(self, a):
        flags, pos, i = [], [], 0
        while i < len(a):
            if a[i].startswith("--") and "=" in a[i]:
                flags.append((a[i], None))
                i += 1
            elif a[i].startswith("--"):
                flags.append((a[i], a[i + 1]))
                i += 2
            else:
                pos = a[i:]
                break
        name = dict(flags)["--name"]
        image, argv = pos[0], pos[1:]
        # 5.6 offline pass (2026-12-11): the engine runs --entrypoint with the arguments after the image; without it, the
        # image's own entry runs first (the API image's runs `oap.cli migrate`, build/api/entry.sh)
        entry = dict(flags).get("--entrypoint")
        if entry:
            argv = [entry] + argv
        self.tasks.append({"flags": flags, "image": image, "argv": argv, "entry": entry})
        code = 0
        shared = self.vols[STACK + "_update-shared"]
        if "platform-step" in argv:
            step = argv[argv.index("platform-step") + 1]
            word, _, arg = step.partition(":")
            answer = {"read-only-state": {"read_only": False}, "counts": {"teams": 3},
                      "db-sums": {"tables": {"teams": "x"}, "schema": "s"},
                      "folder-tree": {"tree_sha256": "b" * 64, "entries": 1},
                      "db-version": {"server_version_num": 180007, "major": 18},
                      "update-record": {"sent": "now"}}.get(word)
            if word == "part-check":
                answer = {"name": arg, "sha256": "e" * 64, "size": 1, "tree_sha256": "b" * 64, "entries": 1}
            if answer is not None:
                with open(os.path.join(shared, ("part-%s.json" % arg) if word == "part-check" else word + ".json"), "w") as fh:
                    json.dump(answer, fh)
        if "platform-step" in argv and getattr(self, "fail_step", None) == argv[argv.index("platform-step") + 1]:
            code = 1
        if argv[:2] == ["python", "-c"] and "readyz" in argv[2] and self.fail_health \
                and self.svcs[STACK + "_api"]["image"] == NEW["api"]:
            code = 1
        self.task_state[name] = "Complete 1 second ago|" if code == 0 else "Failed 1 second ago|task: non-zero exit (%d)" % code
        return R()


def plan(**extra):
    p = {"update_id": "u-swarm-1", "approved_by": "John Jones (test)", "downtime_notice": "Planned downtime.",
         "starting_versions": ["1.0.0"], "from": {"version": "1.0.0", "images": dict(OLD, **{"one": "lablynx/runner-python@sha256:" + "c" * 64})},
         "to": {"version": "1.0.1", "images": dict(NEW, **{"one": "lablynx/runner-python@sha256:" + "c" * 64})},
         "folders": ["one"], "app_services": {"one": "srv1-lablynx-one--3.0.3"},
         "volumes": {"one": "lablynxone_app-one-data"}}
    p.update(extra)
    return p


def records(tmp_path):
    """6.2 review P62-01: the installation's sealed records, made with a test key, allowing OLD and then NEW."""
    import stack_update_world as W

    def parts(images):
        out = {s: images[s].rpartition("@")[2] for s in ("api", "worker", "admin", "host", "front", "db")}
        out["runner-python"] = "sha256:" + "c" * 64
        return out
    folder, pubs = W.seal_states(str(tmp_path / "records"), [("1.0.0", parts(OLD)), ("1.0.1", parts(NEW))])
    pub_file = str(tmp_path / "publishers.json")
    with open(pub_file, "w") as fh:
        json.dump({"publishers": list(pubs.values())}, fh)
    return folder, pub_file


def run(tmp_path, fail_health=False):
    fake = FakeSwarm(str(tmp_path / "vols"), fail_health=fail_health)
    p = plan()
    folder, pub_file = records(tmp_path)
    d = SU.SwarmDriver(STACK, volumes=p["volumes"], apps=p["app_services"], run=fake, sleep=lambda s: None,
                       records=folder, publishers=pub_file)
    d.maintenance_seen = []
    real = d.maintenance

    def seen(on, notice):
        real(on, notice)
        d.maintenance_seen.append(os.path.exists(os.path.join(fake.vols[STACK + "_host-routes"], "maintenance.html")))
    d.maintenance = seen
    code = SU.Update(d, str(tmp_path / "state"), log=lambda *_: None).run(p)
    return fake, d, code


def test_the_driver_names_only_the_stacks_own_services_and_volumes(tmp_path):
    fake, _d, code = run(tmp_path)
    assert code == 0
    for c in fake.calls:
        for word in c:
            for name in (w for w in word.replace(",", " ").replace("=", " ").split() if "_" in w or "--" in w):
                if name.startswith(("lablynxone", "srv1-lablynx-one--", "--", "/", "{{", "label", "com.", "source",
                                    "target", "OAP_", "postgresql", "lablynx/")):
                    continue
                raise AssertionError("a name outside the stack: %s in %s" % (name, c))


def test_swarm_never_rolls_back_or_carries_on_by_itself(tmp_path):
    fake, _d, _code = run(tmp_path)
    moves = [c for c in fake.calls if c[:2] == ["service", "update"]]
    assert moves and all(c[c.index("--update-failure-action") + 1] == "pause" for c in moves)
    assert all("--rollback-parallelism" in c for c in moves)


def test_platform_steps_run_as_the_owner_and_the_data_change_as_the_api(tmp_path):
    fake, _d, _code = run(tmp_path)
    steps = [t for t in fake.tasks if "platform-step" in t["argv"]]
    mig = [t for t in fake.tasks if t["argv"][-1:] == ["migrate"]]
    assert steps and len(mig) == 1
    for t in steps:
        env = [v for k, v in t["flags"] if k == "--env"]
        # the Host hands over only the owner's secret file; the platform's step uses it on its own address
        assert "OAP_STEP_OWNER_PASSWORD_FILE=/run/secrets/lablynxone_db_owner_password" in env, env
        assert any(v.startswith("source=lablynxone_db_password,") for k, v in t["flags"] if k == "--secret")
    env = [v for k, v in mig[0]["flags"] if k == "--env"]
    assert any(e.startswith("OAP_DATABASE_URL=postgresql://oap_rt@") for e in env)
    assert mig[0]["image"] == NEW["api"]
    # the earlier version's code backs up, the next version's code checks and ends
    backups = [t for t in steps if t["argv"][t["argv"].index("platform-step") + 1].startswith(("backup:", "folder-backup:"))]
    assert backups and all(t["image"] == OLD["api"] for t in backups)
    ends = [t for t in steps if t["argv"][t["argv"].index("platform-step") + 1].startswith("update-end:")]
    assert [t["image"] for t in ends] == [NEW["api"]]
    for t in steps:
        mounts = [v for k, v in t["flags"] if k == "--mount"]
        assert "type=volume,source=lablynxone_update-sets,target=/var/lib/oap-backups" in mounts
        assert "type=volume,source=lablynxone_oap-files-1-0-0,target=/var/lib/oap" in mounts


def test_everything_that_writes_stops_and_the_maintenance_page_comes_and_goes(tmp_path):
    fake, d, code = run(tmp_path)
    assert code == 0
    stopped = [c[-1].split("=")[0] for c in fake.calls if c[:2] == ["service", "scale"] and c[-1].endswith("=0")]
    for s in ("worker", "backup", "backup-nightly", "host", "relay", "admin", "api"):
        assert STACK + "_" + s in stopped
    assert "srv1-lablynx-one--3.0.3" in stopped
    assert STACK + "_db" not in stopped and STACK + "_front" not in stopped
    assert stopped.index(STACK + "_worker") < stopped.index(STACK + "_api")
    assert d.maintenance_seen == [True, False]
    assert fake.svcs[STACK + "_api"]["image"] == NEW["api"] and fake.svcs[STACK + "_worker"]["image"] == NEW["worker"]
    assert all(s["replicas"] == 1 for s in fake.svcs.values())


def test_a_failed_health_check_moves_every_changed_service_back(tmp_path):
    fake, d, code = run(tmp_path, fail_health=True)
    assert code == 1
    restores = [t for t in fake.tasks if "platform-step" in t["argv"] and "restore-clean" in " ".join(t["argv"])]
    assert len(restores) == 1 and restores[0]["image"] == OLD["api"]
    assert {s: fake.svcs[STACK + "_" + s]["image"] for s in OLD} == OLD
    assert all(s["replicas"] == 1 for s in fake.svcs.values())
    assert d.maintenance_seen == [True, False]


def test_the_lasting_record_goes_into_the_audit_log_once_from_the_running_api(tmp_path):
    """R14, R68 (12): after writes reopen, one platform step of the API image that now runs sends the outcome."""
    import base64
    fake, _d, code = run(tmp_path)
    assert code == 0
    sent = [t for t in fake.tasks if "platform-step" in t["argv"]
            and t["argv"][t["argv"].index("platform-step") + 1].startswith("update-record:")]
    assert len(sent) == 1 and sent[0]["image"] == NEW["api"]
    text = sent[0]["argv"][sent[0]["argv"].index("platform-step") + 1].split(":", 1)[1]
    row = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    assert row["update_id"] == "u-swarm-1" and row["result"] == "ok" and row["approved_by"] == "John Jones (test)"
    assert row["postgres_major"] == 18 and row["record_sha256"]
    assert not os.listdir(str(tmp_path / "state" / "outbox"))


def test_going_back_marks_the_credentials_in_the_stacks_own_record_volume(tmp_path):
    """R72 (5) under the Swarm driver: the platform's own command, with the stack's write-lock-record volume mounted
    for that one task, as the API's account (not the database owner)."""
    fake = FakeSwarm(str(tmp_path / "vols"))
    d = SU.SwarmDriver(STACK, run=fake, sleep=lambda s: None)
    assert d.write_lock_before_restore(OLD["api"])
    t = fake.tasks[-1]
    assert t["image"] == OLD["api"] and t["argv"] == ["python", "-m", "oap.cli", "write-lock-before-restore"]
    mounts = [v for k, v in t["flags"] if k == "--mount"]
    assert "type=volume,source=lablynxone_write-lock-record,target=/etc/oap/write-lock" in mounts
    assert not any(v.startswith("source=lablynxone_db_password,") for k, v in t["flags"] if k == "--secret")


def test_a_plan_cannot_point_the_driver_at_another_stacks_volume():
    with pytest.raises(SU.Refused):
        SU.SwarmDriver(STACK, volumes={"files": "otherstack_oap-files"})
    with pytest.raises(SU.Refused):
        SU.SwarmDriver(STACK, apps={"api": "lablynxone_api"})


def test_an_applications_provisioned_volume_is_taken_only_for_that_application():
    """D.4249: on a server whose Host provisions through /v1, LabLynx.One's data volume is oap-app-lablynx-one-data
    (provisioner.py), not a lablynxone_ volume. The driver takes exactly that name for the application the plan names,
    and still refuses it for any other part, for an application the plan doesn't name, and another application's."""
    d = SU.SwarmDriver(STACK, volumes={"lablynx-one": "oap-app-lablynx-one-data"},
                       apps={"lablynx-one": "oap-app-lablynx-one"})
    assert d.volumes["lablynx-one"] == "oap-app-lablynx-one-data"
    with pytest.raises(SU.Refused):
        SU.SwarmDriver(STACK, volumes={"lablynx-one": "oap-app-lablynx-one-data"})
    with pytest.raises(SU.Refused):
        SU.SwarmDriver(STACK, volumes={"files": "oap-app-files-data"}, apps={"lablynx-one": "oap-app-lablynx-one"})
    with pytest.raises(SU.Refused):
        SU.SwarmDriver(STACK, volumes={"lablynx-one": "oap-app-other-app-data"},
                       apps={"lablynx-one": "oap-app-lablynx-one", "other-app": "oap-app-other-app"})


def test_the_update_tools_own_volumes_are_made_on_first_use_by_a_backup(tmp_path):
    """D.4775: a backup (no room() call) mounts the shared volume for its first platform step. On a server where the
    update tool has never run, that volume doesn't exist yet; the driver makes it, under the stack's label, and makes
    no other volume (a missing data volume is still an error)."""
    fake = FakeSwarm(str(tmp_path / "vols"))
    made = []

    def create_volume(a):
        name = a[-1]
        made.append(a)
        path = str(tmp_path / "vols" / ("made-" + name))
        os.makedirs(path, exist_ok=True)
        fake.vols[name] = path
        return R()
    orig = fake.__call__

    class F:
        calls = fake.calls

        def __call__(self, argv, **kw):
            if argv[1:3] == ["volume", "create"]:
                return create_volume(argv[3:])
            return orig(argv, **kw)
    del fake.vols[STACK + "_update-shared"]
    d = SU.SwarmDriver(STACK, run=F(), sleep=lambda s: None)
    assert d.mountpoint("shared").endswith("made-" + STACK + "_update-shared")
    assert made == [["--label", "com.docker.stack.namespace=" + STACK, STACK + "_update-shared"]]
    del fake.vols[STACK + "_db-data-1-0-0"]
    with pytest.raises(RuntimeError):
        d.mountpoint("db")
    assert len(made) == 1


def test_a_failed_platform_steps_own_last_line_reaches_the_journal_with_secrets_hidden(tmp_path):
    """D.4776: the one-off task is removed after it fails; its last log lines are read first, so StepFailed says why
    (a live 5.7 backup said only 'read-only-state ended with exit 1'). A password in the line is never kept."""
    fake = FakeSwarm(str(tmp_path / "vols"))
    fake.fail_step = "read-only-state"
    fake.task_log = ("Traceback (most recent call last):\n"
                     "oap.db.ConnectError: password authentication failed for user oap password=hunter2\n")
    d = SU.SwarmDriver(STACK, run=fake, sleep=lambda s: None)
    with pytest.raises(SU.StepFailed) as e:
        d.platform_step("read-only-state", OLD["api"])
    why = str(e.value)
    assert "password authentication failed for user oap" in why
    assert "hunter2" not in why and "[hidden]" in why
    assert ["service", "logs", "--no-trunc", "--tail", "40", "lablynxone_update-task"] in fake.calls


def test_the_update_tools_own_volumes_belong_to_the_steps_account(tmp_path, monkeypatch):
    """D.4777: the platform's steps run as the API's account (10001) and write into the shared and sets volumes; a new
    volume belongs to root, so the live backup's first step failed 'Permission denied'. The driver gives both volumes
    to that account (0700), and corrects a wrong owner on an existing one; data volumes are never touched."""
    fake = FakeSwarm(str(tmp_path / "vols"))
    owned = []
    d = SU.SwarmDriver(STACK, run=fake, sleep=lambda s: None)
    monkeypatch.setattr(d, "own", lambda p: owned.append(p))
    d.mountpoint("shared")
    d.mountpoint("sets")
    d.mountpoint("db")
    assert owned == [fake.vols[STACK + "_update-shared"], fake.vols[STACK + "_update-sets"]]
    assert SU.TASK_UID == 10001
    flags = []
    d.task(OLD["api"], ["true"])
    t = fake.tasks[-1]
    assert ("--user", "10001:10001") in t["flags"]
