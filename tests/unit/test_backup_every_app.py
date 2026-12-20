# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (a recording stand-in for the engine command and stand-in drivers; nothing is run on any server)
"""D.5062 (5.7 step 4.10 on lablynxone-test, 2026-12-11): after a restore onto a reinstall, the Notebook's key was
"no such key". The backup had named only Core (--app lablynx-one), and an application's key lives in a Swarm secret
its service mounts (oap-app-<app>-key-<12 hex>, target oap_api_key), which the backup did not keep; the reinstall made
new keys, and the restored database knows only the backup's.

So, decided by the main session (2026-12-11):
  * a backup covers EVERY installed application: one whose service runs and that the backup does not name is refused
    before anything is closed (a later application can't be missed);
  * each named application's key secret is kept with the other keys (secrets/app-key--<secret name>), and keys-restore
    makes a missing one again under its own name;
  * after a restore, each application's service is moved onto the backup's key secret (the Host has no command that
    brings an application back on a restored key; it owns the service, so this is the smallest change: the key's
    secret only, the service's other settings as they are), and compare says whether each one runs on it.
"""
import json
import os

import pytest

import stack_update_world as W
from oap_host import stack_update as SU
import importlib.util as _iu

_spec = _iu.spec_from_file_location("restore_rehearsal_apps", os.path.join(W.ROOT, "tools", "restore_rehearsal.py"))
RR = _iu.module_from_spec(_spec)
_spec.loader.exec_module(RR)

ENGINE = "do" + "cker"
OLD = {"lablynx-one": "oap-app-lablynx-one-key-aaaaaaaaaaaa", "notebook": "oap-app-notebook-key-bbbbbbbbbbbb"}
NEW = {"lablynx-one": "oap-app-lablynx-one-key-cccccccccccc", "notebook": "oap-app-notebook-key-dddddddddddd"}


class _R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class Engine:
    """Two application services mounting their key secrets; secrets exist by name; volumes are folders."""

    def __init__(self, tmp, mounted, secrets):
        self.mounted, self.secrets, self.calls, self.vols = dict(mounted), set(secrets), [], {}
        for v in ("restore-keys", "write-lock-record"):
            os.makedirs(os.path.join(tmp, v))
            self.vols["lablynxone_" + v] = os.path.join(tmp, v)

    def __call__(self, argv, **kw):
        assert argv[0] == ENGINE
        a = argv[1:]
        self.calls.append(a)
        if a[:2] == ["service", "ls"]:
            return _R(out="\n".join("oap-app-" + s for s in self.mounted) + "\nlablynxone_api\n")
        if a[:2] == ["service", "inspect"]:
            name = a[2]
            spec = {"TaskTemplate": {"ContainerSpec": {"Image": "img", "Secrets": []}}}
            if name.startswith("oap-app-"):
                short = name[len("oap-app-"):]
                spec["TaskTemplate"]["ContainerSpec"]["Secrets"] = [
                    {"SecretName": self.mounted[short], "File": {"Name": "oap_api_key", "UID": "10001", "GID": "10001",
                                                                "Mode": 256}}]
            return _R(out=json.dumps([{"Spec": spec}]))
        if a[:2] == ["service", "update"]:
            name = a[-1]
            short = name[len("oap-app-"):]
            add = a[a.index("--secret-add") + 1]
            self.mounted[short] = dict(x.split("=", 1) for x in add.split(","))["source"]
            return _R()
        if a[:2] == ["secret", "inspect"]:
            n = a[-1]
            return _R(0) if n in self.secrets or n == "lablynxone_oap_pepper" else _R(1)
        if a[:2] == ["service", "create"]:
            # the keys task: python -I -c SCRIPT RUN NAME...; each named secret's value lands in the run's folder
            i = a.index("-c")
            run, names = a[i + 2], a[i + 3:]
            d = os.path.join(self.vols["lablynxone_restore-keys"], run, "secrets")
            for n in names:
                with open(os.path.join(d, n), "w") as fh:
                    fh.write("value of " + n)
            return _R()
        if a[:2] == ["secret", "create"]:
            self.secrets.add(a[2])
            return _R()
        if a[:2] == ["volume", "inspect"]:
            return _R(out=self.vols[a[-1]]) if a[-1] in self.vols else _R(1)
        if a[:2] == ["service", "ps"]:
            return _R(out="Complete 1 second ago")
        if a[:2] == ["config", "inspect"]:
            return _R(1)
        return _R()


def driver(tmp, mounted=OLD, secrets=None, apps=None):
    eng = Engine(str(tmp), mounted, secrets if secrets is not None else set(mounted.values()))
    d = RR.SwarmKeysDriver("lablynxone", run=eng, sleep=lambda *_: None,
                           apps=apps if apps is not None else {k: "oap-app-" + k for k in mounted})
    d.own = lambda p: None
    return d, eng


# ------------------------------------------------------------------------------------- every installed application
def test_the_installed_applications_are_read_from_the_running_services(tmp_path):
    d, _ = driver(tmp_path)
    assert d.installed_apps() == ["oap-app-lablynx-one", "oap-app-notebook"]


class Plain:
    """A stand-in whose installed applications are given; anything else it is asked fails the test."""

    def __init__(self, installed):
        self.installed = installed

    def installed_apps(self):
        return list(self.installed)

    def running(self):
        raise AssertionError("refused before anything is read or closed")


def test_planted_fault_an_installed_application_left_out_is_refused_before_anything_is_closed(tmp_path):
    u = RR.Rehearsal(Plain(["oap-app-lablynx-one", "oap-app-notebook"]), str(tmp_path))
    code = u.backup_run("rx-1", "t", ["lablynx-one"], {"lablynx-one": "oap-app-lablynx-one-data"},
                        {"lablynx-one": "oap-app-lablynx-one"})
    assert code == 2
    assert not os.path.exists(os.path.join(str(tmp_path), "open"))
    assert not os.path.exists(u.folder("rx-1"))


# ------------------------------------------------------------------------------------- the applications' keys
def test_each_applications_key_secret_is_kept_under_its_own_name(tmp_path):
    d, eng = driver(tmp_path)
    sums = d.keys_copy("rb1")
    assert "secrets/app-key--" + OLD["notebook"] in sums and "secrets/app-key--" + OLD["lablynx-one"] in sums
    create = [c for c in eng.calls if c[:2] == ["service", "create"]][0]
    assert "source=%s,target=app-key--%s,uid=10001,gid=10001,mode=0400" % (OLD["notebook"], OLD["notebook"]) in create
    assert d.app_keys() == OLD


def test_after_a_reinstall_the_backups_key_secrets_are_read_by_name_and_made_again_when_missing(tmp_path):
    d, eng = driver(tmp_path)
    want = d.keys_copy("rb1")
    # the reinstall: the services mount new secrets; the backup's notebook secret is gone, Core's is still there
    eng.mounted = dict(NEW)
    eng.secrets = set(NEW.values()) | {OLD["lablynx-one"]}
    now = d.keys_now(app_secrets=list(OLD.values()))
    assert ("secrets/app-key--" + OLD["lablynx-one"]) in now and ("secrets/app-key--" + OLD["notebook"]) not in now
    got = d.keys_put_back("rb1", want)
    assert got["created"] == ["secrets/app-key--" + OLD["notebook"]] and not got["refused"]
    assert OLD["notebook"] in eng.secrets
    assert ["secret", "create", OLD["notebook"]] == [c[:3] for c in eng.calls if c[:2] == ["secret", "create"]][-1]


def test_each_application_is_moved_onto_the_backups_key_and_compare_says_so(tmp_path):
    d, eng = driver(tmp_path, mounted=NEW, secrets=set(NEW.values()) | set(OLD.values()))
    assert d.app_keys() == NEW
    moved = d.use_app_keys(OLD)
    assert moved == {"lablynx-one": "moved", "notebook": "moved"}
    up = [c for c in eng.calls if c[:2] == ["service", "update"]]
    assert all("--secret-rm" in c and "--detach=false" in c for c in up)
    assert "source=%s,target=oap_api_key,uid=10001,gid=10001,mode=0400" % OLD["notebook"] in up[-1]
    assert d.app_keys() == OLD
    assert d.use_app_keys(OLD) == {"lablynx-one": "already", "notebook": "already"}


def test_an_application_with_no_key_in_the_backup_is_named_not_guessed(tmp_path):
    d, _ = driver(tmp_path, mounted=NEW, secrets=set(NEW.values()))
    got = d.use_app_keys({"lablynx-one": OLD["lablynx-one"]})
    assert got == {"lablynx-one": "the backup's key secret %s is missing" % OLD["lablynx-one"],
                   "notebook": "not in the backup"}


class Now:
    def __init__(self, keys):
        self.keys = keys

    def running(self):
        return {"api": "img"}

    def platform_step(self, step, image):
        return {"schema": "s", "tables": {}} if step == "db-sums" else {}

    def folder_step(self, step, part, image):
        return {"tree_sha256": "1" * 64}

    def keys_now(self, app_secrets=None):
        assert app_secrets == sorted(OLD.values()), "the backup's application keys are read by name"
        return {"secrets/oap_pepper": "p"}

    def app_keys(self):
        return dict(self.keys)


def _kept(root):
    os.makedirs(os.path.join(root, "rehearsals", "rx-1"))
    plan = {"update_id": "rx-1", "kind": "backup", "approved_by": "t", "from": {"version": "installed", "images": {}},
            "to": {"version": "installed", "images": {}}, "folders": [], "volumes": {}, "app_services": {}}
    keys = {"secrets/oap_pepper": "p"}
    st = {"plan": plan, "fingerprint": "f" * 64, "phase": "done", "done": [],
          "set": {"complete": True, "keys": keys, "app_keys": dict(OLD), "counts": {}, "db_sums": {"schema": "s", "tables": {}},
                  "parts": {"files": {"tree_sha256": "1" * 64}}}}
    with open(os.path.join(root, "rehearsals", "rx-1", "state.json"), "w") as fh:
        json.dump(st, fh)


@pytest.mark.parametrize("keys,equal", [(OLD, True), (NEW, False)])
def test_compare_is_equal_only_when_every_application_runs_on_the_backups_key(tmp_path, keys, equal):
    _kept(str(tmp_path))
    got = RR.Rehearsal(Now(keys), str(tmp_path)).compare("rx-1")
    assert got["equal"] is equal
    assert set(got["app_keys"].values()) == {"the backup's" if equal else "another key"}


# ------------------------------------------------------------------------------------- use-app-keys (repair, by name)
def test_use_app_keys_moves_named_applications_onto_named_existing_key_secrets(tmp_path):
    d, eng = driver(tmp_path, mounted=NEW, secrets=set(NEW.values()) | set(OLD.values()))
    root = str(tmp_path / "state")
    u = RR.Rehearsal(d, root)
    assert u.use_app_keys(["notebook=" + OLD["notebook"], "lablynx-one=" + OLD["lablynx-one"]], "t", "why") == 0
    assert d.app_keys() == OLD
    with open(os.path.join(root, "records.jsonl")) as fh:
        row = json.loads(fh.readlines()[-1])
    assert row["kind"] == "app-keys" and row["result"] == "done" and row["by"] == "t" and row["why"] == "why"
    assert row["app_keys"] == {"lablynx-one": "moved", "notebook": "moved"}


@pytest.mark.parametrize("arg", ["notebook=oap-app-notebook-key-eeeeeeeeeeee", "notebook=lablynxone_oap_pepper",
                                 "notebook", "other=" + OLD["notebook"]])
def test_use_app_keys_refuses_a_missing_or_foreign_secret_or_an_unknown_application(tmp_path, arg):
    d, eng = driver(tmp_path, mounted=NEW, secrets=set(NEW.values()) | set(OLD.values()))
    u = RR.Rehearsal(d, str(tmp_path / "state"))
    assert u.use_app_keys([arg], "t", "why") == 2
    assert d.app_keys() == NEW
    assert not [c for c in eng.calls if c[:2] == ["service", "update"]]


def test_use_app_keys_refuses_while_a_run_is_open(tmp_path):
    d, eng = driver(tmp_path, mounted=NEW, secrets=set(NEW.values()) | set(OLD.values()))
    root = str(tmp_path / "state")
    os.makedirs(root)
    with open(os.path.join(root, "open"), "w") as fh:
        fh.write("rehearsal:r1")
    assert RR.Rehearsal(d, root).use_app_keys(["notebook=" + OLD["notebook"]], "t", "why") == 2
    assert d.app_keys() == NEW


# ------------------------------------------------------------------------------------- the Host's own parts
def test_the_swarm_driver_names_the_hosts_parts_with_the_stacks_volumes(tmp_path):
    d, _ = driver(tmp_path)
    assert d.HOST_PARTS == ("host-state", "host-app-settings")
    assert d.volumes["host-state"] == "lablynxone_host-state"
    assert d.volumes["host-app-settings"] == "lablynxone_host-app-settings"


class HostParts(Plain):
    """Takes a backup's plan and stops there: what the plan names is the test."""
    HOST_PARTS = ("host-state", "host-app-settings")
    volumes = {"host-state": "lablynxone_host-state", "host-app-settings": "lablynxone_host-app-settings"}

    def running(self):
        return {}            # no API: refused after the plan is made, before anything closes


def test_a_backup_covers_the_hosts_parts_so_a_restore_brings_back_the_hosts_keys(tmp_path):
    u = RR.Rehearsal(HostParts(["oap-app-notebook"]), str(tmp_path))
    plan = u.backup_plan("rx-1", "t", ["notebook"], {"notebook": "oap-app-notebook-data"}, {"notebook": "oap-app-notebook"},
                         {"api": "img"})
    assert plan["folders"] == ["notebook", "host-state", "host-app-settings"]
    assert plan["volumes"]["host-state"] == "lablynxone_host-state"
    assert plan["volumes"]["host-app-settings"] == "lablynxone_host-app-settings"
