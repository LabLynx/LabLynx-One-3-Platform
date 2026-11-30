# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The server's side of host.json's commands that are not plain service calls.

    python -m oap_host.commands [--root ROOT] health APP VERSION
    python -m oap_host.commands [--root ROOT] step read_only on|off
    python -m oap_host.commands [--root ROOT] step db_counts
    python -m oap_host.commands [--root ROOT] step db_backup FILE
    python -m oap_host.commands [--root ROOT] step db_restore FILE
    python -m oap_host.commands [--root ROOT] app_step limits UNIT MEMORY_MB TASKS
    python -m oap_host.commands [--root ROOT] app_step account UNIT
    python -m oap_host.commands [--root ROOT] app_step backup|restore APP FILE
    python -m oap_host.commands [--root ROOT] health APP VERSION UNIT
    python -m oap_host.commands [--root ROOT] unit_alive APP VERSION UNIT
    python -m oap_host.commands [--root ROOT] app_step unit_account UNIT_SERVICE
    python -m oap_host.commands [--root ROOT] app_step unit_limits UNIT_SERVICE MEMORY_MB TASKS
    python -m oap_host.commands [--root ROOT] app_step unit_backup|unit_restore APP--UNIT FILE
    python -m oap_host.commands [--root ROOT] app_step unit_reach add APP UNIT UNIT_PORT APP_PORT
    python -m oap_host.commands [--root ROOT] app_step unit_reach remove APP UNIT

The Host names these in host.json like any other command, so a pretend root can stand in for them.

health asks an application, or one of its units, at the port and path the Host gave it, and unit_alive asks a unit once, asks LabLynx OAP at platform_health in
host.json, and for the Host itself asks whether the service is active and the new code can run.

step starts LabLynx OAP's own update step as a service. The step runs as the platform's account and from
the platform's code: the Host never touches the database. A backup is named by its file name only. The
platform keeps it in a folder of its own that the Host can neither read nor write, and restores only a backup
it made itself, unchanged since. The step folder holds counts.json and nothing a step reads.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

WAIT_SECONDS = 60


def conf_of(root):
    with open(os.path.join(root, "etc/oap-host/host.json"), encoding="utf-8") as fh:
        return json.load(fh)


def answers(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status == 200
    except (OSError, ValueError):
        return False


def wait_for(url):
    until = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < until:
        if answers(url):
            return True
        time.sleep(1)
    return False


def env_file(path):
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if "=" in line:
                k, v = line.rstrip("\n").split("=", 1)
                out[k] = v
    return out


def health(root, conf, app, version):
    if app == "lablynx-oap":
        current = os.path.basename(os.readlink(os.path.join(root, "opt/lablynx/oap-current")))
        return current == version and wait_for(conf["platform_health"])
    if app == "oap-host":
        release = os.path.join(root, "opt/lablynx/oap-host-releases", version, "server")
        running = subprocess.run(conf["commands"]["service"] + ["is-active", "oap-host.service"], capture_output=True).returncode == 0
        ran = subprocess.run([sys.executable, "-m", "oap_host", "steps"], capture_output=True, env=dict(os.environ, PYTHONPATH=release)).returncode == 0
        return running and ran
    env = env_file(os.path.join(root, "etc/oap-apps/%s--%s.env" % (app, version)))
    return wait_for("http://127.0.0.1:%s%s" % (env["OAP_APP_PORT"], env["OAP_APP_HEALTH"]))


def unit_url(root, app, version, unit):
    env = env_file(os.path.join(root, "etc/oap-apps/%s--%s--%s.env" % (app, version, unit)))
    return "http://127.0.0.1:%s%s" % (env["OAP_UNIT_PORT"], env["OAP_UNIT_HEALTH"])


def start_step(conf, step):
    unit = "oap-platform-step@%s.service" % subprocess.run(["systemd-escape", step], capture_output=True, text=True, check=True).stdout.strip()
    return subprocess.run(conf["commands"]["service"] + ["start", unit], capture_output=True).returncode == 0


def step(root, conf, name, args):
    folder = os.path.join(root, conf.get("platform_step_dir", "var/lib/oap-host/platform-step"))
    if name == "read_only":
        return start_step(conf, "read-only-on" if args[0] == "on" else "read-only-off")
    if name == "db_counts":
        ok = start_step(conf, "counts")
        if ok:
            with open(os.path.join(folder, "counts.json"), encoding="utf-8") as fh:
                print(fh.read())
        return ok
    if name in ("db_backup", "db_restore"):
        return start_step(conf, "%s:%s" % ("backup" if name == "db_backup" else "restore", os.path.basename(args[0])))
    return False


def app_step(conf, verb, args):
    """An application's root step, as a service: oap-app-step@<verb>:<what>.service, which checks what it is given for
    itself. limits UNIT MEMORY_MB TASKS sets an instance's limits before it starts. The step reads its ceilings from
    host.json itself."""
    if verb in ("limits", "account") and len(args) == (3 if verb == "limits" else 1):
        template, _, instance = args[0].removesuffix(".service").partition("@")
        what = ":".join([verb, "node" if template == "oap-app-node" else "python", instance] + list(args[1:]))
    elif verb in ("unit_limits", "unit_account") and len(args) == (3 if verb == "unit_limits" else 1):
        template, _, instance = args[0].removesuffix(".service").partition("@")
        what = ":".join([verb.replace("_", "-"), "node" if template == "oap-unit-node" else "python", instance] + list(args[1:]))
    elif verb in ("backup", "restore") and len(args) == 2:
        what = "%s:%s:%s" % (verb, args[0], os.path.basename(args[1]))       # the step keeps backups in a folder of its own
    elif verb in ("unit_backup", "unit_restore") and len(args) == 2:
        what = "%s:%s:%s" % (verb.replace("_", "-"), args[0], os.path.basename(args[1]))
    elif verb == "unit_reach" and args[:1] == ["add"] and len(args) == 5:
        what = ":".join(["reach"] + list(args))
    elif verb == "unit_reach" and args[:1] == ["remove"] and len(args) == 3:
        what = ":".join(["reach"] + list(args))
    else:
        return False
    unit = "oap-app-step@%s.service" % subprocess.run(["systemd-escape", what], capture_output=True, text=True, check=True).stdout.strip()
    return subprocess.run(conf["commands"]["service"] + ["start", unit], capture_output=True).returncode == 0


def main(argv):
    root = "/"
    if argv[:1] == ["--root"]:
        root, argv = argv[1], argv[2:]
    conf = conf_of(root)
    if argv[0] == "health" and len(argv) == 4:
        return 0 if wait_for(unit_url(root, argv[1], argv[2], argv[3])) else 1
    if argv[0] == "unit_alive" and len(argv) == 4:
        return 0 if answers(unit_url(root, argv[1], argv[2], argv[3])) else 1
    if argv[0] == "health":
        return 0 if health(root, conf, argv[1], argv[2]) else 1
    if argv[0] == "step":
        return 0 if step(root, conf, argv[1], argv[2:]) else 1
    if argv[0] == "app_step":
        return 0 if app_step(conf, argv[1], argv[2:]) else 1
    print("no such command")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
