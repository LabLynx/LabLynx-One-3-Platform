# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Python runner image's entry point (Status row 674; #111 R40, R42, R44). Standard library only.

One application version runs in one Swarm service started from this image. The package's code arrives read-only at
/opt/lablynx/app (the code volume, that version's folder) and its data folder at /opt/lablynx/data, the same paths the
service template uses on the demonstration server (oap/deploy/oap-app@.service), so a package runs unchanged under
either driver. This program:

1. runs the relay forwarder (R44): connections to OAP_RELAY_LOCAL (a loopback host:port) are carried to
   OAP_RELAY_TARGET (the stack's relay service) and nowhere else. Off unless both are set. It starts first, because the
   application may call out as it starts;
2. hands the application its key: /run/secrets/oap_api_key becomes OAP_API_KEY (the only secret the service gets);
3. starts the package's server at the template's entry point: python3 /opt/lablynx/app/server/app.py, working
   directory /opt/lablynx/app/server, PYTHONPATH=/opt/lablynx/app/server/lib, OAP_APP_DATA=/opt/lablynx/data, umask 0;
4. runs the inbound forwarder: the template's applications listen on 127.0.0.1:OAP_APP_PORT, which the web front cannot
   reach inside a container, so once the application answers there, the container's own address at OAP_APP_PORT is
   carried to it. Where the application itself listens on every address, the bind fails and nothing is forwarded;
5. passes SIGTERM and SIGINT to the application and exits with its exit code.

`runner.py health` is the image's health check: GET http://127.0.0.1:OAP_APP_PORT + OAP_APP_HEALTH, healthy on 2xx.

Unit mode. When OAP_UNIT is set, the service is one of an application's units, which the Host has the provisioning
service start from this image (oap/docs/host-guide.md, "Units under this driver"). Three things differ, and nothing else:

- the keys: /run/secrets/oap_unit_keys (TEAM:KEY,TEAM:KEY) becomes OAP_UNIT_KEYS, and its first key OAP_API_KEY. A unit
  gets no oap_api_key secret, and it is refused (exit 2) when its keys secret is missing or empty. Its own secret stays a
  file (OAP_UNIT_SECRET_FILE names it) and is never read into the environment here;
- the start file: python3 OAP_UNIT_ENTRY, the kind's start file from the sealed manifest, in place of server/app.py, with
  the same working directory, PYTHONPATH, data folder and umask. No entry, or one outside the code folder, is refused;
- the port: the health check and the inbound forwarder use OAP_UNIT_PORT and OAP_UNIT_HEALTH, where the unit's gateway
  reaches it.
"""
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request

CODE = os.environ.get("OAP_RUNNER_CODE", "/opt/lablynx/app")
DATA = os.environ.get("OAP_RUNNER_DATA", "/opt/lablynx/data")
SECRETS = os.environ.get("OAP_RUNNER_SECRETS", "/run/secrets")
KEY_SECRET = "oap_api_key"
UNIT_KEYS_SECRET = "oap_unit_keys"
CHUNK = 65536


def say(text):
    print("runner: " + text, file=sys.stderr, flush=True)


def address(text):
    host, _, port = (text or "").rpartition(":")
    if not host or not port.isdigit():
        raise ValueError("not a host:port address: %r" % (text,))
    return host, int(port)


def pump(src, dst):
    try:
        while True:
            data = src.recv(CHUNK)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()


def forward(listener, target):
    """Carry every connection made to `listener` to `target`, and to nothing else."""
    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            return
        try:
            upstream = socket.create_connection(target, timeout=10)
            upstream.settimeout(None)
        except OSError as e:
            say("could not reach %s:%d: %s" % (target[0], target[1], e))
            client.close()
            continue
        threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
        threading.Thread(target=pump, args=(upstream, client), daemon=True).start()


def listen(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(64)
    return s


def own_addresses():
    """The container's own, non-loopback IPv4 addresses (Docker writes them for the hostname)."""
    try:
        names = socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        return []
    return sorted({a for a in names if not a.startswith("127.")})


def start_relay(env):
    local, target = env.get("OAP_RELAY_LOCAL"), env.get("OAP_RELAY_TARGET")
    if local and target:
        host, port = address(local)
        if not host.startswith("127."):
            raise ValueError("OAP_RELAY_LOCAL must be a loopback address, not %s" % local)
        threading.Thread(target=forward, args=(listen(host, port), address(target)), daemon=True).start()
        say("relay %s -> %s" % (local, target))


def start_inbound(port, child, wait=60.0):
    """Once the application answers on 127.0.0.1:port, carry the container's own address at that port to it. Waiting
    first means an application that listens on every address has already taken the port, and the bind below fails."""
    deadline = time.monotonic() + wait
    while child.poll() is None and time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            break
        except OSError:
            time.sleep(0.2)
    else:
        return
    for ip in own_addresses():
        try:
            s = listen(ip, port)
        except OSError:
            continue                        # the application listens on every address itself
        threading.Thread(target=forward, args=(s, ("127.0.0.1", port)), daemon=True).start()
        say("inbound %s:%d -> 127.0.0.1:%d" % (ip, port, port))


def unit_mode(env):
    return bool(env.get("OAP_UNIT"))


def first_key(keys):
    """The first key of TEAM:KEY,TEAM:KEY (or the bare key, where the unit was given only one)."""
    first = (keys or "").split(",")[0].strip()
    team, sep, key = first.partition(":")
    return key if sep and team.isdigit() else first


def unit_entry(env):
    """The kind's start file, which must be inside the code folder."""
    given = env.get("OAP_UNIT_ENTRY") or ""
    entry = os.path.normpath(given)
    if not given or not entry.startswith(os.path.normpath(CODE) + os.sep):
        raise ValueError("unit mode needs OAP_UNIT_ENTRY, a start file inside %s, not %r" % (CODE, given))
    return entry


def port_names(env):
    """Where the health check asks and the inbound forwarder listens: the unit's port in unit mode."""
    return ("OAP_UNIT_PORT", "OAP_UNIT_HEALTH") if unit_mode(env) else ("OAP_APP_PORT", "OAP_APP_HEALTH")


def app_env():
    env = dict(os.environ)
    if unit_mode(env):
        # The Host names the file (OAP_UNIT_KEYS_FILE), as under both drivers; the secrets folder is the fallback.
        path = env.get("OAP_UNIT_KEYS_FILE") or os.path.join(SECRETS, UNIT_KEYS_SECRET)
        try:
            with open(path, encoding="utf-8") as fh:
                keys = fh.read().strip()
        except OSError:
            keys = ""
        if not first_key(keys):
            raise ValueError("unit mode: the unit's keys secret %s is missing or empty" % path)
        env["OAP_UNIT_KEYS"] = keys
        env["OAP_API_KEY"] = first_key(keys)
    else:
        key = os.path.join(SECRETS, KEY_SECRET)
        if os.path.isfile(key):
            with open(key, encoding="utf-8") as fh:
                env["OAP_API_KEY"] = fh.read().strip()
    env.setdefault("PYTHONPATH", os.path.join(CODE, "server", "lib"))
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    env["OAP_APP_DATA"] = DATA
    return env


def health():
    port_name, health_name = port_names(os.environ)
    port, path = os.environ.get(port_name, ""), os.environ.get(health_name) or "/healthz"
    if not port.isdigit():
        return 1
    try:
        with urllib.request.urlopen("http://127.0.0.1:%s%s" % (port, path), timeout=5) as r:
            return 0 if 200 <= r.status < 300 else 1
    except OSError:
        return 1


def main():
    if sys.argv[1:] == ["health"]:
        return health()
    try:
        env = app_env()
        entry = unit_entry(env) if unit_mode(env) else None
    except ValueError as e:
        say("refused: %s" % e)
        return 2
    try:
        start_relay(env)                    # before the application, which may call out as it starts
    except (OSError, ValueError) as e:
        say("relay forwarder refused: %s" % e)
        return 2
    os.umask(0)
    server = os.path.join(CODE, "server")
    child = subprocess.Popen([sys.executable, entry or os.path.join(server, "app.py")], cwd=server, env=env)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda s, _f: child.send_signal(s))
    port = env.get(port_names(env)[0]) or ""
    if port.isdigit():
        threading.Thread(target=start_inbound, args=(int(port), child), daemon=True).start()
    rc = child.wait()
    return 128 - rc if rc < 0 else rc        # ended by a signal: 128 + its number, as a shell reports it


if __name__ == "__main__":
    sys.exit(main())
