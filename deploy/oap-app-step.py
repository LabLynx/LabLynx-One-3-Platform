#!/usr/bin/python3 -I
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An application's root step. STAGED FOR DEV/OPS: install as /usr/local/lib/oap/oap-app-step.py, root:root, 0755. Run
only by oap-app-step@.service, as root, which LabLynx OAP Host may start and nothing else.

The Host has no root, and a few things an application needs do. This step does each of them and nothing more, and it
trusts nothing it is given: the instance names what to do, and every part is held to a strict shape here before it is
used. What a part may be comes from this file and from host.json, which root owns.

    limits:<python|node>:<app>--<version>:<memory_mb>:<tasks>
        The instance's memory and task limits, within the ceilings in host.json's "limits", written as a drop-in for that
        one instance before it starts, and the service manager reloaded. Exit 0 when they are in place.
    account:<python|node>:<app>--<version>
        The application's one account, the same for every version: made if it is not there, named by account_of(), and
        given the application's data folder. The instance runs as it, by a drop-in for that one instance. The template's
        own User= is an account that never exists, so an instance this step has not prepared does not start.
        For Core (lablynx-one) alone, the drop-in also hands its instance the write-lock credential, read-only, from
        its protected place (WRITE_LOCK_CREDENTIAL; #103 R115 (4), #111 R72 (1)).
    backup:<app>:<app>--<version>.tar.gz
        The application's data folder, as it is, into BACKUPS, a folder root owns, before an update.
    restore:<app>:<app>--<version>.tar.gz
        The folder emptied and that backup put back, every file the application's account's again. The Host stops the
        application first.

Units. A unit is one service of an application's, started by the Host from the unit templates
(oap-unit@.service, oap-unit-node@.service) as <app>--<version>--<unit>.

    unit-limits:<python|node>:<app>--<version>--<unit>:<memory_mb>:<tasks>
        The unit instance's limits, as limits does for an application.
    unit-account:<python|node>:<app>--<version>--<unit>
        The unit's one account, the same for every version (unit_account_of), made if it is not there, and given the unit's
        own folder, /var/lib/oap-apps/<app>--<unit>, mode 0700, which no other account can open.
    unit-backup:<app>--<unit>:<app>--<unit>--<version>.tar.gz
    unit-restore:<app>--<unit>:<app>--<unit>--<version>.tar.gz
        As backup and restore, for the unit's folder.
    reach:add:<app>:<unit>:<unit port>:<application port>
        The pairs of account and port the port limit lets through for this unit: its account to its application's service
        port, and its application's account to its own port. A port is one of the applications' ports, and the step keeps
        its own record (REACH), so a port given as a unit's is never given as an application's, and no pair joins two
        units. An application port of 0 is an application with no service: no pair then. The pairs go into the running
        limit at once and into REACH, which reach-load puts back when the firewall service loads the limit at boot.
    reach:remove:<app>:<unit>
        The unit's pairs taken away.
    reach-load
        Every kept pair into the running limit. Run by oap-apps-firewall.service after it loads oap-apps.nft.

The data folders are in a folder LabLynx OAP Host's account can write, so a path is never trusted: each folder is opened
without following a link and used through what was opened. What is inside a data folder is the application's, so root
never reads or writes it by name: a backup is read, and a restore written, by a child that has become the folder's owner
and stands in the folder, and root only carries the bytes between it and BACKUPS. A restore puts back only files, folders
and links that stay in the folder, judged by their names, never by looking a path up: the owner cannot look up anything
above its folder.
"""
import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tarfile

HOST_JSON = "/etc/oap-host/host.json"
UNITS = "/etc/systemd/system"
TEMPLATES = {"python": "oap-app", "node": "oap-app-node"}
TEMPLATE_LIMITS = {"memory_mb": 512, "tasks": 128}
APP = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\Z")
VERSION = re.compile(r"^[0-9]{1,6}(\.[0-9]{1,6}){0,3}\Z")
NUMBER = re.compile(r"^[1-9][0-9]{0,8}\Z")
RELOAD = ["/usr/bin/systemctl", "daemon-reload"]
DATA = "/var/lib/oap-apps"
BACKUPS = "/var/lib/oap-host/app-backups"
USERADD = ["/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin"]
ACCOUNT_LIMIT = 32
UNIT_TEMPLATES = {"python": "oap-unit", "node": "oap-unit-node"}
UNIT = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\Z")
UNIT_LIMIT = 32
PORT_FIRST, PORT_LAST = 18200, 65000
REACH = "/var/lib/oap-reach/pairs.json"
NFT = "/usr/sbin/nft"


class Bad(Exception):
    pass


def ceilings(host_json=HOST_JSON):
    try:
        with open(host_json, encoding="utf-8") as fh:
            said = json.load(fh).get("limits") or {}
    except (OSError, ValueError, AttributeError) as e:
        raise Bad("host.json cannot be read, so no limit is set: %s" % e)
    out = dict(TEMPLATE_LIMITS)
    for k in TEMPLATE_LIMITS:
        v = said.get(k)
        if v is not None:
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                raise Bad("host.json's limit %s is not a whole number" % k)
            out[k] = v
    return out


def instance_of(text):
    app, sep, version = text.partition("--")
    if not sep or not APP.match(app) or len(app) > 64 or not VERSION.match(version):
        raise Bad("%r is not an application's instance" % text)
    return app, version


def write_dropin(unit, name, text, units=UNITS):
    folder = os.path.join(units, unit + ".d")
    os.makedirs(folder, mode=0o755, exist_ok=True)
    path = os.path.join(folder, name)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def limits(parts, host_json=HOST_JSON, units=UNITS):
    if len(parts) != 4 or parts[0] not in TEMPLATES or not NUMBER.match(parts[2]) or not NUMBER.match(parts[3]):
        raise Bad("limits takes a runtime, an instance, and two whole numbers")
    instance_of(parts[1])
    memory, tasks, most = int(parts[2]), int(parts[3]), ceilings(host_json)
    if memory > most["memory_mb"] or tasks > most["tasks"]:
        raise Bad("%d MB and %d tasks are beyond this server's %d MB and %d tasks" % (memory, tasks, most["memory_mb"], most["tasks"]))
    unit = "%s@%s.service" % (TEMPLATES[parts[0]], parts[1])
    write_dropin(unit, "60-oap-limits.conf", "[Service]\nMemoryMax=%dM\nTasksMax=%d\n" % (memory, tasks), units)


def account_of(app):
    """The account an application runs as: the same for every version, and a different one for every application. A name
    too long for an account keeps its start and gains a fingerprint of the whole. LabLynx OAP Host's account() agrees."""
    name = "oap-app-" + app
    if len(name) <= ACCOUNT_LIMIT:
        return name
    return "oap-app-%s-%s" % (app[:ACCOUNT_LIMIT - 17].rstrip("-"), hashlib.sha256(app.encode()).hexdigest()[:8])


def open_folder(path, owner=None):
    """A folder, opened without following a link to it, or Bad. owner, when given, is the uid it must have."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    except OSError as e:
        raise Bad("%s is not a folder: %s" % (path, e.strerror))
    if owner is not None and os.fstat(fd).st_uid != owner:
        os.close(fd)
        raise Bad("%s does not belong to the account it should" % path)
    return fd


def through(fd):
    """A path that reaches what fd has open, and nothing a rename put there since."""
    return "/proc/self/fd/%d" % fd


def own_all(fd, uid, gid):
    """The folder and everything in it given to one account, walked by what is open, so a link put in place of a folder
    on the way is changed itself and never followed."""
    os.fchown(fd, uid, gid)
    os.fchmod(fd, 0o700)
    for _folder, dirs, names, dir_fd in os.fwalk(through(fd), follow_symlinks=False):
        for name in dirs + names:
            os.chown(name, uid, gid, dir_fd=dir_fd, follow_symlinks=False)


def as_owner(fd, work, stream, reading):
    """Runs work(pipe end) in a child that stands in the folder fd has open and is its owner and nothing more. reading:
    the child writes, and stream receives the bytes; otherwise stream's bytes go to the child. True when it succeeded."""
    info = os.fstat(fd)
    if info.st_uid == 0:
        raise Bad("the data folder belongs to root, so nothing is done in it")
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:                                            # the child: never returns
        code = 1
        try:
            os.close(r if reading else w)
            os.fchdir(fd)
            if os.geteuid() == 0:                           # as it always is here; a test runs it as its own account
                os.setgroups([])
                os.setgid(info.st_gid)
                os.setuid(info.st_uid)
            with os.fdopen(w if reading else r, "wb" if reading else "rb") as end:
                work(end)
            code = 0
        finally:
            os._exit(code)
    os.close(w if reading else r)
    with os.fdopen(r if reading else w, "rb" if reading else "wb") as end:
        try:
            shutil.copyfileobj(end, stream) if reading else shutil.copyfileobj(stream, end)
        except BrokenPipeError:
            pass
    return os.waitpid(pid, 0)[1] == 0


def _write_tar(end):
    with tarfile.open(fileobj=end, mode="w|gz") as tar:
        for name in sorted(os.listdir(".")):
            tar.add(name)


def _inside(path):
    """A relative path that stays in the folder by its words alone: no leading slash and no '..'."""
    return bool(path) and not path.startswith("/") and ".." not in path.split("/")


def _plain_data(member, _dest):
    """What a restore puts back: files, folders and links that stay in the folder, with no set-id bits; anything else
    refuses the whole restore. Judged by the member's own names and never by resolving a path: the folder's owner cannot
    look its folder up from /, since the folder of all applications is the Host's and 0700, and tarfile's data filter
    resolves the destination and refuses when it cannot (task 751). The child is the folder's owner and nothing more, so
    it cannot write anywhere that account could not."""
    if not _inside(member.name):
        raise Bad("the backup holds %r, outside its folder" % member.name)
    if member.issym():
        target = os.path.normpath(os.path.join(os.path.dirname(member.name), member.linkname))
        if not _inside(member.linkname) or not _inside(target):
            raise Bad("the backup holds a link %r to %r, outside its folder" % (member.name, member.linkname))
    elif member.islnk():
        if not _inside(member.linkname):
            raise Bad("the backup holds a link %r to %r, outside its folder" % (member.name, member.linkname))
    elif not (member.isreg() or member.isdir()):
        raise Bad("the backup holds %r, which is not a file, a folder or a link" % member.name)
    return member.replace(mode=member.mode & 0o777 if member.mode is not None else None, uid=None, gid=None, uname=None,
                          gname=None, deep=False)


def _empty_and_read_tar(end):
    for name in os.listdir("."):
        if os.path.isdir(name) and not os.path.islink(name):
            shutil.rmtree(name)
        else:
            os.unlink(name)
    with tarfile.open(fileobj=end, mode="r|gz") as tar:
        tar.extractall(".", filter=_plain_data)


def account(parts, units=UNITS, data=DATA):
    if len(parts) != 2 or parts[0] not in TEMPLATES:
        raise Bad("account takes a runtime and an instance")
    app, _version = instance_of(parts[1])
    name = account_of(app)
    try:
        pwd.getpwnam(name)
    except KeyError:
        if subprocess.run(USERADD + [name], capture_output=True).returncode != 0:
            raise Bad("the account %s could not be made" % name)
    entry = pwd.getpwnam(name)
    fd = open_folder(os.path.join(data, app))
    try:
        if os.fstat(fd).st_uid != entry.pw_uid:
            own_all(fd, entry.pw_uid, entry.pw_gid)
    finally:
        os.close(fd)
    unit = "%s@%s.service" % (TEMPLATES[parts[0]], parts[1])
    write_dropin(unit, "50-oap-account.conf", account_dropin(app, name), units)


# THE WRITE-LOCK CREDENTIAL (#103 R115 (4), #111 R72 (1)): Core, whose permanent ID is lablynx-one, and nothing else reads
# it. The credential stays in its protected place, which root owns (mode 600, written by `oap setup-write-lock-credential
# --to`); the service manager reads it as root and hands it to Core's instance alone, read-only, as a credential file
# ($CREDENTIALS_DIRECTORY/oap-write-lock). No other application's drop-in names it, so no other account can read it, and
# Core needn't be installed before the credential is made. This is the one exception to the standard template.
CORE_APP = "lablynx-one"
WRITE_LOCK_CREDENTIAL = "/etc/oap/write-lock/credential"


def account_dropin(app, name):
    text = "[Service]\nUser=%s\nGroup=%s\n" % (name, name)
    if app == CORE_APP:
        text += "LoadCredential=oap-write-lock:%s\nEnvironment=OAP_WRITE_LOCK_CREDENTIAL_FILE=%%d/oap-write-lock\n" \
            % WRITE_LOCK_CREDENTIAL
    return text


def backup_name(app, text):
    if not APP.match(app) or len(app) > 64 or not text.startswith(app + "--") or not text.endswith(".tar.gz"):
        raise Bad("%r is not a backup of %s" % (text, app))
    instance_of(text[:-len(".tar.gz")])
    return text


def backups(where=BACKUPS):
    """The folder of backups: root's, made here if it is missing, and opened without following a link."""
    if not os.path.lexists(where):
        os.mkdir(where, 0o700)
    return open_folder(where, owner=os.geteuid())


def backup(parts, data=DATA, where=BACKUPS):
    if len(parts) != 2:
        raise Bad("backup takes an application and a file name")
    app, name = parts[0], backup_name(parts[0], parts[1])
    _copy_out(os.path.join(data, app), name, where)


def _copy_out(path, name, where):
    folder, kept = open_folder(path), backups(where)
    try:
        tmp = ".%s.tmp" % name
        out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600, dir_fd=kept)
        with os.fdopen(out, "wb") as fh:
            done = as_owner(folder, _write_tar, fh, reading=True)
            fh.flush()
            os.fsync(fh.fileno())
        if not done:
            os.unlink(tmp, dir_fd=kept)
            raise Bad("the data folder could not be read whole")
        os.rename(tmp, name, src_dir_fd=kept, dst_dir_fd=kept)
    finally:
        os.close(folder)
        os.close(kept)


def restore(parts, data=DATA, where=BACKUPS):
    if len(parts) != 2:
        raise Bad("restore takes an application and a file name")
    app, name = parts[0], backup_name(parts[0], parts[1])
    _copy_in(os.path.join(data, app), name, where)


def _copy_in(path, name, where):
    folder, kept = open_folder(path), backups(where)
    try:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=kept)
        except OSError:
            raise Bad("there is no backup %s" % name)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise Bad("there is no backup %s" % name)
        with os.fdopen(fd, "rb") as fh:
            if not as_owner(folder, _empty_and_read_tar, fh, reading=False):
                raise Bad("the backup could not be put back whole")
    finally:
        os.close(folder)
        os.close(kept)


def unit_instance_of(text):
    """(app, version, unit) of <app>--<version>--<unit>, or Bad."""
    bits = text.split("--")
    if len(bits) != 3 or not APP.match(bits[0]) or len(bits[0]) > 64 or not VERSION.match(bits[1]) \
            or not UNIT.match(bits[2]) or len(bits[2]) > UNIT_LIMIT:
        raise Bad("%r is not a unit's instance" % text)
    return bits[0], bits[1], bits[2]


def unit_folder_of(text):
    """(app, unit) of <app>--<unit>, or Bad."""
    bits = text.split("--")
    if len(bits) != 2 or not APP.match(bits[0]) or len(bits[0]) > 64 or not UNIT.match(bits[1]) or len(bits[1]) > UNIT_LIMIT:
        raise Bad("%r is not a unit" % text)
    return bits[0], bits[1]


def unit_account_of(app, unit):
    """The account a unit runs as: the same for every version, a different one for every unit. LabLynx OAP Host's
    units.unit_account() agrees."""
    whole = "%s--%s" % (app, unit)
    name = "oap-unit-" + whole
    if len(name) <= ACCOUNT_LIMIT:
        return name
    return "oap-unit-%s-%s" % (whole[:ACCOUNT_LIMIT - 18].rstrip("-"), hashlib.sha256(whole.encode()).hexdigest()[:8])


def unit_limits(parts, host_json=HOST_JSON, units=UNITS):
    if len(parts) != 4 or parts[0] not in UNIT_TEMPLATES or not NUMBER.match(parts[2]) or not NUMBER.match(parts[3]):
        raise Bad("unit-limits takes a runtime, a unit's instance, and two whole numbers")
    unit_instance_of(parts[1])
    memory, tasks, most = int(parts[2]), int(parts[3]), ceilings(host_json)
    if memory > most["memory_mb"] or tasks > most["tasks"]:
        raise Bad("%d MB and %d tasks are beyond this server's %d MB and %d tasks" % (memory, tasks, most["memory_mb"], most["tasks"]))
    unit = "%s@%s.service" % (UNIT_TEMPLATES[parts[0]], parts[1])
    write_dropin(unit, "60-oap-limits.conf", "[Service]\nMemoryMax=%dM\nTasksMax=%d\n" % (memory, tasks), units)


def unit_account(parts, units=UNITS, data=DATA):
    if len(parts) != 2 or parts[0] not in UNIT_TEMPLATES:
        raise Bad("unit-account takes a runtime and a unit's instance")
    app, _version, unit_name = unit_instance_of(parts[1])
    name = unit_account_of(app, unit_name)
    try:
        pwd.getpwnam(name)
    except KeyError:
        if subprocess.run(USERADD + [name], capture_output=True).returncode != 0:
            raise Bad("the account %s could not be made" % name)
    entry = pwd.getpwnam(name)
    fd = open_folder(os.path.join(data, "%s--%s" % (app, unit_name)))
    try:
        if os.fstat(fd).st_uid != entry.pw_uid or stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
            own_all(fd, entry.pw_uid, entry.pw_gid)
    finally:
        os.close(fd)
    unit = "%s@%s.service" % (UNIT_TEMPLATES[parts[0]], parts[1])
    write_dropin(unit, "50-oap-account.conf", "[Service]\nUser=%s\nGroup=%s\n" % (name, name), units)


def unit_backup_name(folder, text):
    if not text.startswith(folder + "--") or not text.endswith(".tar.gz") or not VERSION.match(text[len(folder) + 2:-len(".tar.gz")]):
        raise Bad("%r is not a backup of %s" % (text, folder))
    return text


def unit_backup(parts, data=DATA, where=BACKUPS):
    if len(parts) != 2:
        raise Bad("unit-backup takes a unit and a file name")
    unit_folder_of(parts[0])
    _copy_out(os.path.join(data, parts[0]), unit_backup_name(parts[0], parts[1]), where)


def unit_restore(parts, data=DATA, where=BACKUPS):
    if len(parts) != 2:
        raise Bad("unit-restore takes a unit and a file name")
    unit_folder_of(parts[0])
    _copy_in(os.path.join(data, parts[0]), unit_backup_name(parts[0], parts[1]), where)


def _port(text, zero=False):
    if zero and text == "0":
        return 0
    if not NUMBER.match(text) or not PORT_FIRST <= int(text) < PORT_LAST:
        raise Bad("%r is not one of the applications' ports" % text)
    return int(text)


def _read_reach(path=REACH):
    try:
        with open(path, encoding="utf-8") as fh:
            kept = json.load(fh)
        return kept if isinstance(kept, dict) else {}
    except FileNotFoundError:
        return {}
    except ValueError:
        raise Bad("%s cannot be read, so no reach is changed" % path)


def _write_reach(kept, path=REACH):
    folder = os.path.dirname(path)
    if not os.path.isdir(folder):
        os.mkdir(folder, 0o700)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(kept, fh, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def pairs_of(entry):
    """The (uid, port) pairs one unit's entry lets through."""
    out = []
    if entry.get("app_port") and entry.get("unit_uid") is not None:
        out.append((entry["unit_uid"], entry["app_port"]))
    if entry.get("app_port") and entry.get("app_uid") is not None:
        out.append((entry["app_uid"], entry["unit_port"]))
    return out


def _nft(verb, pairs):
    if not pairs:
        return True
    elements = ", ".join("%d . %d" % pair for pair in pairs)
    return subprocess.run([NFT, verb, "element", "inet", "oap_apps", "reach", "{ %s }" % elements], capture_output=True).returncode == 0


def reach(parts, path=REACH, nft=None):
    nft = nft or _nft
    if len(parts) < 3 or parts[0] not in ("add", "remove") or not APP.match(parts[1]) or not UNIT.match(parts[2]) or len(parts[2]) > UNIT_LIMIT:
        raise Bad("reach takes add or remove, an application and a unit")
    who = "%s--%s" % (parts[1], parts[2])
    kept = _read_reach(path)
    if who in kept:
        nft("delete", pairs_of(kept[who]))
        kept.pop(who)
        _write_reach(kept, path)
    if parts[0] == "remove":
        if len(parts) != 3:
            raise Bad("reach remove takes an application and a unit")
        return
    if len(parts) != 5:
        raise Bad("reach add takes an application, a unit, the unit's port and the application's port")
    unit_port, app_port = _port(parts[3]), _port(parts[4], zero=True)
    units_ports = {e["unit_port"] for e in kept.values()}
    apps_ports = {e["app_port"] for e in kept.values() if e.get("app_port")}
    if unit_port in apps_ports or unit_port in units_ports or app_port in units_ports or app_port == unit_port:
        raise Bad("those ports would join two units, so no reach is given")
    try:
        unit_uid = pwd.getpwnam(unit_account_of(parts[1], parts[2])).pw_uid
    except KeyError:
        raise Bad("the unit %s has no account yet" % who)
    try:
        app_uid = pwd.getpwnam(account_of(parts[1])).pw_uid
    except KeyError:
        app_uid = None
    entry = {"unit_port": unit_port, "app_port": app_port, "unit_uid": unit_uid, "app_uid": app_uid}
    if not nft("add", pairs_of(entry)):
        raise Bad("the port limit would not take the unit's reach")
    kept[who] = entry
    _write_reach(kept, path)


def reach_load(parts, path=REACH, nft=None):
    nft = nft or _nft
    if parts not in ([], [""]):
        raise Bad("reach-load takes nothing")
    pairs = [pair for entry in _read_reach(path).values() for pair in pairs_of(entry)]
    if not nft("add", pairs):
        raise Bad("the port limit would not take the kept reach")


VERBS = {"limits": limits, "account": account, "backup": backup, "restore": restore, "unit-limits": unit_limits,
         "unit-account": unit_account, "unit-backup": unit_backup, "unit-restore": unit_restore, "reach": reach, "reach-load": reach_load}


def main(argv):
    if len(argv) != 1:
        print("one argument: the step's instance", file=sys.stderr)
        return 2
    verb, _, rest = argv[0].partition(":")
    try:
        if verb not in VERBS:
            raise Bad("there is no step %r" % verb)
        VERBS[verb](rest.split(":"))
        if verb in ("limits", "account", "unit-limits", "unit-account") and subprocess.run(RELOAD, capture_output=True).returncode != 0:
            raise Bad("the service manager would not reload")
    except (Bad, OSError) as e:
        print(str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
