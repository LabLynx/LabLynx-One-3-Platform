# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The test safety guard (release step 5.4): a test must not reach, or change, a live system without permission.

Every test runner in this repository loads this FIRST (a conftest.py for pytest, run_tests.py, which runs every
test file under pytest). Once installed, and unless a test is marked live AND a recorded permission is present:

  * a network connection is refused unless it goes to 127.0.0.1 or ::1 AND the port is either not listening at all or
    is listened on by this test run's own process tree (a server the test started); a name other than "localhost" is
    refused before it is looked up. That covers HTTP, SMTP, a database over TCP, a registry, GitHub, a cloud service;
  * a Unix socket is refused unless it lives in a temporary folder (so a database server the test itself made is
    allowed, and the shared server's socket in /var/run/postgresql is refused), and a SQLite file outside a temporary
    folder is refused: no database this run did not create;
  * the real key folders (/etc/lablynx*, ~/.ssh, /opt/lablynx/runtime) cannot be opened, listed, or looked at;
  * a program that reaches outward is refused: docker, podman, gh, ssh, scp, rsync, curl, wget, the privilege
    escalation command, aws, kubectl, and git push, fetch, pull, ls-remote, or a clone/submodule from anywhere but a
    local path, and any program given the shared database server's socket folder.

A refusal raises GuardRefusal (a PermissionError, so code that handles "offline" behaves as it does offline) and is
recorded; every refusal is listed at the end of the run so a test that swallowed it cannot hide it.

LIVE TESTS. A test that must reach a live system says so twice: a header line "LIVE SYSTEM: <what it reaches>" in the
file, and the code marker, @live_system("<what>") on the test (or require_live("<what>", __name__) at the top of a
script-style file). Without a permission the test is SKIPPED as "needs permission" and listed; it never runs
silently. The permission is the environment variable LABLYNX_LIVE_APPROVAL holding an approval id (3 to 64 characters:
letters, digits, . _ : -), for example the number of the Home question that gave the go. With it present, the marked
test alone runs with the guard lifted, and the use is recorded with the id.

Set LABLYNX_GUARD_LOG to a file and every record (refusal, skip, live run) from this process and from every Python
process it starts is appended there as one line, which is how the runner reports across processes."""
import builtins
import functools
import io
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

APPROVAL_VAR = "LABLYNX_LIVE_APPROVAL"
LOG_VAR = "LABLYNX_GUARD_LOG"
ALLOW_DIRS_VAR = "LABLYNX_GUARD_ALLOW_DIRS"      # extra scratch folders (colon separated) a test may use
ROOT_VAR = "LABLYNX_GUARD_ROOT"                   # the process that started the run: its tree owns the test servers
SITE_VAR = "LABLYNX_GUARD_SITE"                   # folder with the sitecustomize that guards child processes
APPROVAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{2,63}$")

REFUSED, SKIPPED, LIVE_RUNS = [], [], []
_ORIG = {}
_installed = False
_live_depth = 0
_lock = threading.Lock()
_listening = set()


class GuardRefusal(PermissionError):
    """The guard refused: the test tried to reach something it may not."""


def approval():
    """The recorded permission (an approval id) or None."""
    value = os.environ.get(APPROVAL_VAR, "").strip()
    return value if APPROVAL_RE.match(value) else None


def _record(kind, text):
    with _lock:
        {"refused": REFUSED, "skipped": SKIPPED, "live": LIVE_RUNS}[kind].append(text)
    log = os.environ.get(LOG_VAR)
    if log:
        try:
            with _ORIG.get("open", open)(log, "a", encoding="utf-8") as fh:
                fh.write("%s\t%d\t%s\n" % (kind, os.getpid(), text.replace("\n", " ")))
        except OSError:
            pass


def _refuse(kind, what):
    if _live_depth > 0 and approval():
        _record("live", "allowed under approval %s: %s %s" % (approval(), kind, what))
        return
    _record("refused", "%s: %s" % (kind, what))
    raise GuardRefusal("test safety guard: %s refused (%s). A test may reach only its own scratch resources; a test "
                       "that must reach a live system is marked LIVE SYSTEM and needs %s." % (kind, what, APPROVAL_VAR))


# ---- network -----------------------------------------------------------------------------------------------------

def _temp_roots():
    roots = [os.path.realpath(tempfile.gettempdir())]
    roots += [os.path.realpath(p) for p in os.environ.get(ALLOW_DIRS_VAR, "").split(":") if p]
    return roots


def _under(path, roots):
    return any(path == r or path.startswith(r.rstrip(os.sep) + os.sep) for r in roots)


def _tree_pids():
    """This run's process tree: the run's root process and every descendant of it (and this process)."""
    root = int(os.environ.get(ROOT_VAR) or os.getpid())
    parent, pids = {}, {os.getpid(), root}
    for entry in _ORIG["listdir"]("/proc"):
        if entry.isdigit():
            try:
                with _ORIG["open"]("/proc/%s/stat" % entry, "rb") as fh:
                    parent[int(entry)] = int(fh.read().rsplit(b")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                pass
    grew = True
    while grew:
        grew = False
        for pid, ppid in parent.items():
            if ppid in pids and pid not in pids:
                pids.add(pid)
                grew = True
    return pids


def _listener_inodes(port):
    found = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with _ORIG["open"](table) as fh:
                next(fh)
                for line in fh:
                    f = line.split()
                    if f[3] == "0A" and int(f[1].rsplit(":", 1)[1], 16) == port:
                        found.add(f[9])
        except (OSError, IndexError, ValueError):
            return None                       # cannot tell: the caller refuses
    return found


def _owns_listener(port):
    """No listener on the port (nothing to reach), or a listener this run's own process tree holds."""
    if port in _listening:
        return True
    inodes = _listener_inodes(port)
    if inodes is None:
        return False
    if not inodes:
        return True
    want = {"socket:[%s]" % i for i in inodes}
    for pid in _tree_pids():
        fd_dir = "/proc/%d/fd" % pid
        try:
            for fd in _ORIG["listdir"](fd_dir):
                try:
                    if os.readlink(os.path.join(fd_dir, fd)) in want:
                        return True
                except OSError:
                    pass
        except OSError:
            pass
    return False


def _check_host(host):
    """Loopback only: an address in 127.0.0.0/8, ::1, or the name localhost (and the empty/wildcard bind forms)."""
    if host in (None, "", "localhost", "ip6-localhost", "::1", "0.0.0.0", "::"):
        return True
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    return re.match(r"^127\.\d+\.\d+\.\d+$", host) is not None


def _check_address(sock, address):
    if getattr(sock, "family", None) == getattr(socket, "AF_UNIX", -1):
        path = address.decode("utf-8", "replace") if isinstance(address, bytes) else str(address)
        if path.startswith("\0") or not _under(os.path.realpath(path), _temp_roots()):
            _refuse("database or service socket outside a temporary folder", path)
        return
    if not isinstance(address, tuple) or not _check_host(address[0]):
        _refuse("outbound connection", repr(address)[:120])
        return
    if not _owns_listener(int(address[1])):
        _refuse("connection to a loopback port the test did not start", repr(address)[:120])


def _wrap_connect(name):
    def guarded(self, address, *a, **k):
        # A datagram socket's connect() sends nothing (it only asks the kernel which route and address it would use);
        # what it sends later is judged in send(), against the address it was connected to.
        if getattr(self, "type", None) != getattr(socket, "SOCK_DGRAM", -1) or isinstance(address, str):
            _check_address(self, address)
        return _ORIG[name](self, address, *a, **k)
    guarded.__name__ = name
    return guarded


def _guarded_sendto(self, data, *args):
    if args and args[-1] is not None:
        _check_address(self, args[-1])
    return _ORIG["sendto"](self, data, *args)


def _wrap_send(name):
    def guarded(self, *a, **k):
        if getattr(self, "type", None) == getattr(socket, "SOCK_DGRAM", -1):
            try:
                peer = self.getpeername()
            except OSError:
                peer = None
            if peer is not None:
                _check_address(self, peer)
        return _ORIG[name](self, *a, **k)
    guarded.__name__ = name
    return guarded


def _guarded_listen(self, *a, **k):
    out = _ORIG["listen"](self, *a, **k)
    try:
        name = self.getsockname()
        if isinstance(name, tuple):
            _listening.add(name[1])
    except OSError:
        pass
    return out


def _guarded_getaddrinfo(host, *a, **k):
    if not _check_host(host) and not re.match(r"^[0-9a-fA-F:.]+$", str(host)):
        _refuse("name lookup", str(host)[:120])
    return _ORIG["getaddrinfo"](host, *a, **k)


# ---- files ---------------------------------------------------------------------------------------------------------

_KEY_RE = re.compile(r"^(/etc/lablynx[^/]*|/opt/lablynx/runtime|/root/\.ssh|/home/[^/]+/\.ssh)(/|$)")


def _key_dirs():
    return [os.path.join(os.path.realpath(h), ".ssh") for h in {os.path.expanduser("~"), os.environ.get("HOME", "")} if h]


def _is_key_path(path, resolve=True):
    try:
        text = os.fspath(path)
    except TypeError:
        return False
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    def hit(form):
        return bool(_KEY_RE.match(form)) or any(form == d or form.startswith(d + os.sep) for d in _key_dirs())
    if hit(os.path.abspath(text)):
        return True                               # named outright: nothing is looked up
    return resolve and hit(os.path.realpath(text))


_busy = threading.local()


def _guard_path(name, resolve=True):
    def guarded(path, *a, **k):
        if not isinstance(path, int) and not getattr(_busy, "on", False):
            _busy.on = True                  # looking a path up (realpath) calls lstat: do not judge the judge
            try:
                hit = _is_key_path(path, resolve)
            finally:
                _busy.on = False
            if hit:
                shown = path.decode("utf-8", "replace") if isinstance(path, bytes) else os.fspath(path)
                _refuse("read of a real key folder", shown)
        return _ORIG[name](path, *a, **k)
    guarded.__name__ = name
    return guarded


def _guarded_sqlite_connect(database, *a, **k):
    text = database if isinstance(database, (str, bytes)) else os.fspath(database)
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if text != ":memory:" and not text.startswith("file:") and not _under(os.path.realpath(text), _temp_roots()):
        _refuse("database not created by the test", text)
    return _ORIG["sqlite3.connect"](database, *a, **k)


# ---- programs ------------------------------------------------------------------------------------------------------

REACHING_PROGRAMS = {"docker", "podman", "gh", "ssh", "scp", "sftp", "rsync", "curl", "wget", "aws", "kubectl",
                     "nc", "ncat", "telnet", "ftp", "su" + "do"}
GIT_OUTWARD = {"push", "fetch", "pull", "ls-remote"}
_REMOTE_FORM = re.compile(r"://|^[\w.-]+@[\w.-]+:|^[\w-]+:[\w./-]+$")


def _argv_reaches(argv):
    argv = [a.decode("utf-8", "replace") if isinstance(a, bytes) else os.fspath(a) for a in argv]
    if not argv:
        return None
    program = os.path.basename(argv[0])
    if program in REACHING_PROGRAMS:
        return program
    if program == "git":
        i, rest = 1, []
        while i < len(argv):
            if argv[i] in ("-C", "-c", "--git-dir", "--work-tree") and i + 1 < len(argv):
                i += 2
            elif argv[i].startswith("-"):
                i += 1
            else:
                rest = argv[i:]
                break
        if rest and rest[0] in GIT_OUTWARD:
            return "git " + rest[0]
        if rest and rest[0] in ("clone", "submodule") and any(_REMOTE_FORM.search(a) for a in rest[1:]):
            return "git %s from a remote address" % rest[0]
    return None


SHARED_DB_SOCKETS = ("/var/run/postgresql", "/run/postgresql")


def _guarded_popen_init(self, args, *a, **k):
    if isinstance(args, (list, tuple)):
        hit = _argv_reaches(args)
        if not hit and any(isinstance(w, str) and any(d in w for d in SHARED_DB_SOCKETS) for w in args):
            hit = "a program aimed at the shared database server's socket"
    else:
        words = os.fspath(args).split() if not isinstance(args, bytes) else args.decode().split()
        hit = _argv_reaches(words) if not k.get("shell") else next(
            (w for w in words if os.path.basename(w) in REACHING_PROGRAMS), None)
    if hit:
        _refuse("program that reaches outward", hit)
    return _ORIG["Popen.__init__"](self, args, *a, **k)


# ---- install ------------------------------------------------------------------------------------------------------

def _make_child_site():
    """A folder holding a sitecustomize that installs this guard in every Python process a test starts without -I."""
    import shutil
    folder = tempfile.mkdtemp(prefix="lablynx-guard-site-")
    shutil.copy(os.path.abspath(__file__), os.path.join(folder, "safety_guard.py"))
    code = "import safety_guard\nsafety_guard.install()\n"
    scratch = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scratch_pg.py")
    if os.path.exists(scratch):                    # a repository with a throwaway database server of its own (Platform)
        shutil.copy(scratch, os.path.join(folder, "scratch_pg.py"))
        code += "try:\n    import scratch_pg\n    scratch_pg.redirect_shared_socket()\nexcept Exception:\n    pass\n"
    with open(os.path.join(folder, "sitecustomize.py"), "w") as fh:
        fh.write(code)
    return folder


def install(child_processes=True):
    """Install the guard in this process (once). With child_processes, Python processes it starts are guarded too."""
    global _installed
    if _installed:
        return
    _installed = True
    os.environ.setdefault(ROOT_VAR, str(os.getpid()))
    _ORIG.update({"open": builtins.open, "os.open": os.open, "listdir": os.listdir, "scandir": os.scandir,
                  "stat": os.stat, "lstat": os.lstat, "connect": socket.socket.connect,
                  "connect_ex": socket.socket.connect_ex, "sendto": socket.socket.sendto,
                  "listen": socket.socket.listen, "send": socket.socket.send, "sendmsg": socket.socket.sendmsg,
                  "getaddrinfo": socket.getaddrinfo,
                  "Popen.__init__": subprocess.Popen.__init__})
    builtins.open = io.open = _guard_path("open")
    os.open, os.listdir, os.scandir = _guard_path("os.open"), _guard_path("listdir"), _guard_path("scandir")
    os.stat, os.lstat = _guard_path("stat", resolve=False), _guard_path("lstat", resolve=False)
    socket.socket.connect, socket.socket.connect_ex = _wrap_connect("connect"), _wrap_connect("connect_ex")
    socket.socket.sendto, socket.socket.listen = _guarded_sendto, _guarded_listen
    socket.socket.send, socket.socket.sendmsg = _wrap_send("send"), _wrap_send("sendmsg")
    socket.getaddrinfo = _guarded_getaddrinfo
    subprocess.Popen.__init__ = _guarded_popen_init
    try:
        import sqlite3
        _ORIG["sqlite3.connect"] = sqlite3.connect
        sqlite3.connect = _guarded_sqlite_connect
    except ImportError:
        pass
    if child_processes:
        site = os.environ.get(SITE_VAR)
        if not site or not os.path.isdir(site):
            site = _make_child_site()
            os.environ[SITE_VAR] = site
            import atexit
            import shutil
            atexit.register(shutil.rmtree, site, True)         # the process that made it removes it when it ends
        parts = [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p and p != site]
        os.environ["PYTHONPATH"] = os.pathsep.join([site] + parts)


def uninstall():
    """Take the guard out (the guard's own tests use this to leave a clean process)."""
    global _installed
    if not _installed:
        return
    builtins.open = io.open = _ORIG["open"]
    os.open, os.listdir, os.scandir = _ORIG["os.open"], _ORIG["listdir"], _ORIG["scandir"]
    os.stat, os.lstat = _ORIG["stat"], _ORIG["lstat"]
    socket.socket.connect, socket.socket.connect_ex = _ORIG["connect"], _ORIG["connect_ex"]
    socket.socket.sendto, socket.socket.listen = _ORIG["sendto"], _ORIG["listen"]
    socket.socket.send, socket.socket.sendmsg = _ORIG["send"], _ORIG["sendmsg"]
    socket.getaddrinfo = _ORIG["getaddrinfo"]
    subprocess.Popen.__init__ = _ORIG["Popen.__init__"]
    if "sqlite3.connect" in _ORIG:
        import sqlite3
        sqlite3.connect = _ORIG["sqlite3.connect"]
    _installed = False


# ---- live tests ---------------------------------------------------------------------------------------------------

class _Live:
    def __init__(self, what):
        self.what = what

    def __enter__(self):
        global _live_depth
        _live_depth += 1
        _record("live", "started under approval %s: %s" % (approval(), self.what))
        return self

    def __exit__(self, *exc):
        global _live_depth
        _live_depth -= 1


def _skip(what, where):
    text = "needs permission (%s): %s [%s]" % (APPROVAL_VAR, what, where)
    _record("skipped", text)
    raise unittest.SkipTest(text)


def live_system(what):
    """Mark a test (function, method or class) that reaches a live system: 'what' says what it reaches.
    Without LABLYNX_LIVE_APPROVAL the test is skipped as 'needs permission' and listed; with it the test runs
    with the guard lifted for that test alone."""
    def mark(target):
        if isinstance(target, type):
            for name, member in list(vars(target).items()):
                if name.startswith("test") and callable(member):
                    setattr(target, name, mark(member))
            target._live_system = what
            return target

        @functools.wraps(target)
        def run(*a, **k):
            if not approval():
                _skip(what, target.__qualname__)
            with _Live(what):
                return target(*a, **k)
        run._live_system = what
        return run
    return mark


def require_live(what, module_name="__main__"):
    """For a whole script-style file: put at its top, before anything that reaches out. Without permission the file
    ends as skipped (exit status 77 when run as a script); with it the rest of the file runs live."""
    global _live_depth
    if not approval():
        text = "needs permission (%s): %s [%s]" % (APPROVAL_VAR, what, os.path.basename(sys.argv[0] or module_name))
        _record("skipped", text)
        if module_name == "__main__" and "pytest" not in sys.modules:      # under pytest (run_tests.py), a skip
            print("SKIPPED " + text)
            sys.exit(77)
        raise unittest.SkipTest(text)
    _live_depth += 1
    _record("live", "started under approval %s: %s" % (approval(), what))


def report(stream=None):
    """The end-of-run list: every refusal, skipped live test and permitted live run."""
    out = stream or sys.stderr
    lines = []
    for title, rows in (("REFUSED by the safety guard", REFUSED), ("SKIPPED, needs permission", SKIPPED),
                        ("LIVE, run under a recorded permission", LIVE_RUNS)):
        if rows:
            lines.append("%s (%d):" % (title, len(rows)))
            lines += ["  " + r for r in rows]
    if lines:
        out.write("\n".join(lines) + "\n")
    return lines


# ---- pytest hooks (imported into a conftest.py) --------------------------------------------------------------------

def pytest_configure(config):
    install()
    config.addinivalue_line("markers", "live_system(what): reaches a live system; needs %s" % APPROVAL_VAR)


def pytest_terminal_summary(terminalreporter):
    for title, rows in (("test safety guard: REFUSED", REFUSED), ("test safety guard: SKIPPED, needs permission", SKIPPED),
                        ("test safety guard: LIVE runs under a recorded permission", LIVE_RUNS)):
        if rows:
            terminalreporter.section(title)
            for r in rows:
                terminalreporter.write_line(r)
