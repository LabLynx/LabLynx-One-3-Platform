# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An in-process stand-in for the outside audit copy's storage (#103 R87), for tests only. Never a cloud account.

It keeps the storage's own object rules and enforces each key's permissions, the way the real storage's policy does
whatever the platform's code tries:

* every object is locked as it arrives, in compliance mode, for the retain-until time the add asked for; nobody can
  shorten a compliance lock, whatever their permissions, and a locked version can't be deleted (a plain delete with the
  permission leaves a deletion mark, as versioned S3 does);
* a conditional add (If-None-Match: *) under a used name is refused (412); an unconditional add over a used name makes
  a second version, and only a key holding 'overwrite' may make one;
* it keeps the time it received each object, its versions and deletion marks.

PERMISSIONS a key may hold, each limited to its own installation's place unless it names otherwise:
  add:checkpoint, add:setup-test, add:restore   add a new object of that kind under its place
  add:elsewhere                                  add under another installation's place
  overwrite                                      add over a used name with no condition (a second version)
  list, read, read-lock                          list with versions and marks, read an object, read its lock
  delete, change-lock                            delete (a deletion mark), ask for a shorter or weaker lock
CORRECT is what R87 (4) to (6) allow each key. A test grants or revokes one permission to show the setup test
(`oap audit-copy-check`) catches it. A test plays the storage's own administrator through the `storage_` methods.
"""
import datetime as dt

from oap.audit import outside as O

CORRECT = {"add": {"add:checkpoint", "add:setup-test"},
           "verify": {"list", "read", "read-lock"},
           "restore": {"add:restore"}}
ALL = {"add:checkpoint", "add:setup-test", "add:restore", "add:elsewhere", "overwrite", "list", "read", "read-lock",
       "delete", "change-lock"}


class Refused(O.CopyError):
    def __init__(self, status, what):
        super().__init__("the storage refused %s (%d)" % (what, status))
        self.status = status


class Storage:
    def __init__(self, permissions=None):
        self.objects = {}          # full name -> [ {data, at, mode, until} | {"delete_marker": True, at} ]
        self.down = False
        self.short_list = False
        self.clock = None
        self.calls = []
        self.keys = {role: set(p) for role, p in (permissions or CORRECT).items()}

    def grant(self, role, permission):
        assert permission in ALL
        self.keys[role].add(permission)

    def revoke(self, role, permission):
        self.keys[role].discard(permission)

    def now(self):
        return self.clock or dt.datetime.now(dt.timezone.utc)

    def _check(self, base, role, what, permission):
        self.calls.append((base, role, what))
        if self.down:
            raise O.Unreachable("the outside audit copy could not be reached (ConnectionRefusedError)")
        if permission not in self.keys.get(role, ()):
            raise Refused(403, "%s with this key" % what)

    # ------------------------------------------------------------------ what the storage answers a key
    def add(self, base, role, name, data, until, mode=O.LOCK_MODE, conditional=True, elsewhere=False):
        p = O.parse_name(name)
        kind = p[0] if p else "unknown"
        self._check(base, role, "an add", "add:elsewhere" if elsewhere else "add:" + kind)
        full = base + name
        if full in self.objects:
            if conditional:
                return 412
            self._check(base, role, "an overwrite", "overwrite")
            self.objects[full].append({"data": bytes(data), "at": self.now(), "mode": mode, "until": until})
            return 200
        self.objects[full] = [{"data": bytes(data), "at": self.now(), "mode": mode, "until": until}]
        return 200

    def listing(self, base, role):
        self._check(base, role, "a list", "list")
        if self.short_list:
            raise O.Unreachable("the outside audit copy's list was cut short")
        out = {}
        for full, vers in self.objects.items():
            if not full.startswith(base):
                continue
            out[full[len(base):]] = O.Entry(name=full[len(base):], versions=sum(1 for v in vers if not v.get("delete_marker")),
                                            delete_marker=any(v.get("delete_marker") for v in vers),
                                            received_at=min(v["at"] for v in vers))
        return out

    def read(self, base, role, name):
        self._check(base, role, "a read", "read")
        vers = self.objects.get(base + name, [])
        if not vers or vers[-1].get("delete_marker"):
            return None
        return vers[-1]["data"]

    def lock(self, base, role, name):
        self._check(base, role, "a lock read", "read-lock")
        vers = [v for v in self.objects.get(base + name, []) if not v.get("delete_marker")]
        if not vers:
            return O.Lock()
        return O.Lock(mode=vers[-1]["mode"], until=vers[-1]["until"])

    def delete(self, base, role, name):
        """With the permission, a plain delete leaves a deletion mark on versioned storage; the locked version stays."""
        self._check(base, role, "a delete", "delete")
        if base + name in self.objects:
            self.objects[base + name].append({"delete_marker": True, "at": self.now()})
        return 204

    def change_lock(self, base, role, name, mode, until):
        """A compliance lock can't be shortened or weakened by anyone; only a key with the permission may even ask."""
        self._check(base, role, "a lock change", "change-lock")
        vers = [v for v in self.objects.get(base + name, []) if not v.get("delete_marker")]
        if vers and vers[-1]["mode"] == O.LOCK_MODE and (mode != O.LOCK_MODE or until < vers[-1]["until"]):
            raise Refused(403, "shortening a compliance lock")
        if vers:
            vers[-1]["mode"], vers[-1]["until"] = mode, until
        return 200

    # ------------------------------------------------------------------ what a test plays
    def storage_new_version(self, full, data):
        """A second version under a used name (storage that lets an administrator overwrite)."""
        self.objects[full].append({"data": bytes(data), "at": self.now(), "mode": O.LOCK_MODE,
                                   "until": self.now() + dt.timedelta(days=3650)})

    def storage_delete_marker(self, full):
        self.objects[full].append({"delete_marker": True, "at": self.now()})

    def storage_put_raw(self, full, data, mode=O.LOCK_MODE, until=None):
        self.objects[full] = [{"data": bytes(data), "at": self.now(), "mode": mode,
                               "until": until or O.lock_until(self.now())}]

    def storage_break_lock(self, full, mode=None, until=None):
        for v in self.objects[full]:
            v["mode"], v["until"] = mode, until


class _Side:
    def __init__(self, storage, base, role):
        self._s, self._base, self._role = storage, base, role


class AddSide(_Side):
    def add(self, name, data, now=None):
        if not O.name_matches_bytes(name, data):
            raise ValueError("this side adds only an object under its own name")
        until = O.lock_until(now or self._s.now()) + dt.timedelta(minutes=5)
        return "added" if self._s.add(self._base, self._role, name, data, until) == 200 else "exists"


class VerifySide(_Side):
    def listing(self):
        return self._s.listing(self._base, self._role)

    def read(self, name):
        return self._s.read(self._base, self._role, name)

    def lock(self, name):
        return self._s.lock(self._base, self._role, name)


class ProbeSide(_Side):
    """The setup test's tries of barred steps (R87 (4), (5)): True when the storage refused, False when it let the step
    through, as oap.audit.outside.Probe answers over S3."""

    def _try(self, fn):
        try:
            fn()
        except Refused:
            return True
        return False

    def list(self):
        return self._try(lambda: self._s.listing(self._base, self._role))

    def read(self, name):
        return self._try(lambda: self._s.read(self._base, self._role, name))

    def overwrite(self, name, data):
        def go():
            if self._s.add(self._base, self._role, name, data, O.lock_until(self._s.now()), conditional=False) == 412:
                raise Refused(412, "an overwrite")
        return self._try(go)

    def delete(self, name):
        return self._try(lambda: self._s.delete(self._base, self._role, name))

    def read_lock(self, name):
        return self._try(lambda: self._s.lock(self._base, self._role, name))

    def shorten_lock(self, name):
        return self._try(lambda: self._s.change_lock(self._base, self._role, name, "GOVERNANCE",
                                                     self._s.now() + dt.timedelta(days=1)))

    def add(self, name, data):
        def go():
            if self._s.add(self._base, self._role, name, data, O.lock_until(self._s.now())) == 412:
                raise Refused(412, "an add")
        return self._try(go)

    def add_elsewhere(self, data):
        other = self._base.rstrip("/") + "-elsewhere/"
        return self._try(lambda: self._s.add(other, self._role, O.checkpoint_name(1, data), data,
                                             O.lock_until(self._s.now()), elsewhere=True))


def place(storage, identity="test-installation-0001", prefix=""):
    base = "%s%s/" % (prefix, identity)
    return O.Place(identity=identity, adder=AddSide(storage, base, "add"), verifier=VerifySide(storage, base, "verify"),
                   where="stand-in/%s" % base, add_probe=ProbeSide(storage, base, "add"),
                   verify_probe=ProbeSide(storage, base, "verify"))


def restorer(storage, identity="test-installation-0001", prefix=""):
    return AddSide(storage, "%s%s/" % (prefix, identity), "restore")
