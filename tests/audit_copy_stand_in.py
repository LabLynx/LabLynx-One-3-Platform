# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An in-process stand-in for the outside audit copy's storage (#103 R87), for tests only. Never a cloud account.

It keeps the storage's own rules, the ones the real storage enforces whatever the platform's code does:

* every object is locked as it arrives, in compliance mode, for the retain-until time the add asked for;
* a second object under a used name is refused (412), and nothing may be deleted or changed while locked;
* it keeps the time it received each object, its versions and deletion marks;
* the add-only key can only add checkpoint and setup-test objects under its own installation's place; the verification
  key can only list and read that place; the restore key can only add restore records. Anything else is refused (403).

A test plays the storage's own administrator, or an outage, through the methods that start with `storage_`: they are
what a person with the storage's console could try, and the lock rules still hold for them unless a test says the
storage is broken (`storage_break_lock`).
"""
import datetime as dt

from oap.audit import outside as O


class Refused(O.CopyError):
    def __init__(self, status, what):
        super().__init__("the storage refused %s (%d)" % (what, status))
        self.status = status


class Storage:
    def __init__(self):
        self.objects = {}          # full name -> [ {data, at, mode, until} | {"delete_marker": True, at} ]
        self.down = False
        self.short_list = False
        self.clock = None
        self.calls = []
        self.lax = set()

    def now(self):
        return self.clock or dt.datetime.now(dt.timezone.utc)

    # ------------------------------------------------------------------ what the storage answers a key
    def _check(self, base, what):
        self.calls.append((base, what))
        if self.down:
            raise O.Unreachable("the outside audit copy could not be reached (ConnectionRefusedError)")

    def add(self, base, role, name, data, until, mode=O.LOCK_MODE):
        self._check(base, "add")
        p = O.parse_name(name)
        allowed = {"add": (O.CHECKPOINT, O.SETUP_TEST), "restore": (O.RESTORE,)}.get(role, ())
        if p is None or p[0] not in allowed:
            raise Refused(403, "an add with this key")
        full = base + name
        if full in self.objects:
            return 412
        self.objects[full] = [{"data": bytes(data), "at": self.now(), "mode": mode, "until": until}]
        return 200

    def listing(self, base, role):
        self._check(base, "list")
        if role != "verify":
            raise Refused(403, "a list with this key")
        if self.short_list:
            raise O.Unreachable("the outside audit copy's list was cut short")
        out = {}
        for full, vers in self.objects.items():
            if not full.startswith(base):
                continue
            name = full[len(base):]
            e = O.Entry(name=name, versions=sum(1 for v in vers if not v.get("delete_marker")),
                        delete_marker=any(v.get("delete_marker") for v in vers), received_at=min(v["at"] for v in vers))
            out[name] = e
        return out

    def read(self, base, role, name):
        self._check(base, "read")
        if role != "verify":
            raise Refused(403, "a read with this key")
        vers = [v for v in self.objects.get(base + name, []) if not v.get("delete_marker")]
        if not vers or self.objects[base + name][-1].get("delete_marker"):
            return None
        return vers[-1]["data"]

    def lock(self, base, role, name):
        self._check(base, "lock")
        if role != "verify":
            raise Refused(403, "a lock read with this key")
        vers = [v for v in self.objects.get(base + name, []) if not v.get("delete_marker")]
        if not vers:
            return O.Lock()
        return O.Lock(mode=vers[-1]["mode"], until=vers[-1]["until"])

    def delete(self, base, role, name):
        """No key the platform holds may delete; and nobody may while the lock holds."""
        self._check(base, "delete")
        raise Refused(403, "a delete")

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
            raise ValueError("this side adds only a checkpoint or setup-test object under its own name")
        until = O.lock_until(now or self._s.now()) + dt.timedelta(minutes=5)
        status = self._s.add(self._base, self._role, name, data, until)
        return "added" if status == 200 else "exists"

    # The real add-only key holds no list, read or delete; asking the storage for one shows that it refuses.
    def try_list(self):
        return self._s.listing(self._base, self._role)

    def try_read(self, name):
        return self._s.read(self._base, self._role, name)

    def try_delete(self, name):
        return self._s.delete(self._base, self._role, name)


class VerifySide(_Side):
    def listing(self):
        return self._s.listing(self._base, self._role)

    def read(self, name):
        return self._s.read(self._base, self._role, name)

    def lock(self, name):
        return self._s.lock(self._base, self._role, name)

    def try_add(self, name, data):
        until = O.lock_until(self._s.now())
        return self._s.add(self._base, self._role, name, data, until)

    def try_delete(self, name):
        return self._s.delete(self._base, self._role, name)


class ProbeSide(_Side):
    """The setup test's tries of barred steps (R87 (4), (5)): True when the storage refused. `storage.lax` names rules a
    badly set-up storage would not enforce ('add_can_list', 'add_can_read', 'overwrite', 'delete', 'shorten',
    'verify_can_add', 'elsewhere', 'restore_with_add'), so the setup test can be shown to catch each one."""

    def _lax(self, what):
        return what in self._s.lax

    def list(self):
        self._s._check(self._base, "probe")
        return not (self._role == "verify" or self._lax("add_can_list"))

    def read(self, name):
        self._s._check(self._base, "probe")
        return not (self._role == "verify" or self._lax("add_can_read"))

    def overwrite(self, name, data):
        self._s._check(self._base, "probe")
        if self._lax("overwrite") and self._base + name in self._s.objects:
            self._s.storage_new_version(self._base + name, data)
            return False
        return True

    def delete(self, name):
        self._s._check(self._base, "probe")
        if self._lax("delete") and self._base + name in self._s.objects:
            self._s.storage_delete_marker(self._base + name)
            return False
        return True

    def shorten_lock(self, name):
        self._s._check(self._base, "probe")
        if self._lax("shorten") and self._base + name in self._s.objects:
            self._s.storage_break_lock(self._base + name, mode="GOVERNANCE", until=self._s.now() + dt.timedelta(days=1))
            return False
        return True

    def add(self, name, data):
        self._s._check(self._base, "probe")
        if self._role == "verify":
            return not self._lax("verify_can_add")
        if O.parse_name(name) and O.parse_name(name)[0] == O.RESTORE:
            return not self._lax("restore_with_add")
        return self._s.add(self._base, self._role, name, data, O.lock_until(self._s.now())) != 200

    def add_elsewhere(self, data):
        self._s._check(self._base, "probe")
        return not self._lax("elsewhere")


def place(storage, identity="test-installation-0001", prefix=""):
    base = "%s%s/" % (prefix, identity)
    return O.Place(identity=identity, adder=AddSide(storage, base, "add"), verifier=VerifySide(storage, base, "verify"),
                   where="stand-in/%s" % base, add_probe=ProbeSide(storage, base, "add"),
                   verify_probe=ProbeSide(storage, base, "verify"))


def restorer(storage, identity="test-installation-0001", prefix=""):
    return AddSide(storage, "%s%s/" % (prefix, identity), "restore")
