# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The installed files are checked after installation, against the sealed package they came from.

The Host checks each installed version's folder (opt/lablynx/apps/<app>/<version>) against the manifest of the sealed
package it was unpacked from (var/lib/oap-host/packages/<sha256>.oappkg), and checks that package's seal again first:
the stored package must still be the one on record (its SHA-256) and still carry a seal the publisher file accepts, so a
manifest replaced to match a changed file is refused with the seal. Then every file the manifest lists must be present with
its fingerprint, and no other file may be in the folder. The application's data folder (var/lib/oap-apps/<app>) is
another folder and is never checked.

When: when the Host starts (its first pass, before it starts anything again after a boot), before it starts an application
or a unit, on a schedule (host.json files_check_minutes, every 60 minutes unless set), and on demand, from the server
command (python -m oap_host check-files) and from a site administrator's request on the Applications screen, which the Host
reads from the record on its next pass.

What a failure does: the version is not started, and one that runs is stopped, with its units and its address. The Host's
status, its health check (alive) and the Applications screen name the application, the version and each changed, missing or
added file, and every result goes to the audit log as a report. Nothing is put back by itself: recovery is a reinstall from
the sealed package, which an administrator asks for (python -m oap_host reinstall APP --by NAME), so the change that caused
the failure is looked at before it is overwritten. The same under both drivers: the folder is the one the Host unpacked,
which the service template binds read-only and the Swarm driver mounts read-only.
"""
import hashlib
import os
import shutil
import time

from . import package as pkg
from .package import Refused

DEFAULT_MINUTES = 60
STEP = "files"
HOWS = {"start": "when the Host started", "schedule": "on its schedule", "server": "on request at the server",
        "administrator": "on a site administrator's request", "reinstall": "after the reinstall", "before_start": "before it was started"}
SHOWN = 20          # files named in one reason; the status lists them all


def _digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(pkg.CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _found(folder):
    """{relative name: path} of everything in the folder, by walking it without following links. A link or anything that is
    not a plain file is reported as itself, so it can never stand in for a listed file."""
    out, odd = {}, []
    for top, dirs, names in os.walk(folder, followlinks=False):
        for d in list(dirs):
            if os.path.islink(os.path.join(top, d)):
                dirs.remove(d)
                odd.append(os.path.relpath(os.path.join(top, d), folder).replace(os.sep, "/"))
        for n in names:
            full = os.path.join(top, n)
            rel = os.path.relpath(full, folder).replace(os.sep, "/")
            if os.path.islink(full) or not os.path.isfile(full):
                odd.append(rel)
            else:
                out[rel] = full
    return out, odd


def compare(folder, listed):
    """(changed, missing, added) of a folder against a manifest's {name: sha256}."""
    found, odd = _found(folder)
    changed = sorted(n for n in listed if n in found and _digest(found[n]) != listed[n])
    changed += sorted(n for n in odd if n in listed)
    missing = sorted(n for n in listed if n not in found and n not in odd)
    added = sorted([n for n in found if n not in listed] + [n for n in odd if n not in listed])
    return sorted(changed), missing, added


def _names(kind, names):
    if not names:
        return None
    shown = ", ".join(names[:SHOWN]) + (" and %d more" % (len(names) - SHOWN) if len(names) > SHOWN else "")
    return "%s %s" % (kind, shown)


class Files:
    def __init__(self, host):
        self.host = host

    @property
    def state(self):
        return self.host.state.setdefault("files", {})

    def failed(self, app):
        """The failing result an application is held by, or None."""
        row = self.state.get(app)
        return row if isinstance(row, dict) and row.get("ok") is False else None

    def minutes(self):
        v = self.host.conf.get("files_check_minutes")
        return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else DEFAULT_MINUTES

    def installed(self):
        """(app, version, sha256) of every installed application version the Host keeps."""
        from .host import PLATFORM
        return [(app, have["version"], have["sha256"]) for app, have in sorted(self.host.state["apps"].items())
                if app != PLATFORM and isinstance(have, dict) and have.get("version") and have.get("sha256")]

    # ------------------------------------------------------------------------------------------ the check
    def check_version(self, app, version, sha, stored=None):
        """The result for one installed version: ok, and when not, the reason and each changed, missing or added file. stored:
        the sealed package, where it is not the one kept under its SHA-256 (a rollback's file)."""
        row = {"app": app, "version": version, "sha256": sha, "ok": False, "changed": [], "missing": [], "added": [],
               "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        stored = stored or self.host.path("var/lib/oap-host/packages/%s.oappkg" % sha)
        folder = self.host.code_dir(app, version)
        try:
            if not os.path.isfile(stored):
                raise Refused(STEP, "the sealed package it was installed from is no longer on the server")
            if sha and _digest(stored) != sha:
                raise Refused(STEP, "the sealed package it was installed from on this server is not the one on record, so its manifest "
                                    "cannot be trusted")
            try:
                m = self.host.verify(stored)
            except Refused as e:
                raise Refused(STEP, "the sealed package it was installed from fails its seal (%s)" % e.reason)
            if (m.get("name"), m.get("version")) != (app, version):
                raise Refused(STEP, "the sealed package on record names another application or version")
            if not os.path.isdir(folder):
                row["missing"] = sorted(m["files"])
                raise Refused(STEP, "its installed folder is missing")
            row["has_server"] = self.host.has_server(m)
            row["changed"], row["missing"], row["added"] = compare(folder, m["files"])
            row["files"] = len(m["files"])
        except Refused as e:
            row["reason"] = e.reason
            return row
        except OSError as e:
            row["reason"] = "its installed folder could not be read: %s" % (e.strerror or e)
            return row
        row["ok"] = not (row["changed"] or row["missing"] or row["added"])
        return row

    @staticmethod
    def sentence(row, how, stopped=True):
        """What the report, the status and the screen say."""
        when = HOWS.get(how, how)
        if row["ok"]:
            return "the installed files of %s %s match its sealed package (%d files), checked %s" % (
                row["app"], row["version"], row.get("files", 0), when)
        parts = [p for p in (row.get("reason"), _names("changed:", row["changed"]), _names("missing:", row["missing"]),
                             _names("added:", row["added"])) if p]
        if not stopped:
            return "the installed files of %s %s fail the check %s (%s), so it was not started" % (row["app"], row["version"], when, "; ".join(parts))
        return ("the installed files of %s %s fail the check %s (%s), so it is stopped and not started again. Nothing is put "
                "back by itself: an administrator reinstalls it from the sealed package with python -m oap_host reinstall %s --by NAME"
                % (row["app"], row["version"], when, "; ".join(parts), row["app"]))

    def check(self, app, version, sha, how):
        """Checks one version, records and reports the result, and stops the version if it fails. Returns the result."""
        row = self.check_version(app, version, sha)
        row["how"] = how
        row["said"] = self.sentence(row, how)
        before = self.failed(app)
        if not row["ok"]:
            row["route"] = (before or {}).get("route")
            row["units_were"] = (before or {}).get("units_were")
            self.state[app] = row
            self.host.save()
            self.stop(app, version, row)
        else:
            self.state[app] = row
        self.host.report(app=app, version=version, sha256=sha, action="update", result="ok" if row["ok"] else "failed",
                         step=STEP, reason=row["said"], left_behind=[])
        self.host.write_journal({"files_check": how, "app": app, "version": version, "ok": row["ok"], "changed": row["changed"],
                                 "missing": row["missing"], "added": row["added"], "reason": row.get("reason")})
        self.host.save()
        return row

    def check_all(self, how):
        out = [self.check(app, version, sha, how) for app, version, sha in self.installed()]
        self.state["_last"] = time.time()
        self.host.save()
        return out

    def due(self):
        last = self.state.get("_last")
        return not isinstance(last, (int, float)) or time.time() - last >= self.minutes() * 60

    def scheduled(self):
        """On a pass: the check of every installed version, when the schedule says it is due and nothing is in flight."""
        if self.host.state.get("job") or not self.due():
            return []
        return self.check_all("schedule")

    def before_start(self, app, version, sha, stored=None):
        """Just before a version newly unpacked is started: Refused when its files fail, and the caller takes it away. Nothing
        else is stopped, since the version that runs is another one."""
        row = self.check_version(app, version, sha, stored)
        self.host.write_journal({"files_check": "before_start", "app": app, "version": version, "ok": row["ok"], "changed": row["changed"],
                                 "missing": row["missing"], "added": row["added"], "reason": row.get("reason")})
        if not row["ok"]:
            raise Refused(STEP, self.sentence(row, "before_start", stopped=False))

    # ------------------------------------------------------------------------------------------ stopping
    def stop(self, app, version, row):
        """The version stopped: its units, its service and its address. The route and the units that ran are kept for a
        reinstall to put back. Nothing in the folder or the data folder is touched."""
        units = self.host.units
        if row.get("units_were") is None:
            row["units_were"] = units.running(app)
        for name in units.running(app):
            units.stop(app, name, units.mine(app)[name])
        if row.get("has_server", True):
            self.host.service("stop", self.host.unit(app, version))
        path = self.host.route_file(app)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                row["route"] = fh.read()
            self.host.save()
            os.unlink(path)
            self.host.run("web_reload")
        self.host.save()

    # ------------------------------------------------------------------------------------------ on demand
    def asked(self):
        """A site administrator's request on the record that this Host has not answered yet: (id, who) or None."""
        import json
        import urllib.error
        try:
            with self.host.call("GET", "/oap/files-check") as answer:
                said = json.loads(answer.read())
        except urllib.error.HTTPError:
            return None          # a platform from before the request has no such route
        except Exception:  # noqa: BLE001 - the API away or not JSON: the next pass asks again
            return None
        rid = said.get("asked") if isinstance(said, dict) else None
        if not isinstance(rid, int) or isinstance(rid, bool) or rid <= int(self.host.state.get("files_asked") or 0):
            return None
        return rid, str(said.get("by") or "")

    def answer_asked(self):
        ask = self.asked()
        if ask is None:
            return []
        out = self.check_all("administrator")
        self.host.state["files_asked"] = ask[0]
        self.host.save()
        return out

    # ------------------------------------------------------------------------------------------ recovery
    def reinstall(self, app, by):
        """An administrator's reinstall of the installed version from its sealed package: the folder unpacked again after the
        seal is checked, checked again, and then the version, its address and its units started again."""
        have = self.host.state["apps"].get(app)
        if not isinstance(have, dict) or not have.get("version"):
            raise Refused(STEP, "%s is not installed here" % app)
        version, sha = have["version"], have["sha256"]
        row = self.failed(app) or {}
        stored = self.host.path("var/lib/oap-host/packages/%s.oappkg" % sha)
        if not os.path.isfile(stored) or _digest(stored) != sha:
            raise Refused(STEP, "the sealed package of %s %s is not on this server as recorded, so nothing was reinstalled: install it "
                                "again from the Applications screen" % (app, version))
        m = self.host.verify(stored)
        if self.host.has_server(m) and not row:
            self.host.service("stop", self.host.unit(app, version))
        folder = self.host.code_dir(app, version)
        shutil.rmtree(folder, ignore_errors=True)
        pkg.unpack(stored, m, folder)
        after = self.check(app, version, sha, "reinstall")
        if not after["ok"]:
            raise Refused(STEP, after["said"])
        if row.get("route"):
            self.host.put_route(self.host.route_file(app), row["route"])
            self.host.run("web_reload")
        if self.host.has_server(m):
            if not self.host.service("start", self.host.unit(app, version)) or self.host.run("health", app, version).returncode != 0:
                self.host.report(app=app, version=version, sha256=sha, action="update", result="failed", step=STEP,
                                 reason="%s %s was reinstalled from its sealed package by %s and did not start healthy" % (app, version, by))
                self.host.save()
                raise Refused(STEP, "%s %s was reinstalled and did not start healthy" % (app, version))
        self.host.units.start_again(app, version, row.get("units_were") or [])
        self.host.report(app=app, version=version, sha256=sha, action="update", result="ok", step=STEP, left_behind=[],
                         reason="%s %s was reinstalled from its sealed package by %s, and its installed files match it" % (app, version, by))
        self.host.write_journal({"files_reinstall": app, "version": version, "by": by})
        self.host.save()
        return after

    def status(self):
        return {app: {k: row.get(k) for k in ("version", "ok", "changed", "missing", "added", "reason", "how", "at", "said")}
                for app, row in sorted(self.state.items()) if isinstance(row, dict)}
