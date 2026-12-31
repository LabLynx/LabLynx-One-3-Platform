# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The applications a team can open here (#64 LVF6m; John 2026-12-29 1:11 PM: apps install through the Platform, then are
switched on per team).

An application is listed when all of these hold:
  - it is an application package (kind application), wanted for install, and the Host's last report says a version of it is
    running (record.running_version): uploaded, approved and installed, not only asked for;
  - the team may use it (signup.may_use: a team with an app list, a Free sign-up team, is offered only the apps on its list);
  - it has an address on this server (tickets.app_address), so a front end has somewhere to send the person.

Each entry is {app, brand, version, address}: the permanent name, the name people read (the package's brand), the running
version and the https address the application answers at. A front end (LabLynx.One's team menu) draws an entry for each
one the team has switched on, and opens it at its own address, where the application signs the person in with a ticket as
every application does. Nothing here is a secret: an application's name and address are on its own pages."""
from ..auth import signup
from . import manifest as M
from . import record
from . import tickets as T


def _running(tx):
    """[(app, manifest, running version)] of every application package wanted for install that the Host reports running,
    in name order."""
    rows = tx.all("SELECT w.app, p.manifest FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id "
                  "WHERE w.action = 'install' AND w.app <> :p ORDER BY w.app", p=M.PLATFORM)
    out = []
    for r in rows:
        app, man = r["app"], r["manifest"] or {}
        if not isinstance(man, dict) or man.get("kind") != "application":
            continue
        version = record.running_version(tx, app)
        if version is not None:
            out.append((app, man, version))
    return out


def installed(tx):
    """#64 LVF6m (review 12-30): the names of every application installed through the Platform (uploaded, approved, and
    reported running by the Host), whatever any team's list says, in name order. A product's administration screens read
    them (GET /api/v2/oap/team-apps "installed") so that, for each of these, they show and change the team's app list, the one
    switch that lets a team use an application installed this way, and never a switch of their own."""
    return [app for app, _man, _version in _running(tx)]


def for_team(tx, cfg, team_id):
    """[{app, brand, version, address}] of every installed application the team may open, in name order. [] without a team."""
    if team_id is None:
        return []
    out = []
    for app, man, version in _running(tx):
        if not signup.may_use(tx, team_id, app):
            continue
        host = T.app_address(cfg, app)
        if not host:
            continue
        out.append({"app": app, "brand": str(man.get("brand") or app), "version": version,
                    "address": "https://%s%s" % (host, T.app_path(cfg, app))})
    return out
