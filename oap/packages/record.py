# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The record: packages kept as data, what an administrator approved, what should be running, and what the
Host last reported. Nothing here makes anything happen on a server: the Host reads this and acts.

The application's API key is made when the application is first wanted, and again if a site administrator
remakes it. The platform keeps only its HMAC, like every key, plus the key encrypted until the Host reports it
has it: that is how it reaches the Host, once, and the Host alone. The encryption key comes from the pepper, so
the database alone cannot read it, and the row is cleared by the report of success that names that sealing.
"""
import hashlib
import os

from .. import RUNNING_VERSION, errors, timefmt
from ..audit import writer as audit
from ..auth import apikeys
from ..db import jsonb
from . import limits
from . import manifest as M
from . import outside
from . import store_requests
from . import store_sent
from . import units

ACTIONS = ("install", "update", "remove", "rollback")
RESULTS = ("ok", "refused", "failed", "rolled_back")
MAX_TEXT = 2000


def _by(tx, user_id):
    r = tx.one("SELECT firstname, lastname, email FROM oap.users WHERE id = :u", u=user_id)
    return ("%s %s" % (r["firstname"], r["lastname"])).strip() or str(r["email"]) if r else None


def _hex(sha):
    return bytes(sha).hex()


def _shape(tx, r):
    m = r["manifest"]
    return {"id": r["id"], "name": r["name"], "version": r["version"], "kind": r["kind"], "publisher": r["publisher"],
            "sha256": _hex(r["sha256"]), "size": r["size"], "permissions": m["permissions"], "requires": m["requires"],
            "depends": m["depends"], "uploaded_by": _by(tx, r["uploaded_by"]), "uploaded_at": timefmt.out(r["uploaded_at"]),
            "approval": _approval(tx, r), "asks": M.asks(m), **{k: m.get(k) for k in M.OPTIONAL_KEYS},
            "unit_kinds": _unit_kinds(tx, r), "from_store": store_requests.from_store(tx, r["id"])}


def _unit_kinds(tx, pkg):
    """What the approval screen shows of each unit kind: its runtime and limits per unit, the ceiling it suggests, the ceiling
    approved for the application now, and the memory the ceiling being approved takes at most."""
    have = units.ceilings(tx, pkg["name"]) if pkg["kind"] == "application" else {}
    out = []
    for kind, u in sorted(M.unit_kinds(pkg["manifest"]).items()):
        ceiling = have[kind]["ceiling"] if kind in have else None
        out.append({"kind": kind, "for": u["for"], "runtime": u["runtime"], "entry": u["entry"], "health": u["health"], "key": u.get("key") or {},
                    "suggested": u["ceiling"], "ceiling": ceiling,
                    "memory_mb_at_most": (u["ceiling"] if ceiling is None else ceiling) * u["runtime"]["memory_mb"]})
    return out


def _approval(tx, pkg):
    """An approval of exactly this package, or None."""
    a = tx.one("SELECT approved_by, approved_at FROM oap.package_approvals WHERE package_id = :p", p=pkg["id"])
    if a is None:
        return None
    return {"by": _by(tx, a["approved_by"]), "by_id": a["approved_by"], "at": timefmt.out(a["approved_at"]), "sha256": _hex(pkg["sha256"])}


def _package(tx, package_id):
    r = tx.one("SELECT * FROM oap.packages WHERE id = :i", i=package_id)
    if r is None:
        raise errors.not_found("No package with that id.")
    return r


def stored(tx, name, version):
    return tx.one("SELECT * FROM oap.packages WHERE name = :n AND version = :v", n=name, v=version)


def add(tx, actor, p, m, sha, size):
    """The row of an upload whose bytes are stored. The same bytes again are the same package."""
    known = stored(tx, m["name"], m["version"])
    if known is not None:
        if bytes(known["sha256"]) != sha:
            raise errors.conflict("Version %s of %s is already here with other contents. A version never changes: "
                                  "give the new one a new number." % (m["version"], m["name"]))
        return _shape(tx, known)
    row = tx.one("INSERT INTO oap.packages (name, version, kind, publisher, sha256, size, manifest, uploaded_by) "
                 "VALUES (:n, :v, :k, :pub, :s, :z, CAST(:m AS jsonb), :u) RETURNING *",
                 n=m["name"], v=m["version"], k=m["kind"], pub=m["publisher"], s=sha, z=size, m=jsonb(m), u=p.user_id)
    audit.write(tx, actor, "package.upload", target="package", new="%s %s" % (m["name"], m["version"]),
                detail={"package_id": row["id"], "sha256": sha.hex(), "permissions": m["permissions"]})
    return _shape(tx, row)


def list_all(tx):
    return [_shape(tx, r) for r in tx.all("SELECT * FROM oap.packages ORDER BY name, id")]


def one(tx, package_id):
    return _shape(tx, _package(tx, package_id))


def archive(tx, package_id):
    r = _package(tx, package_id)
    return bytes(r["sha256"]), "%s-%s.oappkg" % (r["name"], r["version"])


def approve(tx, actor, p, package_id, body, units_memory_mb=4096, base_url=None):
    """An administrator saw what this package asks and said yes, naming exactly that: its permissions, and what else it asks
    (M.asks), which an approval kept beside the permissions, so held() never reads one as a permission. A first approval's
    named address that leads to this server itself is left out and named in outside_left_out (outside.py; base_url is
    OAP_BASE_URL)."""
    pkg = _package(tx, package_id)
    asked, more = pkg["manifest"]["permissions"], M.asks(pkg["manifest"])
    named = (body or {}).get("permissions") if isinstance(body, dict) else None
    if not isinstance(named, list) or sorted(map(str, named)) != sorted(asked):
        raise M.refuse("An approval names exactly what the package asks for: %s." % (", ".join(asked) or "nothing"))
    also = (body or {}).get("asks", []) if isinstance(body, dict) else []
    if not isinstance(also, list) or sorted(map(str, also)) != more:
        raise M.refuse("An approval names exactly what else the package asks for, in asks: %s." % (", ".join(more) or "nothing"))
    from . import sealed_records
    allowed = sealed_records.allowed_permissions(tx, pkg["name"])
    if allowed is not None and set(asked) - set(allowed):
        raise errors.forbidden("3's stack record doesn't allow %s these permissions, so nothing was approved (#103 R115 (3)): %s."
                               % (pkg["name"], ", ".join(sorted(set(asked) - set(allowed)))))
    left_out = outside.opened_by_first_approval(tx, actor, p, pkg, base_url)   # before this approval is on the record: the first
    ceilings = units.from_approval(tx, actor, p, pkg, body, units_memory_mb)
    row = tx.one("INSERT INTO oap.package_approvals (package_id, permissions, approved_by) VALUES (:p, CAST(:j AS jsonb), :u) "
                 "ON CONFLICT (package_id) DO UPDATE SET approved_by = EXCLUDED.approved_by, approved_at = now() "
                 "RETURNING approved_by, approved_at", p=pkg["id"], j=jsonb(asked), u=p.user_id)
    for permission in asked + more:
        tx.run("INSERT INTO oap.app_permissions (app, permission, approved_by) VALUES (:a, :m, :u) "
               "ON CONFLICT (app, permission) DO NOTHING", a=pkg["name"], m=permission, u=p.user_id)
    audit.write(tx, actor, "package.approve", target="package", new="%s %s" % (pkg["name"], pkg["version"]),
                detail={"package_id": pkg["id"], "sha256": _hex(pkg["sha256"]), "permissions": asked, **({"asks": more} if more else {})})
    return dict({"approved_by": _by(tx, row["approved_by"]), "approved_at": timefmt.out(row["approved_at"]),
                 "sha256": _hex(pkg["sha256"]), "permissions": asked, "asks": more}, **({"ceilings": ceilings} if ceilings else {}),
                **({"outside_left_out": left_out} if left_out else {}))


def approved_for(tx, app):
    """The permissions a package's approval gave this application. What a key was approved for is not that, and neither is
    what else a package asks (approved_asks_for), so both are left out. App storage's storage:<collection>:<read|write> are
    permissions too (D.5805, R3): left out here, a package asking for its own storage could never be made to run."""
    return [r["permission"] for r in tx.all("SELECT permission FROM oap.app_permissions WHERE app = :a AND (permission LIKE 'api:%' "
                                            "OR permission LIKE 'storage:%') ORDER BY permission", a=app)]


def approved_asks_for(tx, app):
    """What else a package's approval gave this application: the words of M.asks."""
    return [r["permission"] for r in tx.all("SELECT permission FROM oap.app_permissions WHERE app = :a AND permission NOT LIKE 'api:%' "
                                            "AND permission NOT LIKE 'storage:%' AND permission NOT LIKE :k ORDER BY permission", a=app, k=limits.ACTING + "%")]


def running_version(tx, app):
    """What the Host last said is running, or None."""
    r = tx.one("SELECT action, version FROM oap.host_reports WHERE app = :a AND unit = '' AND result IN ('ok', 'rolled_back') "
               "ORDER BY id DESC LIMIT 1", a=app)
    return None if r is None or r["action"] == "remove" else r["version"]


def _service_account(tx, actor, email, firstname, lastname, team_id=None):
    """The account a limited key belongs to: nobody's person, so it outlives whoever made the key. It is a user, and it
    leaves a row the first time, as a person's does. An application's account sits in no team, so its key gets nothing from
    a membership. The Host's sits in the team named, with a row of its own, and its key can only read the record."""
    uid = tx.val("SELECT id FROM oap.users WHERE email = :e", e=email)
    if uid is None:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, :f, :l, true) RETURNING id",
                     e=email, f=firstname, l=lastname)
        audit.write(tx, actor, "user.create", team_id=team_id, target="email", new=email, detail={"userid": uid})
    if team_id is not None and tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, false) ON CONFLICT DO NOTHING",
                                      u=uid, t=team_id):
        audit.write(tx, actor, "membership.add", team_id=team_id, target="team", new=team_id, detail={"userid": uid})
    return uid


def make_host_key(tx, actor, p, pepper, name):
    uid = _service_account(tx, actor, "host@oap-service.invalid", "LabLynx OAP", "Host", p.team_id)
    kid, key = apikeys.create(tx, pepper, uid, p.team_id, name, can_write=True)
    tx.run("INSERT INTO oap.key_limits (api_key_id, role) VALUES (:k, 'host')", k=kid)
    audit.write(tx, actor, "apikey.create", target="api_key", new=name, detail={"api_key_id": kid, "role": "host"})
    return kid, key


def _key_cipher(pepper):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(hashlib.sha256(b"oap application key\0" + pepper).digest())


def _seal_key(pepper, app, key):
    nonce = os.urandom(12)
    return nonce + _key_cipher(pepper).encrypt(nonce, key.encode(), app.encode())


def _sealing_ref(blob):
    """Names one sealing and is new with each, because each has its own nonce. It says nothing of the key. report() works
    out the same thing in its one statement."""
    return hashlib.sha256(bytes(blob)).hexdigest()


def unseal_key(pepper, app, blob):
    blob = bytes(blob)
    return _key_cipher(pepper).decrypt(blob[:12], blob[12:], app.encode()).decode()


def _application_key(tx, actor, p, pepper, app, scope=None, site_wide=False):
    """The application's sealed key on its first request, or None when it already has a live key. scope is whom the key
    may name, as the approved package asks; with none it can name nobody. A live key takes the scope the package now asks,
    with its text unchanged, so an update that gains act-for has it after its approval and one that drops it loses it.
    site_wide is said in the audit row only: limits.py reads it from the approval on every call, as it reads permissions."""
    live = tx.val("SELECT l.api_key_id FROM oap.key_limits l JOIN oap.api_keys k ON k.id = l.api_key_id "
                  "WHERE l.app = :a AND l.role = 'application' AND k.revoked_at IS NULL", a=app)
    if live is not None:
        was = tx.val("SELECT act_for_scope FROM oap.key_limits WHERE api_key_id = :k", k=live)
        if was != scope:
            tx.run("UPDATE oap.key_limits SET act_for_scope = :s WHERE api_key_id = :k", s=scope, k=live)
            audit.write(tx, actor, "apikey.scope", target="api_key", old=was, new=scope, detail={"api_key_id": live, "app": app})
        return None
    tx.run("DELETE FROM oap.key_limits WHERE app = :a AND role = 'application'", a=app)
    uid = _service_account(tx, actor, "app-%s@oap-service.invalid" % app, "Application", app)
    kid, key = apikeys.create(tx, pepper, uid, p.team_id, "application " + app, can_write=True)
    tx.run("INSERT INTO oap.key_limits (api_key_id, role, app, act_for_scope) VALUES (:k, 'application', :a, :s)", k=kid, a=app, s=scope)
    audit.write(tx, actor, "apikey.create", target="api_key", new="application " + app,
                detail={"api_key_id": kid, "role": "application", "app": app, **({"act_for_scope": scope} if scope else {}),
                        **({"site_wide": True} if site_wide else {})})
    return _seal_key(pepper, app, key)


def _named_permissions(body):
    """The permissions a request names, sorted. Left out means none."""
    named = body.get("permissions", [])
    if not isinstance(named, list) or not all(isinstance(n, str) and M.PERMISSION.match(n) for n in named):
        raise errors.bad("Incorrect value for permissions: a list of names such as api:entries.write")
    return sorted(set(named))


def make_acting_key(tx, actor, p, pepper, body):
    """An application's key that may name a person, in the scope a site administrator approves here: team, the key's own
    team (the one this administrator is working in), or site. An application has one live key, so changing a scope means
    revoking this one and making another. The row names the application and the scope for whoever reads it later.

    What the key may do for a person comes from one of two places. An application with no package on the record holds the
    permissions named here, which replace any named before, so a key made without them acts on nothing. They are kept
    apart from a package's approval (limits.ACTING) and are never one. An application on the record holds what its
    package and approval say, so this route must not be a second way to say so, and its new key goes to the Host on the
    wanted row, as its first key did."""
    body = body if isinstance(body, dict) else {}
    app, scope, name = (str(body.get(f) or "").strip() for f in ("app", "scope", "name"))
    if not M.NAME.match(app) or len(app) > 64:
        raise errors.bad("Incorrect value for app: lower-case letters, digits and single hyphens")
    if scope not in ("team", "site"):
        raise errors.bad("Incorrect value for scope: team or site")
    if not name:
        raise errors.bad("Incorrect value for name: it is empty")
    permissions = _named_permissions(body)
    tx.run("SELECT pg_advisory_xact_lock(7031002, hashtext(:a))", a=app)
    if tx.val("SELECT l.api_key_id FROM oap.key_limits l JOIN oap.api_keys k ON k.id = l.api_key_id "
              "WHERE l.app = :a AND l.role = 'application' AND k.revoked_at IS NULL", a=app) is not None:
        raise errors.conflict("This application already has a live key: revoke it to make another.")
    if "permissions" in body and tx.val("SELECT 1 FROM oap.wanted WHERE app = :a", a=app) is not None:
        raise errors.bad("Incorrect value for permissions: this application's package and its approval say what it holds")
    tx.run("DELETE FROM oap.key_limits WHERE app = :a AND role = 'application'", a=app)
    uid = _service_account(tx, actor, "app-%s@oap-service.invalid" % app, "Application", app)
    kid, key = apikeys.create(tx, pepper, uid, p.team_id, name, can_write=True)
    tx.run("INSERT INTO oap.key_limits (api_key_id, role, app, act_for_scope) VALUES (:k, 'application', :a, :s)", k=kid, a=app, s=scope)
    tx.run("DELETE FROM oap.app_permissions WHERE app = :a AND permission LIKE :k", a=app, k=limits.ACTING + "%")
    for permission in permissions:
        tx.run("INSERT INTO oap.app_permissions (app, permission, approved_by) VALUES (:a, :m, :u)", a=app, m=limits.ACTING + permission, u=p.user_id)
    audit.write(tx, actor, "apikey.create", target="api_key", new=name,
                detail={"api_key_id": kid, "role": "application", "app": app, "act_for_scope": scope, "permissions": permissions})
    tx.run("UPDATE oap.wanted SET app_key_sealed = :s WHERE app = :a", s=_seal_key(pepper, app, key), a=app)
    return kid, key


# ------------------------------------------------------------------------- R115 (3)'s key replacement under the lock
class NotAReplacement(Exception):
    """A use of X-28 while the installation write lock is on that isn't R115 (3)'s key replacement. The route refuses it
    with the lock's own answer, and this says why."""


KEY_GONE = ("failed", "refused")


def sealed_listed(tx, app, version):
    """R115 (3): whether app is a sealed LabLynx Core or Entries package at a version the installation's two sealed
    records list, with every permission approved for it among those 3's stack record allows. The list comes only from the
    Host's checked list of those records (#111 R67 (1) (c), R73 (4); sealed_records.listed); LabLynx OAP itself is never
    an application here."""
    from . import sealed_records
    if app == M.PLATFORM:
        return False
    entry = sealed_records.listed(tx, app, version)
    return entry is not None and set(approved_for(tx, app)) <= set(entry["permissions"])


def package_listed(tx, name, version, kind, permissions):
    """R115 (3): while locked, a package route works only for a sealed Core, Entries or LabLynx OAP package at a version
    the Host's checked list of the two sealed records names, and a Core or Entries package may ask only for the
    permissions 3's stack record allows it. None when it may go on, else why not."""
    from . import sealed_records
    if kind not in ("application", "platform") or (kind == "platform") != (name == M.PLATFORM):
        return "only a sealed Core, Entries or LabLynx OAP package"
    entry = sealed_records.listed(tx, name, version)
    if entry is None:
        return "%s %s isn't a version the two sealed records list" % (name, version)
    more = sorted(set(permissions or ()) - set(entry["permissions"]))
    if more:
        return "%s %s asks for permissions 3's stack record doesn't allow it: %s" % (name, version, ", ".join(more))
    return None


def replace_application_key(tx, actor, p, pepper, body):
    """X-28 while the lock is on (#103 R115 (3) (i), (ii)): a site administrator, in their own signed-in session, replaces
    Core's or Entries' application key after the Host's latest report from this server says that key is missing or
    refused. In this one transaction every earlier key of the application ends, one key is made with the same scope and
    the application's approved permissions, the audit entry is saved, and the new key is sealed on the wanted row, so only
    the Host gets it (R71 (3)). The answer is the new key's id alone: the key's text is in no answer. Anything else raises
    NotAReplacement and changes nothing."""
    from .sealed_records import signed_in_site_administrator
    try:
        signed_in_site_administrator(p)
    except errors.OAPError:
        raise NotAReplacement("only a site administrator in their own signed-in session replaces a key")
    body = body if isinstance(body, dict) else {}
    if "permissions" in body:
        raise NotAReplacement("a replacement keeps the application's approved permissions")
    if set(body) - {"app", "scope", "name"}:
        raise NotAReplacement("a replacement takes app, name and scope only")
    app, name = (str(body.get(f) or "").strip() for f in ("app", "name"))
    if not M.NAME.match(app) or len(app) > 64 or not name:
        raise NotAReplacement("a replacement names the application and the new key")
    tx.run("SELECT pg_advisory_xact_lock(7031002, hashtext(:a))", a=app)
    wanted = tx.one("SELECT w.action, w.approved_by, p.version FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id "
                    "WHERE w.app = :a", a=app)
    if wanted is None or wanted["action"] != "install" or wanted["approved_by"] is None:
        raise NotAReplacement("the application isn't approved on the record")
    if not sealed_listed(tx, app, wanted["version"]):
        raise NotAReplacement("the application isn't Core or Entries at a version the two sealed records list")
    was = tx.one("SELECT l.act_for_scope, k.team_id, k.created_at FROM oap.key_limits l JOIN oap.api_keys k ON k.id = l.api_key_id "
                 "WHERE l.app = :a AND l.role = 'application' ORDER BY k.id DESC LIMIT 1", a=app)
    if was is None:
        raise NotAReplacement("the application has no earlier key: a first key isn't a replacement")
    if "scope" in body and body.get("scope") != was["act_for_scope"]:
        raise NotAReplacement("a replacement keeps the earlier key's scope")
    said = tx.one("SELECT id, step, result, reported_at FROM oap.host_reports WHERE app = :a AND unit = '' ORDER BY id DESC LIMIT 1",
                  a=app)
    if said is None or said["step"] != "key" or said["result"] not in KEY_GONE or said["reported_at"] <= was["created_at"]:
        raise NotAReplacement("the Host's latest report since the last key doesn't say this key is missing or refused")
    ended = [r["id"] for r in tx.all(
        "UPDATE oap.api_keys SET revoked_at = now() WHERE revoked_at IS NULL AND id IN "
        "(SELECT api_key_id FROM oap.key_limits WHERE app = :a AND role = 'application') RETURNING id", a=app)]
    tx.run("DELETE FROM oap.key_limits WHERE app = :a AND role = 'application'", a=app)
    uid = _service_account(tx, actor, "app-%s@oap-service.invalid" % app, "Application", app)
    kid, key = apikeys.create(tx, pepper, uid, was["team_id"], name, can_write=True)
    tx.run("INSERT INTO oap.key_limits (api_key_id, role, app, act_for_scope) VALUES (:k, 'application', :a, :s)",
           k=kid, a=app, s=was["act_for_scope"])
    audit.write(tx, actor, "apikey.replace", target="api_key", new=name,
                detail={"api_key_id": kid, "role": "application", "app": app, "act_for_scope": was["act_for_scope"],
                        "ended": ended, "host_report": said["id"], "version": wanted["version"]})
    tx.run("UPDATE oap.wanted SET app_key_sealed = :s WHERE app = :a", s=_seal_key(pepper, app, key), a=app)
    return kid


def want(tx, actor, p, pepper, app, body):
    """Say what should be running. The checks here are for the administrator's sake, and the Host makes them
    again, because a record is only a request."""
    package_id = body.get("package_id") if isinstance(body, dict) else None
    if not isinstance(package_id, int) or isinstance(package_id, bool):
        raise M.refuse("Name a package by its id.")
    scope = body.get("scope")
    if "scope" in body and scope not in ("team", "site"):
        raise errors.bad("Incorrect value for scope: team or site")
    pkg = _package(tx, package_id)
    if pkg["kind"] == "host":
        raise M.refuse("LabLynx OAP Host updates itself with a command on the server, not through the record.")
    if (app == M.PLATFORM) != (pkg["kind"] == "platform") or pkg["name"] != app:
        raise M.refuse("%s %s cannot be what runs as %s: an application runs under its own name, and only a platform package "
                       "updates %s." % (pkg["name"], pkg["version"], app, M.PLATFORM))
    now = running_version(tx, app)
    if now is not None and M.parts(pkg["version"]) < M.parts(now):
        raise errors.conflict("Version %s is older than %s, which is running. Going back is done on the server, where a "
                              "person sees both versions." % (pkg["version"], now))
    asked = pkg["manifest"]["permissions"]
    more = sorted(set(asked) - set(approved_for(tx, app))) + sorted(set(M.asks(pkg["manifest"])) - set(approved_asks_for(tx, app)))
    if more:
        raise errors.conflict("Nobody has approved these for %s: %s." % (app, ", ".join(more)))
    key = pkg["manifest"].get("key") or {}
    if "scope" in body and scope != key.get("act_for"):
        raise errors.conflict("The package for %s does not ask to act for anyone in that scope: a key's scope is what its package asks "
                              "for (key.act_for) and an administrator approved." % app)
    approval = tx.one("SELECT approved_by, approved_at FROM oap.package_approvals WHERE package_id = :p", p=pkg["id"])
    was = tx.one("SELECT p.manifest FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id WHERE w.app = :a", a=app)
    rebrand = {}
    if was is not None and was["manifest"].get("brand") != pkg["manifest"].get("brand"):
        rebrand = {"brand": {"old": was["manifest"].get("brand"), "new": pkg["manifest"].get("brand")}}   # a rename is recorded
    sealed = _application_key(tx, actor, p, pepper, app, key.get("act_for"), key.get("site_wide") is True) if pkg["kind"] == "application" else None
    tx.run("INSERT INTO oap.wanted (app, package_id, action, approved_by, approved_at, app_key_sealed, requested_by, requested_at) "
           "VALUES (:a, :p, 'install', :by, :at, :s, :u, clock_timestamp()) "
           "ON CONFLICT (app) DO UPDATE SET package_id = EXCLUDED.package_id, action = 'install', approved_by = EXCLUDED.approved_by, "
           "approved_at = EXCLUDED.approved_at, app_key_sealed = COALESCE(EXCLUDED.app_key_sealed, oap.wanted.app_key_sealed), "
           "requested_by = EXCLUDED.requested_by, requested_at = EXCLUDED.requested_at",
           a=app, p=pkg["id"], by=approval["approved_by"] if approval else None, at=approval["approved_at"] if approval else None,
           s=sealed, u=p.user_id)
    audit.write(tx, actor, "package.want", target="package", new="%s %s" % (app, pkg["version"]),
                detail={"package_id": pkg["id"], "sha256": _hex(pkg["sha256"]), **rebrand})
    return wanted_row(tx, app, None)


def unwant(tx, actor, p, app, body):
    """Ask for removal. The row stays until the Host reports, so what happened can be seen."""
    if app == M.PLATFORM:
        raise M.refuse("LabLynx OAP cannot be removed.")
    row = tx.one("SELECT package_id FROM oap.wanted WHERE app = :a", a=app)
    if row is None:
        raise errors.not_found("%s is not on the record." % app)
    approved = isinstance(body, dict) and body.get("approve") is True
    tx.run("UPDATE oap.wanted SET action = 'remove', approved_by = :by, approved_at = CASE WHEN :yes THEN now() END, "
           "requested_by = :u, requested_at = clock_timestamp() WHERE app = :a",
           by=p.user_id if approved else None, yes=approved, u=p.user_id, a=app)
    audit.write(tx, actor, "package.want", target="package", old=app, detail={"action": "remove", "approved": approved})
    return wanted_row(tx, app, None)


def wanted_row(tx, app, pepper):
    """One row. pepper is given only for the Host's read: that is the only read that carries the key."""
    r = tx.one("SELECT w.*, p.version, p.sha256, p.manifest FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id WHERE w.app = :a", a=app)
    return _wanted_shape(tx, r, pepper)


def _wanted_shape(tx, r, pepper):
    approval = None
    if r["approved_by"] is not None:
        approval = {"by": _by(tx, r["approved_by"]), "by_id": r["approved_by"], "at": timefmt.out(r["approved_at"]), "sha256": _hex(r["sha256"])}
    row = {"app": r["app"], "package_id": r["package_id"], "version": r["version"], "sha256": _hex(r["sha256"]), "action": r["action"],
           "permissions": r["manifest"]["permissions"], "approved_permissions": approved_for(tx, r["app"]), "approval": approval,
           "requested_at": timefmt.out(r["requested_at"]),
           "approved_asks": sorted(set(approved_asks_for(tx, r["app"])) & set(M.asks(r["manifest"]))), "platform_version": RUNNING_VERSION,
           "approved_addresses": outside.for_app(tx, r["app"]), "units": units.for_host(tx, r["app"], pepper),
           "unit_ceilings": units.ceilings_for_host(tx, r["app"]), "brand": r["manifest"].get("brand")}
    sent = store_sent.for_wanted(tx, r["package_id"])
    if sent is not None:        # a version LabLynx sent (#111 R74 (6)): the Host reads the store again before it acts
        row["sent"] = sent
    if pepper is not None and r["app_key_sealed"] is not None:
        row["app_key"] = unseal_key(pepper, r["app"], r["app_key_sealed"])
        row["app_key_ref"] = _sealing_ref(r["app_key_sealed"])
    return row


def wanted_all(tx, pepper):
    rows = tx.all("SELECT w.*, p.version, p.sha256, p.manifest FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id ORDER BY w.app")
    return [_wanted_shape(tx, r, pepper) for r in rows]


def _approver(tx, app, sha):
    """The approver of what a report is about, from this platform's own record. A report never says who approved."""
    row = tx.one("SELECT w.approved_by FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id WHERE w.app = :a AND encode(p.sha256, 'hex') = :s",
                 a=app, s=sha or "")
    if row is None or row["approved_by"] is None:
        row = tx.one("SELECT a.approved_by FROM oap.package_approvals a JOIN oap.packages p ON p.id = a.package_id "
                     "WHERE p.name = :a AND encode(p.sha256, 'hex') = :s", a=app, s=sha or "")
    return _by(tx, row["approved_by"]) if row else None


def report(tx, actor, body, own_host_app=None):
    """own_host_app comes from the server's web settings, never from the report."""
    if not isinstance(body, dict) or not isinstance(body.get("app"), str) or not body["app"] or len(body["app"]) > 200:
        raise M.refuse("A report names an application.")
    action, result = body.get("action"), body.get("result")
    if action not in ACTIONS:
        raise M.refuse("A report's action is install, update, remove or rollback.")
    if result not in RESULTS:
        raise M.refuse("A report's result is ok, refused, failed or rolled_back.")
    text = {k: None if body.get(k) is None else str(body.get(k))[:MAX_TEXT] for k in ("version", "sha256", "from_version", "to_version")}
    left = body.get("left_behind") if isinstance(body.get("left_behind"), list) else []
    left = [str(x)[:MAX_TEXT] for x in left][:100]
    server = body.get("server_approval")
    # The one approver a report may carry: a rollback approved at the server is approved nowhere else.
    by = str(server.get("by") or "")[:200] if action == "rollback" and isinstance(server, dict) else ""
    by = by or _approver(tx, body["app"], text["sha256"])
    unit = body.get("unit") if "unit" in body else ""
    if unit and not (units.unit_name_ok(unit) and tx.val("SELECT 1 FROM oap.units WHERE app = :a AND name = :n", a=body["app"], n=unit)):
        raise M.refuse("A report about a unit names one of the application's units.")
    rid = tx.val("INSERT INTO oap.host_reports (app, unit, version, sha256, action, result, step, reason, left_behind, from_version, to_version, approved_by) "
                 "VALUES (:a, :un, :v, :s, :ac, :r, :st, :re, CAST(:l AS jsonb), :f, :t, :b) RETURNING id",
                 a=body["app"], un=unit or "", v=text["version"], s=text["sha256"], ac=action, r=result, st=str(body.get("step") or "")[:200],
                 re=str(body.get("reason") or "")[:MAX_TEXT], l=jsonb(left), f=text["from_version"], t=text["to_version"], b=by)
    detail = {"app": body["app"], "version": text["version"], "sha256": text["sha256"], "approved_by": by, "result": result,
              "reason": str(body.get("reason") or "")[:MAX_TEXT], "left_behind": left, "from_version": text["from_version"], "to_version": text["to_version"]}
    if unit:
        detail["unit"] = unit
        units.reported(tx, body["app"], body)
    if own_host_app == body["app"]:
        detail["own_host"] = True
    audit.write(tx, actor, "package." + action, target="package", new="%s %s" % (body["app"], text["version"]), detail=detail)
    if result == "ok" and not unit:
        if isinstance(body.get("app_key_ref"), str):      # one statement, so a key sealed a moment ago is not the one it clears
            tx.run("UPDATE oap.wanted SET app_key_sealed = NULL WHERE app = :a AND encode(sha256(app_key_sealed), 'hex') = :r",
                   a=body["app"], r=body["app_key_ref"])
        if action == "remove":
            tx.run("DELETE FROM oap.wanted WHERE app = :a", a=body["app"])
            outside.removed(tx, actor, body["app"])
            units.removed_with_application(tx, actor, body["app"])
            tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE revoked_at IS NULL AND id IN "
                   "(SELECT api_key_id FROM oap.key_limits WHERE app = :a)", a=body["app"])
    return _report_shape(tx.one("SELECT * FROM oap.host_reports WHERE id = :i", i=rid))


def _report_shape(r):
    return {"id": r["id"], "app": r["app"], "unit": r["unit"] or None, "version": r["version"], "sha256": r["sha256"], "action": r["action"], "result": r["result"],
            "step": r["step"], "reason": r["reason"], "left_behind": r["left_behind"], "from_version": r["from_version"],
            "to_version": r["to_version"], "approved_by": r["approved_by"], "reported_at": timefmt.out(r["reported_at"])}


def reported(tx):
    """The last report for each application. A key taken is not news about a version, so it never takes the place of a
    report about one. A key that could not be taken is shown, until a later report says it was."""
    rows = tx.all("SELECT DISTINCT ON (r.app) r.* FROM oap.host_reports r WHERE r.unit = '' AND NOT (r.step = 'key' AND (r.result = 'ok' OR EXISTS "
                  "(SELECT 1 FROM oap.host_reports k WHERE k.app = r.app AND k.id > r.id AND k.step = 'key' AND k.result = 'ok'))) "
                  "ORDER BY r.app, r.id DESC")
    return [dict(_report_shape(r), running=running_version(tx, r["app"])) for r in rows]
