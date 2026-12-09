# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A version LabLynx sent to this installation (#111 R74).

LabLynx's package store may list an application version for this installation alone, marked as sent by LabLynx with who
sent it and when. The mark reaches this platform one way only: in the listing LabLynx OAP Host hands in with its own key
(store_requests.answer_listing). No other route, key, package or manifest field sets or changes it. It gives the version no
trust: the Host checks the store's checksum, the seal, the manifest's name and version and the build record exactly as for
any version it fetches, and the package arrives not approved.

One row per sent version this installation has seen (oap.store_sent):

  waiting    found by a read; the Host fetches and checks it unasked, and the Applications screen offers it first.
  refused    its seal or its fetch failed; shown with the reason, and it offers no approval.
  approved   a site administrator pressed Approve and install (or Approve and update): one transaction records the approval
             of exactly what the package asks for and makes it the wanted version, through the same code as Approve and
             Install on a package row, so every rule of those (what it asks for, the validated installation's approval on
             record, no going back) applies unchanged. The wanted entry then names the sent version, so the Host reads the
             store again before it acts and refuses if LabLynx withdrew it.
  declined   the administrator said no: the fetched copy goes, nothing that runs changes, and the store is told nothing.
  withdrawn  a later read no longer lists it: the screen stops offering it and its unapproved copy goes.

A second send of the same version (after a decline or a withdrawal) has another sent_at, so it is a new row and waits again.
The platform never reaches the store, and nothing here sends anything anywhere.
"""
import datetime as dt

from .. import errors, timefmt
from ..audit import writer as audit
from ..files import store as files_mod
from . import manifest as M

MAX_BY = 200
OPEN = ("waiting", "refused")


def when(text):
    """An ISO 8601 time with its zone, as the store writes sent_at, or None."""
    if not isinstance(text, str) or not 10 <= len(text) <= 40:
        return None
    try:
        t = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo is not None else None


def mark(x):
    """(sent_by, sent_at) of a row the Host listed, when it carries a whole mark and is an application; None otherwise. A row
    whose seal did not verify has no kind anyone can trust: it keeps its mark only to be shown refused, and is never approved."""
    if not isinstance(x, dict):
        return None
    if x.get("kind") != "application" and not (x.get("kind") is None and x.get("seal") == "refused"):
        return None
    by, at = x.get("sent_by"), when(x.get("sent_at"))
    if not isinstance(by, str) or not by.strip() or at is None:
        return None
    return by.strip()[:MAX_BY], at


def _detail(r, **more):
    return dict({"sent_id": r["id"], "name": r["name"], "version": r["version"], "sent_by": r["sent_by"],
                 "sent_at": timefmt.out(r["sent_at"])}, **more)


def _by(tx, user_id):
    if user_id is None:
        return None
    r = tx.one("SELECT firstname, lastname, email FROM oap.users WHERE id = :u", u=user_id)
    return ("%s %s" % (r["firstname"], r["lastname"])).strip() or str(r["email"]) if r else None


def _drop_copy(tx, files, package_id):
    """The fetched copy of a sent version, when nobody approved or wanted it: its package row and, if nothing else points at
    them, its bytes. An approved or wanted package is never removed here. Answers whether it went."""
    if package_id is None:
        return False
    if tx.val("SELECT 1 FROM oap.package_approvals WHERE package_id = :p", p=package_id) or \
            tx.val("SELECT 1 FROM oap.wanted WHERE package_id = :p", p=package_id):
        return False
    pkg = tx.one("SELECT id, sha256 FROM oap.packages WHERE id = :p", p=package_id)
    if pkg is None:
        return False
    tx.run("UPDATE oap.store_requests SET package_id = NULL WHERE package_id = :p", p=package_id)
    tx.run("UPDATE oap.store_sent SET package_id = NULL WHERE package_id = :p", p=package_id)
    tx.run("DELETE FROM oap.packages WHERE id = :p", p=package_id)
    if files is not None:
        files_mod.delete_if_unreferenced(tx, files, bytes(pkg["sha256"]))
    return True


def reconcile(tx, actor, listing, files=None):
    """After the Host's listing is kept: a new sent version waits (or is refused, when its seal did not verify), and a waiting
    or refused one the listing no longer names is withdrawn, its unapproved copy removed. Answers what changed."""
    found, withdrawn = [], []
    seen = set()
    for x in listing:
        m = mark(x)
        if m is None:
            continue
        by, at = m
        seen.add((x["name"], x["version"], at))
        r = tx.one("SELECT * FROM oap.store_sent WHERE name = :n AND version = :v AND sent_at = :t", n=x["name"], v=x["version"], t=at)
        refused = x.get("seal") == "refused"
        if r is None:
            known = tx.val("SELECT id FROM oap.packages WHERE name = :n AND version = :v", n=x["name"], v=x["version"])
            r = tx.one("INSERT INTO oap.store_sent (name, version, sent_by, sent_at, state, reason, package_id) "
                       "VALUES (:n, :v, :b, :t, :s, :re, :p) RETURNING *", n=x["name"], v=x["version"], b=by, t=at,
                       s="refused" if refused else "waiting", re=("seal: %s" % (x.get("seal_reason") or "no reason was given")) if refused else None,
                       p=None if refused else known)
            audit.write(tx, actor, "store.sent.found", target="store", new="%s %s" % (r["name"], r["version"]),
                        detail=_detail(r, state=r["state"], reason=r["reason"]))
            found.append(r["id"])
        elif r["state"] == "waiting" and refused:
            tx.run("UPDATE oap.store_sent SET state = 'refused', reason = :re WHERE id = :i", i=r["id"],
                   re="seal: %s" % (x.get("seal_reason") or "no reason was given"))
            _drop_copy(tx, files, r["package_id"])
    for r in tx.all("SELECT * FROM oap.store_sent WHERE state IN ('waiting', 'refused') ORDER BY id"):
        if (r["name"], r["version"], r["sent_at"]) in seen:
            continue
        tx.run("UPDATE oap.store_sent SET state = 'withdrawn', reason = 'LabLynx no longer lists it for this installation' WHERE id = :i", i=r["id"])
        gone = _drop_copy(tx, files, r["package_id"])
        audit.write(tx, actor, "store.sent.withdrawn", target="store", new="%s %s" % (r["name"], r["version"]),
                    detail=_detail(r, copy_removed=gone))
        withdrawn.append(r["id"])
    return {"found": found, "withdrawn": withdrawn}


def wanted_fetch(tx, name, version):
    """The waiting sent version a fetch by the Host is for: listed, not refused, with no copy here yet. Raises otherwise."""
    r = tx.one("SELECT * FROM oap.store_sent WHERE name = :n AND version = :v AND state = 'waiting' ORDER BY id DESC LIMIT 1",
               n=name, v=version)
    if r is None:
        raise errors.not_found("%s %s is not a version LabLynx sent to this installation that is waiting." % (name, version))
    if r["package_id"] is not None:
        raise errors.conflict("%s %s is already fetched." % (name, version))
    return r


def fetched(tx, actor, name, version, package, request_id):
    """A fetch handed in: the waiting sent version of that name and version now has its copy."""
    for r in tx.all("SELECT * FROM oap.store_sent WHERE name = :n AND version = :v AND state = 'waiting' AND package_id IS NULL",
                    n=name, v=version):
        tx.run("UPDATE oap.store_sent SET package_id = :p, fetch_request_id = :q WHERE id = :i", p=package["id"], q=request_id, i=r["id"])
        audit.write(tx, actor, "store.sent.fetched", target="store", new="%s %s" % (name, version),
                    detail=_detail(r, package_id=package["id"], sha256=package["sha256"]))


def fetch_refused(tx, actor, name, version, step, reason, request_id):
    """A fetch of a sent version the Host refused: the version is shown refused with the reason and offers no approval."""
    for r in tx.all("SELECT * FROM oap.store_sent WHERE name = :n AND version = :v AND state = 'waiting' AND package_id IS NULL",
                    n=name, v=version):
        why = "%s: %s" % (step, reason)
        tx.run("UPDATE oap.store_sent SET state = 'refused', reason = :re, fetch_request_id = :q WHERE id = :i", re=why[:2000],
               q=request_id, i=r["id"])
        audit.write(tx, actor, "store.sent.refused", target="store", new="%s %s" % (name, version), detail=_detail(r, reason=why[:2000]))


def for_wanted(tx, package_id):
    """{id, name, version} of the approved sent version a wanted entry installs, so the Host reads the store again before it
    acts; None for any other package."""
    r = tx.one("SELECT id, name, version FROM oap.store_sent WHERE package_id = :p AND state = 'approved' ORDER BY id DESC LIMIT 1",
               p=package_id)
    return {"id": r["id"], "name": r["name"], "version": r["version"]} if r else None


def view(tx):
    """What the Applications screen shows first: every sent version waiting or refused, newest first, with who sent it and
    when, what this server runs, and what its fetched package asks for."""
    from . import record as R
    out = []
    for r in tx.all("SELECT * FROM oap.store_sent WHERE state IN ('waiting', 'refused') ORDER BY sent_at DESC, id DESC"):
        pkg = R.one(tx, r["package_id"]) if r["package_id"] is not None else None
        out.append({"id": r["id"], "name": r["name"], "version": r["version"], "sent_by": r["sent_by"],
                    "sent_at": timefmt.out(r["sent_at"]), "state": r["state"], "reason": r["reason"],
                    "running": R.running_version(tx, r["name"]), "package": pkg,
                    "brand": (pkg or {}).get("brand")})
    return out


def _open(tx, sent_id):
    r = tx.one("SELECT * FROM oap.store_sent WHERE id = :i FOR UPDATE", i=sent_id)
    if r is None:
        raise errors.not_found("No such version sent by LabLynx.")
    return r


def approve_and_want(tx, actor, p, pepper, sent_id, body, units_memory_mb=4096, base_url=None):
    """Approve and install, or Approve and update: the existing approval of exactly what the package asks for, then the
    existing wanted version, in this one transaction. Either refusal undoes both."""
    from . import record as R
    r = _open(tx, sent_id)
    if r["state"] != "waiting":
        raise errors.conflict("%s %s sent by LabLynx is %s, so it cannot be approved." % (r["name"], r["version"], r["state"]))
    if r["package_id"] is None:
        raise errors.conflict("%s %s is not fetched and checked yet. LabLynx OAP Host does that on its next read of the store."
                              % (r["name"], r["version"]))
    pkg = tx.one("SELECT kind FROM oap.packages WHERE id = :p", p=r["package_id"])
    if pkg is None or pkg["kind"] != "application":
        raise M.refuse("Only an application is sent by LabLynx.")
    running = R.running_version(tx, r["name"])
    approval = R.approve(tx, actor, p, r["package_id"], body, units_memory_mb, base_url)
    wanted = R.want(tx, actor, p, pepper, r["name"], {"package_id": r["package_id"]})
    tx.run("UPDATE oap.store_sent SET state = 'approved', decided_by = :u, decided_at = clock_timestamp() WHERE id = :i", u=p.user_id, i=r["id"])
    action = "update" if running else "install"
    audit.write(tx, actor, "store.sent.approved", target="store", new="%s %s" % (r["name"], r["version"]),
                detail=_detail(r, action=action, package_id=r["package_id"], sha256=wanted["sha256"], approved_by=_by(tx, p.user_id)))
    return {"sent": dict(_shape(tx, _open(tx, sent_id))), "approval": approval, "wanted": wanted, "action": action}


def decline(tx, actor, p, sent_id, files=None):
    """No to a sent version: the fetched copy and the waiting mark go, nothing that runs changes, and the store is told nothing."""
    r = _open(tx, sent_id)
    if r["state"] not in OPEN:
        raise errors.conflict("%s %s sent by LabLynx is %s, so there is nothing to decline." % (r["name"], r["version"], r["state"]))
    tx.run("UPDATE oap.store_sent SET state = 'declined', decided_by = :u, decided_at = clock_timestamp() WHERE id = :i", u=p.user_id, i=r["id"])
    gone = _drop_copy(tx, files, r["package_id"])
    audit.write(tx, actor, "store.sent.declined", target="store", new="%s %s" % (r["name"], r["version"]),
                detail=_detail(r, copy_removed=gone, declined_by=_by(tx, p.user_id)))
    return _shape(tx, _open(tx, sent_id))


def _shape(tx, r):
    return {"id": r["id"], "name": r["name"], "version": r["version"], "sent_by": r["sent_by"], "sent_at": timefmt.out(r["sent_at"]),
            "state": r["state"], "reason": r["reason"], "package_id": r["package_id"], "decided_by": _by(tx, r["decided_by"]),
            "decided_at": timefmt.out(r["decided_at"])}
