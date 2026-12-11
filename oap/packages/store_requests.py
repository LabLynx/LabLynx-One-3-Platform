# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Picking a version from LabLynx's private package store.

The platform never reaches the store and holds no key for it. A site administrator asks, on the record; LabLynx OAP Host,
which holds the only key the store takes, reads the waiting requests on the record it already reads and answers each:

  list   what the store offers for this installation, each version with its release date and size where the store says,
         what this server runs, and whether its seal verifies against this server's publisher file, as the Host found it.
  fetch  one version from that list. The Host downloads it with its own key, checks the store's checksum, the seal on the
         server, the manifest's name and version and its build record, and hands in exactly those bytes. They become an
         ordinary package: an administrator reads what it asks for and approves it, and installs or updates it, as for an
         uploaded file. A refusal comes back with the step and the reason, in plain words.

Nothing here installs, approves or wants anything. The Host's key reaches these rows only to read what is waiting and to
answer it, and to record its own read of the store and its own fetch of a version LabLynx sent to this installation
(by_host, #111 R74): the Host reads the store once a day unasked, and a version the store marks as sent by LabLynx is
fetched and checked without being picked (store_sent.py). The mark is kept only from the Host's listing, and only on a
version of kind application.
"""
from .. import errors, timefmt
from ..audit import writer as audit
from ..db import jsonb
from . import manifest as M
from . import store_sent

KINDS = ("list", "fetch")
SEALS = ("verified", "refused", "unchecked")
MAX_ROWS = 500
MAX_TEXT = 2000
SHOWN = 20


HOST = "LabLynx OAP Host"


def _by(tx, user_id):
    if user_id is None:
        return HOST
    r = tx.one("SELECT firstname, lastname, email FROM oap.users WHERE id = :u", u=user_id)
    return ("%s %s" % (r["firstname"], r["lastname"])).strip() or str(r["email"]) if r else None


def _shape(tx, r):
    out = {"id": r["id"], "kind": r["kind"], "name": r["name"], "version": r["version"], "state": r["state"], "by_host": bool(r["by_host"]),
           "requested_by": _by(tx, r["requested_by"]), "requested_at": timefmt.out(r["requested_at"]),
           "step": r["step"], "reason": r["reason"], "finished_at": timefmt.out(r["finished_at"])}
    if r["kind"] == "fetch":
        out.update(package_id=r["package_id"], sha256=r["sha256"])
    return out


def _request(tx, request_id, kind=None):
    r = tx.one("SELECT * FROM oap.store_requests WHERE id = :i", i=request_id)
    if r is None or (kind and r["kind"] != kind):
        raise errors.not_found("No such request to the package store.")
    if r["state"] != "waiting":
        raise errors.conflict("That request to the package store has already been answered.")
    return r


def last_listing(tx):
    return tx.one("SELECT * FROM oap.store_requests WHERE kind = 'list' AND state = 'done' ORDER BY id DESC LIMIT 1")


def view(tx):
    """What the Applications screen shows: the last list the Host read, the last request to read it, and the latest fetches."""
    listed = last_listing(tx)
    latest = tx.one("SELECT * FROM oap.store_requests WHERE kind = 'list' ORDER BY id DESC LIMIT 1")
    fetches = tx.all("SELECT * FROM oap.store_requests WHERE kind = 'fetch' ORDER BY id DESC LIMIT %d" % SHOWN)
    return {"packages": (listed["listing"] or []) if listed else [], "read_at": timefmt.out(listed["finished_at"]) if listed else None,
            "list_request": _shape(tx, latest) if latest else None, "fetches": [_shape(tx, r) for r in fetches],
            "sent": store_sent.view(tx)}


def waiting(tx):
    """Every request the Host has not answered yet, oldest first."""
    return [{"id": r["id"], "kind": r["kind"], "name": r["name"], "version": r["version"]}
            for r in tx.all("SELECT id, kind, name, version FROM oap.store_requests WHERE state = 'waiting' ORDER BY id")]


def ask(tx, actor, p, body):
    """A site administrator's request. A fetch names a version the last list offered and whose seal was not refused. The same
    request while one is waiting is that one."""
    body = body if isinstance(body, dict) else {}
    kind = body.get("kind")
    if kind not in KINDS:
        raise M.refuse("A request to the package store is list or fetch.")
    name = version = None
    if kind == "fetch":
        name, version = str(body.get("name") or ""), str(body.get("version") or "")
        if not M.NAME.match(name) or not M.VERSION.match(version):
            raise M.refuse("Name the package and the version to fetch.")
        listed = last_listing(tx)
        row = next((x for x in ((listed["listing"] if listed else None) or []) if x.get("name") == name and x.get("version") == version), None)
        if row is None:
            raise M.refuse("LabLynx's package store did not list %s %s when LabLynx OAP Host last read it. Check the store again." % (name, version))
        if row.get("seal") == "refused":
            raise M.refuse("The seal of %s %s did not verify on this server: %s" % (name, version, row.get("seal_reason") or "no reason was given"))
    same = tx.one("SELECT * FROM oap.store_requests WHERE state = 'waiting' AND kind = :k AND name IS NOT DISTINCT FROM :n "
                  "AND version IS NOT DISTINCT FROM :v ORDER BY id LIMIT 1", k=kind, n=name, v=version)
    if same is not None:
        return _shape(tx, same)
    r = tx.one("INSERT INTO oap.store_requests (kind, name, version, requested_by) VALUES (:k, :n, :v, :u) RETURNING *",
               k=kind, n=name, v=version, u=p.user_id)
    audit.write(tx, actor, "store.request", target="store", new=kind if kind == "list" else "%s %s" % (name, version),
                detail={"request_id": r["id"], "kind": kind, "name": name, "version": version})
    return _shape(tx, r)


def ask_by_host(tx, actor, body):
    """The Host's own request (R74 (2)): its daily list, or the fetch of a version LabLynx sent that is waiting here with no copy
    yet. Recorded by_host, with nobody as requested_by, and answered on the same routes as an administrator's request."""
    body = body if isinstance(body, dict) else {}
    kind = body.get("kind")
    if kind not in KINDS:
        raise M.refuse("A request to the package store is list or fetch.")
    name = version = None
    if kind == "fetch":
        name, version = str(body.get("name") or ""), str(body.get("version") or "")
        if not M.NAME.match(name) or not M.VERSION.match(version):
            raise M.refuse("Name the package and the version to fetch.")
        store_sent.wanted_fetch(tx, name, version)
    same = tx.one("SELECT * FROM oap.store_requests WHERE state = 'waiting' AND kind = :k AND name IS NOT DISTINCT FROM :n "
                  "AND version IS NOT DISTINCT FROM :v ORDER BY id LIMIT 1", k=kind, n=name, v=version)
    if same is not None:
        return _shape(tx, same)
    r = tx.one("INSERT INTO oap.store_requests (kind, name, version, requested_by, by_host) VALUES (:k, :n, :v, NULL, true) RETURNING *",
               k=kind, n=name, v=version)
    audit.write(tx, actor, "store.request", target="store", new=kind if kind == "list" else "%s %s" % (name, version),
                detail={"request_id": r["id"], "kind": kind, "name": name, "version": version, "by_host": True})
    return _shape(tx, r)


def _text(v, most=200):
    return None if v is None else str(v)[:most]


def _row(x):
    """One version the Host says the store lists, kept to the fields the screen shows."""
    if not isinstance(x, dict) or not M.NAME.match(str(x.get("name") or "")) or not M.VERSION.match(str(x.get("version") or "")):
        return None
    size = x.get("size")
    seal = x.get("seal") if x.get("seal") in SEALS else "unchecked"
    out = {"name": x["name"], "version": x["version"], "released": _text(x.get("released"), 40),
           "size": size if isinstance(size, int) and not isinstance(size, bool) and size >= 0 else None,
           "sha256": _text(x.get("sha256"), 64), "kind": _text(x.get("kind"), 20), "seal": seal,
           "seal_reason": _text(x.get("seal_reason"), MAX_TEXT) if seal == "refused" else None,
           "installed": _text(x.get("installed"), 40), "newer": bool(x.get("newer"))}
    sent = store_sent.mark(dict(out, sent_by=x.get("sent_by"), sent_at=x.get("sent_at")))
    if sent is not None:                 # R74 (1): an application's whole mark, as the Host read it; dropped on any other kind
        out.update(sent_by=sent[0], sent_at=_text(x["sent_at"], 40))
    return out


def answer_listing(tx, actor, request_id, body, files=None):
    """The Host's answer to a list request: the store's rows, with what it found of each seal. A version marked as sent by
    LabLynx waits on the screen, and one no longer listed is withdrawn (store_sent.reconcile)."""
    r = _request(tx, request_id, "list")
    rows = (body or {}).get("packages") if isinstance(body, dict) else None
    if not isinstance(rows, list):
        raise M.refuse("A listing is {\"packages\": [...]}.")
    kept = [x for x in (_row(x) for x in rows[:MAX_ROWS]) if x is not None]
    tx.run("UPDATE oap.store_requests SET state = 'done', listing = CAST(:l AS jsonb), finished_at = clock_timestamp() WHERE id = :i",
           i=r["id"], l=jsonb(kept))
    audit.write(tx, actor, "store.list", target="store", new="%d versions" % len(kept),
                detail={"request_id": r["id"], "versions": len(kept), "refused": [x["name"] + " " + x["version"] for x in kept if x["seal"] == "refused"],
                        "by_host": bool(r["by_host"])})
    store_sent.reconcile(tx, actor, kept, files)
    return _shape(tx, tx.one("SELECT * FROM oap.store_requests WHERE id = :i", i=r["id"]))


def refused(tx, actor, request_id, body):
    """The Host's answer when it could not do what was asked: the step and the reason, which the screen shows."""
    r = _request(tx, request_id)
    body = body if isinstance(body, dict) else {}
    reason = str(body.get("reason") or "").strip()[:MAX_TEXT]
    if not reason:
        raise M.refuse("A refusal says why.")
    step = str(body.get("step") or "store")[:200]
    tx.run("UPDATE oap.store_requests SET state = 'refused', step = :s, reason = :re, finished_at = clock_timestamp() WHERE id = :i",
           i=r["id"], s=step, re=reason)
    audit.write(tx, actor, "store.%s" % r["kind"], target="store", new="refused" if r["kind"] == "list" else "%s %s" % (r["name"], r["version"]),
                detail={"request_id": r["id"], "result": "refused", "step": step, "reason": reason, "name": r["name"], "version": r["version"]})
    if r["kind"] == "fetch":
        store_sent.fetch_refused(tx, actor, r["name"], r["version"], step, reason, r["id"])
    return _shape(tx, tx.one("SELECT * FROM oap.store_requests WHERE id = :i", i=r["id"]))


def fetch_waiting(tx, request_id):
    """The fetch request a hand-in answers, before any bytes are kept."""
    return _request(tx, request_id, "fetch")


def handed_in(tx, actor, request_id, m, sha, said_sha):
    """Whether the bytes that arrived may answer this request; the reason when not. Run before the package row is made."""
    r = _request(tx, request_id, "fetch")
    if m["name"] != r["name"] or m["version"] != r["version"]:
        return r, "The package handed in is %s %s, not %s %s." % (m["name"], m["version"], r["name"], r["version"])
    if said_sha != sha.hex():
        return r, "The bytes that arrived are not the ones LabLynx OAP Host checked."
    return r, None


def fetched(tx, actor, r, package):
    tx.run("UPDATE oap.store_requests SET state = 'done', package_id = :p, sha256 = :s, finished_at = clock_timestamp() WHERE id = :i",
           i=r["id"], p=package["id"], s=package["sha256"])
    audit.write(tx, actor, "store.fetch", target="store", new="%s %s" % (r["name"], r["version"]),
                detail={"request_id": r["id"], "result": "ok", "package_id": package["id"], "sha256": package["sha256"],
                        "requested_by": _by(tx, r["requested_by"])})
    store_sent.fetched(tx, actor, r["name"], r["version"], package, r["id"])
    return _shape(tx, tx.one("SELECT * FROM oap.store_requests WHERE id = :i", i=r["id"]))


def from_store(tx, package_id):
    """For a package's row: who asked for it from the store and when, or None for an uploaded one."""
    r = tx.one("SELECT requested_by, requested_at, finished_at FROM oap.store_requests WHERE package_id = :p AND state = 'done' "
               "ORDER BY id DESC LIMIT 1", p=package_id)
    return {"requested_by": _by(tx, r["requested_by"]), "requested_at": timefmt.out(r["requested_at"]),
            "fetched_at": timefmt.out(r["finished_at"])} if r else None
