# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The package routes and the record of what should be running, under /api/v2/oap/.

A site administrator uploads, approves and says what is wanted. LabLynx OAP Host reads the record with its
own key and reports back. These routes keep rows: nothing here unpacks, loads or starts a package, and no
route makes a connection to the Host, which starts every one itself (Charter 6.2, 12.10). No route approves
a rollback: going back is a command on the server, so a stolen administrator key cannot do it.

An application learns who is signed in from a one-use ticket (packages/tickets.py). Its address comes from the
server's web settings alone, so no request and no route here can send a ticket anywhere else, or change an address.
"""
import time
from typing import Any
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Body, Depends, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool

from ... import errors
from ...audit import writer as audit
from ... import settings as settings_mod
from ... import writelock
from ...auth import handoff, sessions, signup
from ...files import store as store_mod
from ...packages import manifest as M
from ...packages import outside as O
from ...packages import record as R
from ...packages import tickets as T
from ...packages import units as U
from ...packages import sealed_records as SRec
from ..deps import (PACKAGES_UNDER_LOCK, PACKAGES_UNDER_READ_ONLY, REPORTS_UNDER_READ_ONLY, KEY_REPLACEMENT_UNDER_LOCK,
                    KEY_REPLACEMENT_UNDER_READ_ONLY, Ctx, ctx, lock_open,
                    lock_open_when, read_only_open, read_only_open_when, top_level)

router = APIRouter(prefix="/api/v2/oap", tags=["applications"])
MAX_PACKAGE = 512 * 1024 * 1024
CHUNK = 1024 * 1024


def _is_host(p):
    return bool(p.limit) and p.limit["role"] == "host"


def _administrator(c: Ctx):
    if not c.principal.is_sysadmin or not c.principal.can_write:
        raise errors.forbidden("Only a site administrator can do that.")


def _reader(c: Ctx):
    if not c.principal.is_sysadmin and not _is_host(c.principal):
        raise errors.forbidden("Only a site administrator or LabLynx OAP Host can read that.")


def _lock_refusal(c: Ctx, route, why):
    """The lock's own answer, recorded as a refused try, saying why this use isn't one R115 (3) allows."""
    row, ev = writelock.state(c.pool, c.settings)
    try:
        writelock.refuse(c.pool, row, ev, route, c.actor)
    except errors.OAPError as e:
        e.description = why
        raise


def _listing_rules(request: Request):
    """True while the write lock (R115 (3)) or read_only (#103 R44, D.4150) limits the package routes to the listed
    sealed packages."""
    return bool(getattr(request.state, "packages_under_lock", False)
                or getattr(request.state, "packages_under_read_only", False))


def _listing_refusal(request: Request, c: Ctx, route, why):
    """The lock's own answer while the lock is on (recorded as a refused try); otherwise read_only's own answer (R44)."""
    if getattr(request.state, "packages_under_lock", False):
        _lock_refusal(c, route, "While the lock is on, this route works only for the sealed packages the two sealed "
                                "records list: %s." % why)
    raise errors.forbidden(errors.READ_ONLY_MESSAGE, "While read_only is on, this route works only for the sealed "
                                                     "packages the two sealed records list: %s." % why)


def _listed_under_lock(request: Request, c: Ctx, tx, route, name, version, kind, permissions):
    """#103 R115 (3): while the write lock is on, a package route goes on only for a sealed Core, Entries or LabLynx OAP
    package at a version the Host's checked list of the two sealed records names (#111 R67 (1) (c), R73 (4)), asking only
    for the permissions 3's stack record allows it. Every other use gets the lock's refusal. #103 R44: while read_only is
    on, the same rule, with read_only's refusal (D.4150). With both off, nothing."""
    if not _listing_rules(request):
        return
    why = R.package_listed(tx, name, version, kind, permissions)
    if why is not None:
        _listing_refusal(request, c, route, why)


def _package_under_lock(request: Request, c: Ctx, tx, route, package_id):
    if not _listing_rules(request):
        return
    pkg = tx.one("SELECT name, version, kind, manifest FROM oap.packages WHERE id = :i", i=package_id)
    if pkg is None:
        _listing_refusal(request, c, route, "no stored package has that id")
    _listed_under_lock(request, c, tx, route, pkg["name"], pkg["version"], pkg["kind"], pkg["manifest"].get("permissions"))


@router.post("/packages", status_code=201, summary="Upload a package (site administrator). Stored as data; only its manifest is read")
@lock_open_when(*PACKAGES_UNDER_LOCK)
@read_only_open_when(*PACKAGES_UNDER_READ_ONLY)
async def upload(request: Request, c: Ctx = Depends(ctx)):
    _administrator(c)
    form = await request.form(max_files=1, max_fields=5)
    part = form.get("file")
    if part is None or not hasattr(part, "read"):
        raise M.refuse("Send the package as multipart field 'file'.")

    def keep():
        m = M.check(M.read(part.file))
        if _listing_rules(request):
            with c.pool.tx(readonly=True) as tx:
                _listed_under_lock(request, c, tx, "POST /api/v2/oap/packages", m["name"], m["version"], m["kind"], m["permissions"])
        part.file.seek(0)
        store = store_mod.for_settings(c.settings)
        try:
            sha, size = store.put(iter(lambda: part.file.read(CHUNK), b""), max_size=MAX_PACKAGE)
        except store_mod.TooLarge:
            raise M.refuse("This package is larger than LabLynx OAP keeps.")
        with c.pool.tx() as tx:
            store_mod.register(tx, store, sha, size)
            return R.add(tx, c.actor, c.principal, m, sha, size)
    return JSONResponse(await run_in_threadpool(keep), status_code=201)


@router.get("/packages", summary="Every stored package (site administrator or the Host's key)")
def list_packages(c: Ctx = Depends(ctx)):
    _reader(c)
    with c.pool.tx(readonly=True) as tx:
        return R.list_all(tx)


@router.get("/packages/{package_id}", summary="One stored package (site administrator or the Host's key)")
def read_package(package_id: int, c: Ctx = Depends(ctx)):
    _reader(c)
    with c.pool.tx(readonly=True) as tx:
        return R.one(tx, package_id)


@router.get("/packages/{package_id}/archive", summary="A package's stored bytes (site administrator or the Host's key)")
def read_archive(package_id: int, c: Ctx = Depends(ctx)):
    _reader(c)
    with c.pool.tx(readonly=True) as tx:
        sha, name = R.archive(tx, package_id)
    return StreamingResponse(store_mod.iter_file(store_mod.for_settings(c.settings).open(sha)), media_type="application/octet-stream",
                             headers={"Content-Disposition": 'attachment; filename="%s"' % name, "X-Content-Type-Options": "nosniff"})


@router.post("/packages/{package_id}/approve", summary="Approve exactly what a package asks for (site administrator)")
@lock_open_when(*PACKAGES_UNDER_LOCK)
@read_only_open_when(*PACKAGES_UNDER_READ_ONLY)
def approve(package_id: int, request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        _package_under_lock(request, c, tx, "POST /api/v2/oap/packages/{package_id}/approve", package_id)
        return R.approve(tx, c.actor, c.principal, package_id, body, c.settings.units_memory_mb, c.settings.base_url)


WAIT_MOST = 25
WAIT_STEP = 0.5
STAMP = "X-OAP-Wanted-Stamp"


@router.get("/wanted", summary="What should be running (site administrator or the Host's key). With wait and since, held open until it changes")
def wanted(request: Request, c: Ctx = Depends(ctx), wait: int = Query(0, ge=0, le=WAIT_MOST), since: str = Query("", max_length=64)):
    """With wait (seconds, at most 25) and since (the stamp of the last answer), the answer comes as soon as anything the Host
    reads here changes, and otherwise when the wait is over. The Host still opens every connection."""
    _reader(c)
    pepper = request.app.state.pepper() if _is_host(c.principal) else None
    until = time.monotonic() + wait
    while True:
        with c.pool.tx(readonly=True) as tx:
            now = U.stamp(tx)
            if not since or now != since or time.monotonic() >= until:
                return JSONResponse(R.wanted_all(tx, pepper), headers={STAMP: now, "Cache-Control": "no-store"})
        time.sleep(WAIT_STEP)


@router.put("/wanted/{app}", summary="Say which package should be running for an application (site administrator)")
@lock_open_when(*PACKAGES_UNDER_LOCK)
@read_only_open_when(*PACKAGES_UNDER_READ_ONLY)
def want(app: str, request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        if _listing_rules(request):
            package_id = body.get("package_id") if isinstance(body, dict) else None
            if not isinstance(package_id, int) or isinstance(package_id, bool):
                _listing_refusal(request, c, "PUT /api/v2/oap/wanted/{app}", "the package must be named by its id")
            _package_under_lock(request, c, tx, "PUT /api/v2/oap/wanted/{app}", package_id)
        return R.want(tx, c.actor, c.principal, request.app.state.pepper(), app, body)


@router.delete("/wanted/{app}", summary="Ask for an application's removal; the row stays until the Host reports (site administrator)")
def unwant(app: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        return R.unwant(tx, c.actor, c.principal, app, body)


@router.get("/outside-addresses", summary="The outside addresses approved for each application (site administrator)")
def outside_addresses(c: Ctx = Depends(ctx)):
    if not c.principal.is_sysadmin:
        raise errors.forbidden("Only a site administrator can read that.")
    with c.pool.tx(readonly=True) as tx:
        return O.list_all(tx)


@router.put("/outside-addresses/{app}", summary="Approve an outside address for an application, named by its package or under a purpose it declares (site administrator)")
@lock_open_when(*PACKAGES_UNDER_LOCK)
@read_only_open_when(*PACKAGES_UNDER_READ_ONLY)
def approve_outside_address(app: str, request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        if _listing_rules(request):
            row = tx.one("SELECT p.id FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id WHERE w.app = :a", a=app)
            if row is None:
                _listing_refusal(request, c, "PUT /api/v2/oap/outside-addresses/{app}", "no package is wanted for that "
                                                                                         "application")
            _package_under_lock(request, c, tx, "PUT /api/v2/oap/outside-addresses/{app}", row["id"])
        return O.approve(tx, c.actor, c.principal, app, body, c.settings.base_url)


@router.delete("/outside-addresses/{app}", summary="Withdraw an outside address from an application (site administrator)")
def withdraw_outside_address(app: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        return O.withdraw(tx, c.actor, c.principal, app, body)


def _own_app(c: Ctx):
    """The application whose own key this is, or a refusal: the units routes are its own and no one else's."""
    limit = c.principal.limit
    if not limit or limit["role"] != "application" or c.principal.acting:
        raise errors.forbidden("Only an application's own key asks for its units.")
    return limit["app"]


@router.get("/units", summary="An application's own units, with what the Host last reported of each (its own key); every unit (site administrator)")
def list_units(c: Ctx = Depends(ctx)):
    if c.principal.is_sysadmin:
        with c.pool.tx(readonly=True) as tx:
            return U.list_all(tx)
    app = _own_app(c)
    with c.pool.tx(readonly=True) as tx:
        return U.list_for_app(tx, app)


@router.put("/units/{unit_kind}/{name}", summary="Ask for one of the application's own units: its teams, running or stopped (its own key)")
def put_unit(unit_kind: str, name: str, request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    app = _own_app(c)
    with c.pool.tx() as tx:
        return U.put(tx, c.actor, c.principal, request.app.state.pepper(), app, unit_kind, name, body)


@router.delete("/units/{unit_kind}/{name}", summary="Remove one of the application's own units; its folder is kept and listed as left behind (its own key)")
def delete_unit(unit_kind: str, name: str, c: Ctx = Depends(ctx)):
    app = _own_app(c)
    with c.pool.tx() as tx:
        return U.remove(tx, c.actor, c.principal, app, unit_kind, name)


@router.get("/unit-ceilings", summary="Every application's unit kinds, ceilings and the memory they take at most (site administrator)")
def unit_ceilings(c: Ctx = Depends(ctx)):
    if not c.principal.is_sysadmin:
        raise errors.forbidden("Only a site administrator can read that.")
    with c.pool.tx(readonly=True) as tx:
        return U.ceilings_all(tx, c.settings.units_memory_mb)


@router.put("/unit-ceilings/{app}", summary="Change the ceiling of one of an application's unit kinds (site administrator)")
def set_unit_ceiling(app: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        return U.set_ceiling(tx, c.actor, c.principal, app, body, c.settings.units_memory_mb)


@router.put("/unit-sharing/{app}", summary="Approve one unit serving exactly these teams (site administrator)")
def approve_unit_sharing(app: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        return U.approve_sharing(tx, c.actor, c.principal, app, body)


@router.delete("/unit-sharing/{app}", summary="Withdraw a unit's sharing approval (site administrator)")
def withdraw_unit_sharing(app: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    with c.pool.tx() as tx:
        return U.withdraw_sharing(tx, c.actor, c.principal, app, body)


@router.post("/host/keys", status_code=201, summary="Make a key for LabLynx OAP Host; its text is answered once (site administrator)")
def host_key(request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    _administrator(c)
    name = str((body or {}).get("name") or "").strip() if isinstance(body, dict) else ""
    if not name:
        raise errors.bad("Incorrect value for name: it is empty")
    with c.pool.tx() as tx:
        kid, key = R.make_host_key(tx, c.actor, c.principal, request.app.state.pepper(), name)
    return JSONResponse({"id": kid, "key": key}, status_code=201, headers={"Cache-Control": "no-store"})


@router.post("/application-keys", status_code=201, summary="Make an application's key that may act for a person; its text is answered once (site administrator)")
@lock_open_when(*KEY_REPLACEMENT_UNDER_LOCK)
@read_only_open_when(*KEY_REPLACEMENT_UNDER_READ_ONLY)
def application_key(request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    if getattr(request.state, "key_replacement", False):
        return _replace_application_key(request, c, body)
    _administrator(c)
    with c.pool.tx() as tx:
        kid, key = R.make_acting_key(tx, c.actor, c.principal, request.app.state.pepper(), body)
    return JSONResponse({"id": kid, "key": key}, status_code=201, headers={"Cache-Control": "no-store"})


def _replace_application_key(request, c, body):
    """X-28 while the installation write lock is on: R115 (3)'s key replacement, or the lock's refusal, recorded as a
    refused try, with why. The answer holds the new key's id and never its text: only the Host gets the key (R71 (3))."""
    try:
        with c.pool.tx() as tx:
            kid = R.replace_application_key(tx, c.actor, c.principal, request.app.state.pepper(), body)
    except R.NotAReplacement as why:
        row, ev = writelock.state(c.pool, c.settings)
        if ev["locked"] or not getattr(request.state, "read_only_use", False):
            try:
                writelock.refuse(c.pool, row, ev, "POST /api/v2/oap/application-keys", c.actor)
            except errors.OAPError as e:
                e.description = "While the lock is on, this route only replaces Core's or Entries' key: %s." % why
                raise
        # #103 R44: read_only alone is on, so this is read_only's own answer
        raise errors.forbidden(errors.READ_ONLY_MESSAGE, "While read_only is on, this route only replaces Core's or "
                                                         "Entries' key: %s." % why)
    return JSONResponse({"id": kid}, status_code=201, headers={"Cache-Control": "no-store"})


@router.post("/reports", status_code=201, summary="Report what happened (the Host's key only)")
@lock_open
@read_only_open_when(*REPORTS_UNDER_READ_ONLY)
def report(request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    if not _is_host(c.principal):
        raise errors.forbidden("Only LabLynx OAP Host reports.")
    own = T.own_host_app(T.web_settings(c.settings))
    with c.pool.tx() as tx:
        if getattr(request.state, "reports_under_read_only", False):
            _report_listed_under_read_only(tx, body)
        return JSONResponse(R.report(tx, c.actor, body, own), status_code=201)


def _report_listed_under_read_only(tx, body):
    """#103 R44 (D.4178): while read_only is on, a Host report goes on only when it is about a sealed Core, Entries or
    LabLynx OAP package at a version the Host's checked list of the two sealed records names. Every other report gets
    read_only's own answer, and the Host keeps it until writes reopen (403 is one of its held answers)."""
    app = body.get("app") if isinstance(body, dict) else None
    version = body.get("version") if isinstance(body, dict) else None
    if not isinstance(app, str) or not isinstance(version, str):
        why = "a report names the application and the version it is about"
    elif SRec.listed(tx, app, version) is None:
        why = "%s %s isn't a version the two sealed records list" % (app, version)
    else:
        return
    raise errors.forbidden(errors.READ_ONLY_MESSAGE, "While read_only is on, this route takes only reports about the "
                                                     "sealed packages the two sealed records list: %s." % why)


@router.get("/reported", summary="The last report for each application (site administrator or the Host's key)")
def reported(c: Ctx = Depends(ctx)):
    _reader(c)
    with c.pool.tx(readonly=True) as tx:
        return R.reported(tx)


FILES_ASKED = "package.files_check_asked"


@router.post("/files-check", status_code=201,
             summary="Ask the Host to check every installed version's files against its sealed package now (site administrator)")
def files_check_ask(c: Ctx = Depends(ctx)):
    """The request is an audit entry of its own, so who asked and when is in the audit log; the Host reads the latest one on
    its next pass, and each result comes back as its report."""
    _administrator(c)
    with c.pool.tx() as tx:
        asked = audit.write(tx, c.actor, FILES_ASKED, target="package", new="every installed application",
                            detail={"asked": "check the installed files of every installed version"}, at_once=True)
    return JSONResponse({"asked": asked}, status_code=201)


@router.get("/files-check", summary="The latest request to check the installed files (site administrator or the Host's key)")
def files_check_asked(c: Ctx = Depends(ctx)):
    _reader(c)
    with c.pool.tx(readonly=True) as tx:
        r = tx.one("SELECT id FROM oap.audit_events WHERE category = :c ORDER BY id DESC LIMIT 1", c=FILES_ASKED)
    return JSONResponse({"asked": r["id"] if r else 0}, headers={"Cache-Control": "no-store"})


def _bare_redirect(url):
    return RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


@router.get("/application-tickets/start", summary="Send a signed-in person back to an application's own address with a one-use ticket",
            response_class=Response, responses={302: {"description": "to the application's address, or to sign in"}})
def ticket_start(request: Request, app: str = Query(..., max_length=64), state: str = Query(..., min_length=1, max_length=T.MAX_STATE)):
    """Reached by moving the whole tab here, so the session cookie comes along. The ticket travels in the fragment, which
    no server sees. A ticket is signed and not stored, so a GET here changes no data: a ticket is spent at redeem."""
    if request.headers.get("authorization"):
        raise errors.forbidden("A ticket is for a person signed in, not for a key.")
    if "sec-fetch-mode" in request.headers and not top_level(request):
        raise errors.forbidden("A ticket starts only by moving the whole tab here.")
    try:
        c = ctx(request)
    except errors.OAPError as e:
        if e.status != 401:
            raise
        root = request.app.state.settings.root_path or ""
        if handoff.on_site(request.app.state.settings, request):
            root = handoff.site_prefix(request.app.state.settings)      # on a stack's site the Platform is published at /oap (the front's /oap/ location)
        back = "%s%s/application-tickets/start?%s" % (root, router.prefix, urlencode({"app": app, "state": state}))
        return _bare_redirect("%s/auth/saml/login?next=%s" % (root, quote(back, safe="")))
    host = T.app_address(c.settings, app)
    with c.pool.tx(readonly=True) as tx:
        allowed = host is not None and T.may_ask(tx, app)
        in_team = signup.may_use(tx, c.principal.team_id, app)
    if not allowed:
        raise errors.forbidden("This application cannot ask who is signed in.")
    if not in_team:      # #152 R3: a team with an app list (a Free sign-up team: the apps free_signup_apps names) is offered no other app
        raise errors.forbidden("This application is not switched on for your team.")
    ticket = T.make(request.app.state.pepper(), app, c.principal.user_id, state, request.cookies.get(sessions.cookie_name(c.settings)))
    return _bare_redirect("https://%s%s#%s" % (host, T.app_path(c.settings, app), urlencode({"ticket": ticket, "state": state})))


@router.post("/application-tickets/redeem", summary="An application's own key, or its act-for unit's, presents a ticket and learns who is signed in")
@lock_open
def ticket_redeem(request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    """Any try at a real ticket uses it up, so the spending commits before the refusal is raised: a refusal raised
    inside the transaction would undo it and leave the ticket good."""
    body = body if isinstance(body, dict) else {}
    claims = T.read(request.app.state.pepper(), body.get("ticket"))
    who = None
    if claims is not None:
        with c.pool.tx() as tx:
            if T.spend(tx, claims) and T.fits(claims, c.principal.limit, body.get("state")) and T.in_units_team(tx, c.principal, claims):
                who = T.person(tx, claims)
                if who is not None:
                    opened = T.open_session(tx, c.principal, claims)
                    detail = {"app": claims["app"]}
                    if c.principal.limit["role"] == "unit":
                        detail.update(unit=c.principal.limit["unit"], team=c.principal.team_id)
                    if opened:
                        # The session's team reach, so the application starts in one of them with one
                        # check; never the token in the audit row
                        detail["app_session"], who["app_session"], who["teams"] = opened
                        # D.5721: and the team the person's platform session is in now, when it is in that reach
                        current = T.session_team(tx, claims, who["teams"])
                        if current is not None:
                            who["team"] = current
                    audit.write(tx, c.actor, "application.identity", target="user", new=str(who["userid"]), detail=detail)
    if who is None:
        raise errors.forbidden("That ticket is not good for this application.")
    return JSONResponse(who, headers={"Cache-Control": "no-store"})


@router.get("/addresses", summary="Where each application answers, from the server's web settings (site administrator)")
def addresses(c: Ctx = Depends(ctx)):
    if not c.principal.is_sysadmin:
        raise errors.forbidden("Only a site administrator can read that.")
    web = T.web_settings(c.settings)
    with c.pool.tx(readonly=True) as tx:
        apps = [r["app"] for r in tx.all("SELECT app FROM oap.wanted WHERE app <> :p ORDER BY app", p=M.PLATFORM)]
    own = T.own_host_app(web)
    site = settings_mod.stack_site(c.settings)
    named = sorted(set(apps) | set(web.get("sites") or {}) | ({own} if own else set()) | ({site[0]} if site else set()))
    return [{"app": app, "host": T.app_address(c.settings, app), "own_host": app == own} for app in named]


# ---------------------------------------------------------------------------------------- the later sealed records
# #103 R115 (3), #111 R67 (1) (c): the one approved route for a later 3 stack record or LabLynx OAP release record. A site
# administrator hands it in and a different one approves its exact fingerprint, each in their own signed-in session; the
# Host checks its seal, approval and fingerprint and reports. Open under the write lock and under read_only (R44).
@router.post("/sealed-records", status_code=201, summary="Hand in a later sealed record (a site administrator in their own signed-in session)")
@read_only_open
@lock_open
def sealed_record_hand_in(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return SRec.hand_in(tx, c.actor, c.principal, body)


@router.get("/sealed-records", summary="Every sealed record handed in, with its bytes and state (site administrator or the Host's key)")
def sealed_records(c: Ctx = Depends(ctx)):
    _reader(c)
    with c.pool.tx(readonly=True) as tx:
        return JSONResponse(SRec.read_all(tx), headers={"Cache-Control": "no-store"})


@router.post("/sealed-records/{record_id}/approval", summary="Approve a sealed record's exact fingerprint (a different site administrator, own session)")
@read_only_open
@lock_open
def sealed_record_approve(record_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return SRec.approve(tx, c.actor, c.principal, record_id, body)


@router.post("/sealed-records/{record_id}/check", summary="Report the Host's check of a sealed record's seal, approval and fingerprint (the Host's key only)")
@read_only_open
@lock_open
def sealed_record_check(record_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return SRec.host_check(tx, c.actor, c.principal, record_id, body)


@router.put("/sealed-records/checked-list", summary="Report the checked list of the installation's two sealed records (the Host's key only)")
@read_only_open
@lock_open
def sealed_records_checked_list(c: Ctx = Depends(ctx), body: Any = Body(None)):
    """#111 R4, R67 (1) (c), R73 (4): the Host reports the fingerprints of the two sealed records it has checked and the
    exact list of the active state they give; LabLynx OAP uses only that list (#103 R115 (3))."""
    with c.pool.tx() as tx:
        return SRec.report_list(tx, c.actor, c.principal, body)
