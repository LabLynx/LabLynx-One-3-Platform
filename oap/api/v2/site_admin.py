# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Site and team administration not yet served elsewhere: site configuration, the usage report,
storage-unit and compound writes, batch actions, identity-provider writes, team counts, the purge of a
team's records, archiving or restoring a whole team, and the site assets."""
from typing import Any

from fastapi import APIRouter, Body, Depends, Query, Request, Response
from fastapi.responses import PlainTextResponse, StreamingResponse

from ... import errors
from ...audit import writer as audit
from ...files import store as store_mod
from ...people import config as CFG
from ...people import siteops as OPS
from ...records import batch as B
from ...records import team_archive as TA
from .. import old_names
from ...people import site as SITE
from ...people import setup_record as SR
from ...records import request_numbers as RN
from ... import storage_facts as SF
from ..deps import Ctx, ctx, lock_3a, query_dict
from .. import lockgate

router = APIRouter(tags=["site_admin"])


def _store(c: Ctx):
    return store_mod.for_settings(c.settings)


# ---------------------------------------------------------------------------- site configuration
@router.get("/api/v2/config", summary="Site configuration (secret values are never answered)")
def read_config(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return CFG.read_config(tx, c.principal, c.settings)


@router.patch("/api/v2/config", summary="Change site configuration")
@lock_3a(lockgate.cfg02)
def patch_config(c: Ctx = Depends(ctx), body: Any = Body(None)):
    try:
        with c.pool.tx() as tx:
            return CFG.patch_config(tx, c.principal, c.actor, c.settings, body)
    except CFG.RequiredProtection as e:       # R98: refused, and the refusal is audited in a transaction of its own
        with c.pool.tx() as tx:
            audit.write(tx, c.actor, "config.refused", target=",".join(e.names), detail={"why": "required protection"})
        raise



# ------------------------------------------------------------------------------------ storage facts
@router.get("/api/v2/oap/storage-facts", summary="What the Platform stores, as facts (#103 R85; no value is answered)")
def storage_facts(c: Ctx = Depends(ctx), experiment: int = Query(None)):
    if not SF.may_ask(c.principal):
        raise errors.forbidden("Only a site administrator's own session or site-scope key may read the storage facts.")
    with c.pool.tx(readonly=True) as tx:
        out = SF.facts(tx, getattr(c.settings, "host_key", "") or "")
        if experiment is not None:
            got = SF.record_uuid(tx, experiment)
            if got is None:
                raise errors.not_found("There is no experiment %d." % experiment)
            out["record_uuid"] = got
    return out

# ---------------------------------------------------------------------------------- usage report
@router.get("/api/v2/reports", summary="Usage report")
def reports(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        out = OPS.report(tx, c.principal, query_dict(request))
    if isinstance(out, str):
        return PlainTextResponse("﻿" + out, media_type="text/csv; charset=UTF-8",
                                 headers={"Content-Disposition": 'attachment; filename="report.csv"',
                                          "X-Content-Type-Options": "nosniff"})
    return out


# --------------------------------------------------------------------------------- storage units
@router.post("/api/v2/storage_units", status_code=201, summary="Add a location")
def create_unit(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        uid = RN.create_once(c, tx, "POST /api/v2/storage_units", c.principal.team_id, body,
                             lambda: OPS.create_unit(tx, c.principal, c.actor, body),
                             lambda i: SITE.get_storage_unit(tx, c.principal, i))
    return Response(status_code=201, headers={"Location": c.location("storage_units/%d" % uid)})


@router.patch("/api/v2/storage_units/{unit_id}", summary="Rename or move a location")
def patch_unit(unit_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return OPS.patch_unit(tx, c.principal, c.actor, unit_id, body)


@router.delete("/api/v2/storage_units/{unit_id}", status_code=204, summary="Delete an empty location")
def delete_unit(unit_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        OPS.delete_unit(tx, c.principal, c.actor, unit_id)
    return Response(status_code=204)


# ------------------------------------------------------------------------------------- compounds
@router.post("/api/v2/compounds", status_code=201, summary="Add a compound")
def create_compound(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        cid = RN.create_once(c, tx, "POST /api/v2/compounds", c.principal.team_id, body,
                             lambda: OPS.create_compound(tx, c.principal, c.actor, body),
                             lambda i: SITE.get_compound(tx, c.principal, i))
    return Response(status_code=201, headers={"Location": c.location("compounds/%d" % cid)})


@router.patch("/api/v2/compounds/{compound_id}", summary="Change a compound")
def patch_compound(compound_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return OPS.patch_compound(tx, c.principal, c.actor, compound_id, body)


@router.delete("/api/v2/compounds/{compound_id}", status_code=204, summary="Delete a compound (state 3)")
def delete_compound(compound_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        OPS.delete_compound(tx, c.principal, c.actor, compound_id)
    return Response(status_code=204)


# ----------------------------------------------------------------------------------------- batch
@router.post("/api/v2/batch", status_code=201, summary="Apply one action to many records")
def batch(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        n = B.run(tx, c.principal, c.actor, body)
    return Response(status_code=201, headers={"Location": c.location("batch/%d" % n)})


# ------------------------------------------------------------------------------- identity providers
@router.post("/api/v2/idps", status_code=201, summary="Add an identity provider")
@lock_3a(lockgate.idp)
def create_idp(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        iid = CFG.create_idp(tx, c.principal, c.actor, body, record=SR.load(c.settings))
    return Response(status_code=201, headers={"Location": c.location("idps/%d" % iid)})


@router.patch("/api/v2/idps/{idp_id}", summary="Change an identity provider")
@lock_3a(lockgate.idp)
def patch_idp(idp_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return CFG.patch_idp(tx, c.principal, c.actor, idp_id, body, record=SR.load(c.settings))


@router.delete("/api/v2/idps/{idp_id}", status_code=204, summary="Remove an identity provider")
@lock_3a(lockgate.idp)
def delete_idp(idp_id: int, first_sign_in_to: int = Query(None), c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        CFG.delete_idp(tx, c.principal, c.actor, idp_id, first_to=first_sign_in_to)
    return Response(status_code=204)


@router.post("/api/v2/idps_sources", status_code=201, summary="Add a metadata source")
@lock_3a(lockgate.idp)
def create_idp_source(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        sid = CFG.create_idp_source(tx, c.principal, c.actor, body)
    return Response(status_code=201, headers={"Location": c.location("idps_sources/%d" % sid)})


@router.patch("/api/v2/idps_sources/{source_id}", summary="Change a source, or refresh its metadata")
@lock_3a(lockgate.idp)
def patch_idp_source(source_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    if isinstance(body, dict) and body.get("action") == "refresh":
        from ...people import idp_refresh
        CFG.may_refresh(c.principal)
        src, _counts = idp_refresh.refresh(c.pool, c.actor, source_id, checked_only=SR.load(c.settings) is not None)
        return src
    with c.pool.tx() as tx:
        return CFG.patch_idp_source(tx, c.principal, c.actor, source_id, body)


@router.delete("/api/v2/idps_sources/{source_id}", status_code=204, summary="Remove a source")
@lock_3a(lockgate.idp)
def delete_idp_source(source_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        CFG.delete_idp_source(tx, c.principal, c.actor, source_id)
    return Response(status_code=204)


# ---------------------------------------------------------- team counts, purge, archive and restore
@router.get("/api/v2/oap/teams/{team_id}/stats", summary="Counts for one team")
def team_stats(team_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return old_names.stats_answer(c.request.app, B.team_stats(tx, c.principal, team_id))


@router.post("/api/v2/oap/teams/{team_id}/purge", summary="Permanently remove a team's records (demo reset)")
def purge(team_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    orphans = []
    with c.pool.tx() as tx:
        if isinstance(body, dict) and "kinds" in body:
            body = dict(body, kinds=old_names.kinds_list(c.request.app, body["kinds"]))
        out = B.purge(tx, c.principal, c.actor, team_id, body, CFG.flag(tx, "allow_purge"), orphans)
    if orphans:      # the purge has committed: the files nothing names any more go too (H-15); a failure leaves them to the sweep
        store = _store(c)
        for sha in orphans:
            try:
                store.delete(sha)
            except Exception:
                pass
    return out


@router.post("/api/v2/oap/teams/{team_id}/archive", summary="Archive or restore a whole team (sysadmin)")
def team_archive(team_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return TA.run(tx, c.principal, c.actor, team_id, body)


# -------------------------------------------------------------------------------- site assets
@router.get("/api/v2/oap/site/assets/{name}", summary="Read a site asset (public)")
def read_asset(name: str, request: Request):
    store = store_mod.for_settings(request.app.state.settings)
    with request.app.state.pool.tx(readonly=True) as tx:
        mime, fh = OPS.read_asset(tx, store, name)
    # an SVG opened as a page of its own runs nothing: no script, no request, a sandboxed origin (security code review
    # of the 0.3.0 test copy, F-007). As an <img> the picture draws as before.
    return StreamingResponse(store_mod.iter_file(fh), media_type=mime,
                             headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=300",
                                      "Content-Security-Policy": ASSET_CSP})


ASSET_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox"


@router.put("/api/v2/oap/site/assets/{name}", summary="Replace a site asset (sysadmin)")
async def put_asset(name: str, request: Request, c: Ctx = Depends(ctx)):
    OPS.asset_name(name)
    form = await request.form(max_files=1, max_fields=5)
    f = form.get("file")
    if f is None or not hasattr(f, "read"):
        raise errors.bad("Send the image as multipart field 'file'")
    data = await f.read(OPS.ASSET_MAX + 1)
    store = _store(c)

    def _put():
        with c.pool.tx() as tx:
            return OPS.put_asset(tx, c.principal, c.actor, store, name, data, f.content_type)
    from starlette.concurrency import run_in_threadpool
    return await run_in_threadpool(_put)
