# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Additions under /api/v2/oap/, a path eLabFTW does not use, so they can never collide with the
Compatibility API: reorder statuses or categories, read the audit log, verify the audit chain, the
session (read with its CSRF token, switch team, sign out), the structured read-only query, paged
change history, history notes, read many records, and the write policy.

A record kind on these routes is the platform's own name (entries, items, entries_templates,
items_types; records/kinds.py OWN_NAMES; Charter 7.1, 7.2), never the stored code; the statuses and
categories are entries_status, items_status, entries_categories and items_categories."""
from typing import Any

from fastapi import APIRouter, Body, Depends, Request, Response
from fastapi.responses import JSONResponse

from ... import errors, timefmt
from ...audit import read as audit_read
from ...audit import writer as audit
from ...auth import principal as principal_mod
from ...auth import saml, sessions
from .. import old_names, sso
from ...people import me as me_svc
from ...people import service as people_svc
from ...people import site as site_svc
from ...perms import engine
from ...records import kinds as K
from ...records import changes as CH
from ...records import lookups as L
from ...records import service as S
from ...records import subs
from .. import convertors  # noqa: F401
from ..deps import Ctx, acts_for, ctx, for_jobs, query_dict, reads_only

router = APIRouter(prefix="/api/v2/oap", tags=["additions"])


@router.post("/query", summary="Structured read-only query for reports and dashboards")
@reads_only
@acts_for
@for_jobs
def structured_query(c: Ctx = Depends(ctx), body: Any = Body(None)):
    from ...query import structured
    answer = structured.run(c.pool, c.settings, c.principal, old_names.query_body(c.request.app, body))
    return c.counted(answer, len(answer["rows"]))


@router.put("/teams/{team}/{lookup:ownlookup}/order", summary="Reorder statuses or categories in one call")
def reorder(team: str, lookup: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return L.reorder(tx, c.principal, c.actor, team, K.OWN_LOOKUPS[lookup], body or {})


HISTORY_PAGE = 100                  # a history page when no limit is given
HISTORY_MOST = 1000                 # the most one history page answers; the cursor reads the rest


@router.get("/{kind:ownkind}/{rec_id}/changelog", summary="Paged change history with row ids and previous values")
@acts_for
def changelog(kind: str, rec_id: int, request: Request, c: Ctx = Depends(ctx)):
    q = request.query_params
    try:
        limit = int(q.get("limit") or 0) or HISTORY_PAGE    # 0 asks for no limit, as on a record list
        cursor = int(q["cursor"]) if q.get("cursor") else None
    except ValueError:
        raise errors.bad("limit and cursor are numbers")
    if limit < 0 or limit > HISTORY_MOST:   # a page out of range never quietly reads as a shorter or a cut one
        raise errors.bad("limit must be between 0 and %d" % HISTORY_MOST)
    with c.pool.tx(readonly=True) as tx:
        row = S.fetch(tx, c.principal, K.own(kind), rec_id, full=False)
        engine.readable_or_raise(c.principal, row, errors)
        entries = [e for e in S.changelog(tx, row["rid"]) if cursor is None or e["id"] < cursor]
        page = entries[:limit]
        return {"entries": page, "next": str(page[-1]["id"]) if len(entries) > limit else None}


@router.post("/{kind:ownkind}/batch-read", summary="Read many records by id in one call")
@reads_only
@acts_for
def batch_read(kind: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    body = body or {}
    ids = body.get("ids")
    if not isinstance(ids, list) or len(ids) > 1000:
        raise errors.bad("ids: a list of at most 1000 record ids")
    fields = body.get("fields")
    out = {"records": [], "missing": [], "refused": []}
    with c.pool.tx(readonly=True) as tx:
        k = K.own(kind)
        for rid in ids:
            try:
                rid = int(rid)
            except (TypeError, ValueError):
                raise errors.bad("ids must be numbers")
            row = S.fetch(tx, c.principal, k, rid)
            if row is None or engine.out_of_reach(c.principal, row):
                out["missing"].append(rid)
            elif not engine.check(c.principal, row, engine.READ):
                out["refused"].append(rid)
            else:
                rec = S.full_shape(tx, c.principal, k, row, c.base_url, with_changelog=False)
                out["records"].append({f: rec.get(f) for f in fields} if isinstance(fields, list) else rec)
    return c.counted(out, len(out["records"]))


@router.get("/{kind:ownkind}/extra-fields", summary="One answer for the extra fields of an area")
@acts_for
def area_extra_fields(kind: str, request: Request, c: Ctx = Depends(ctx)):
    team = request.query_params.get("team")
    try:
        team = int(team) if team not in (None, "") else None
    except ValueError:
        raise errors.bad("Incorrect value for team")
    if team is not None and abs(team) > principal_mod.MOST_ID:
        raise errors.bad("Incorrect value for team")
    body, fields = request.app.state.extra_fields.read_counted(c.pool, c.principal, K.own(kind), team)
    return c.counted(Response(body, media_type="application/json"), fields)


@router.get("/write-policy", summary="Whether the site is read-only and who may write")
def write_policy(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return site_svc.write_policy(tx, c.principal)


@router.patch("/write-policy", summary="Turn read-only on or off (sysadmin)")
def set_write_policy(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        site_svc.set_write_policy(tx, c.principal, c.actor, body or {})
        return site_svc.write_policy(tx, c.principal)


# ------------------------------------------------------------------------------------- audit
@router.get("/audit", summary="Read the audit log (newest first, cursor paged)")
def audit_log(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return audit_read.list_events(tx, c.principal, _old_kinds(request))


@router.get("/audit/verify", summary="Verify the audit chain (sysadmin)")
def audit_verify(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return audit_read.verify(tx, c.principal, query_dict(request))


# ---------------------------------------------------------------- for a site administrator
@router.get("/apikeys", summary="Every live API key on the installation (sysadmin; the hash is always null)")
def all_keys(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return me_svc.list_all_keys(tx, c.principal)


@router.get("/health", summary="Whether the installation is healthy (sysadmin): 200 whatever the answer")
def health(request: Request, c: Ctx = Depends(ctx)):
    if not c.principal.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can do that.")
    ok, checks = request.app.state.readiness()
    return {"ok": ok, "checks": checks}


@router.get("/teams", summary="Every team, with whether it is archived and how many people it has (sysadmin)")
def all_teams(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return people_svc.site_teams(tx, c.principal)


# ----------------------------------------------------------------------------------- session
def _session_answer(tx, request, p, cookie):
    s = sessions.row(tx, cookie) if cookie and p.via == "session" else None
    ro = site_svc.read_only_on(tx)
    teams = tx.all("SELECT t.id, t.name, m.is_admin FROM oap.memberships m JOIN oap.teams t ON t.id = m.team_id "
                   "WHERE m.user_id = :u AND NOT m.is_archived ORDER BY t.id", u=p.user_id)
    return {"userid": p.user_id, "team": p.team_id, "fullname": p.fullname, "is_sysadmin": 1 if p.is_sysadmin else 0,
            "teams": [{"id": t["id"], "name": t["name"], "is_admin": 1 if t["is_admin"] else 0} for t in teams],
            "via": p.via, "expires_at": timefmt.out(s["expires_at"]) if s else None,
            "csrf_token": sessions.csrf_token_for(request.app.state.pepper(), cookie) if s else None,
            "read_only": 1 if ro else 0, "can_write": 1 if (p.can_write and (not ro or p.write_exempt)) else 0}


@router.get("/session", summary="The current session, with its CSRF token")
def session_read(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return _session_answer(tx, request, c.principal, request.cookies.get(sessions.cookie_name(c.settings)))


@router.patch("/session", summary="Switch the session's current team")
def session_switch(request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    p = c.principal
    if p.via != "session":
        raise errors.bad("An API key is bound to its team; switching team needs a session.")
    try:
        team = int((body or {}).get("team"))
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for team")
    if team not in p.member_teams:
        raise errors.forbidden("You are not a member of that team.")
    cookie = request.cookies.get(sessions.cookie_name(c.settings))
    with c.pool.tx() as tx:
        if team != p.team_id:
            sessions.switch_team(tx, cookie, team)
            audit.write(tx, c.actor, "auth.switch_team", team_id=team, target="team", old=p.team_id, new=team)
        from ...auth import principal as _pr
        p2 = _pr.load(tx, p.user_id, team, via="session")
        return _session_answer(tx, request, p2, cookie)


@router.delete("/session", summary="Sign out: end the session and clear the cookie")
def session_end(request: Request, c: Ctx = Depends(ctx)):
    p = c.principal
    if p.via != "session":
        raise errors.bad("This request carries an API key, not a session.")
    cookie = request.cookies.get(sessions.cookie_name(c.settings))
    slo = request.query_params.get("slo") in ("1", "true")
    # next: where the provider's LogoutResponse returns the browser, a path on this site only (the
    # rule sign-in uses for next). Checked before anything ends, so a refused value signs nobody out.
    try:
        dest = saml.safe_next(request.query_params.get("next") or "", request.app.state.settings.base_url)
    except saml.SamlError as e:
        raise errors.OAPError(e.status, e.message)
    with c.pool.tx() as tx:
        # slo=1 also asks the identity provider to end its session: the screen sends the browser to
        # logout_url, and the provider returns it to /auth/saml/sls, which sends it on to next.
        url = sso.logout_url(request, tx, cookie, relay_state=dest) if slo else None
        sessions.revoke(tx, cookie)
        audit.write(tx, c.actor, "auth.signout", team_id=p.team_id, target="session")
    resp = JSONResponse({"logout_url": url})
    resp.delete_cookie(sessions.cookie_name(c.settings), path=sessions.cookie_path(request.app.state.settings), secure=True, httponly=True, samesite="lax")
    return resp


# ------------------------------------------------------------------------------ history notes
@router.post("/{kind:ownkind}/{rec_id}/notes", status_code=201, summary="Add a note to a record's history")
def history_note(kind: str, rec_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    body = body or {}
    target = str(body.get("target") or "").strip()
    text = str(body.get("text") or "").strip()
    if not text:
        raise errors.bad("Incorrect value for text: it is empty")
    if len(text) > 10000 or len(target) > 200:
        raise errors.bad("Incorrect value for text: at most 10000 characters (target 200)")
    k = K.own(kind)
    with c.pool.tx() as tx:
        row = subs._record(tx, c.principal, k, rec_id)
        eid = audit.write(tx, c.actor, "record.note", kind_id=k.id, record_id=row["id"], rid=row["rid"],
                          team_id=row["team_id"], target=target or "note", new=text)
    return Response(status_code=201, headers={
        "Location": c.location("oap/%s/%d/changelog?cursor=%d" % (kind, rec_id, eid + 1))})


@router.get("/changes", summary="Change feed: records changed since a cursor")
def change_feed(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return CH.feed(tx, c.principal, _old_kinds(request))


def _old_kinds(request):
    """The query parameters, with an old kind value in kind or kinds mapped while the window of api/old_names.py is open."""
    q = query_dict(request)
    for key in ("kind", "kinds"):
        if q.get(key):
            q[key] = ",".join(old_names.kind_value(request.app, x.strip()) for x in str(q[key]).split(","))
    return q
