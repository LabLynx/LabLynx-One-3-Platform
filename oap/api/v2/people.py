# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Mirror routes for administering teams, groups, tags and users, the person's own lists, and the
read sides of site lists: API keys, to-do items, favorite tags, notifications, signature keys,
identity providers, the export queue, storage units, compounds and procurement requests."""
from typing import Any

from fastapi import APIRouter, Body, Depends, Request, Response
from fastapi.responses import JSONResponse

from ... import errors
from ...people import admin as A
from ...people import me as M
from ...people import site as S
from ...people import setup_record as SR
from ...records import request_numbers as RN
from ..deps import Ctx, acts_for, ctx, lock_3a
from .. import lockgate

router = APIRouter(prefix="/api/v2", tags=["administration and the person's own lists"])


# ----------------------------------------------------------------------------------- teams
@router.patch("/teams/{team}", summary="Change a team's settings (admin) or name and visibility (sysadmin)")
def patch_team(team: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return A.patch_team(tx, c.principal, c.actor, team, body or {})


@router.delete("/teams/{team}", status_code=204, summary="Delete an empty team (sysadmin)")
def delete_team(team: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        A.delete_team(tx, c.principal, c.actor, team)
    return Response(status_code=204)


@router.get("/teams/{team}/teamgroups", summary="The team's groups and their members")
@acts_for
def list_groups(team: str, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return c.counted(A.list_groups(tx, c.principal, team))


@router.post("/teams/{team}/teamgroups", status_code=201, summary="Create a group (team admin)")
def create_group(team: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    body = body or {}
    with c.pool.tx() as tx:
        gid = RN.create_once(c, tx, "POST /api/v2/teams/{team}/teamgroups %s" % team, c.principal.team_id, body,
                             lambda: A.create_group(tx, c.principal, c.actor, team, body),
                             lambda i: _group_exists(tx, c, team, i))
    return Response(status_code=201, headers={"Location": c.location("teams/%s/teamgroups/%d" % (team, gid))})


def _group_exists(tx, c, team, group_id):
    groups = A.list_groups(tx, c.principal, team)              # 2.x's shape: {id: group}, or [] when there is none
    if str(group_id) not in (groups or {}):
        raise errors.not_found()


@router.patch("/teams/{team}/teamgroups/{group_id}", summary="Rename a group or add/remove a member")
def patch_group(team: str, group_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return A.patch_group(tx, c.principal, c.actor, team, group_id, body or {})


@router.delete("/teams/{team}/teamgroups/{group_id}", status_code=204, summary="Delete a group")
def delete_group(team: str, group_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        A.delete_group(tx, c.principal, c.actor, team, group_id)
    return Response(status_code=204)


@router.patch("/teams/{team}/tags/{tag_id}", summary="Rename a team tag (team admin)")
def patch_team_tag(team: str, tag_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return A.patch_team_tag(tx, c.principal, c.actor, team, tag_id, body or {})


@router.delete("/teams/{team}/tags/{tag_id}", status_code=204, summary="Delete a team tag (team admin)")
def delete_team_tag(team: str, tag_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        A.delete_team_tag(tx, c.principal, c.actor, team, tag_id)
    return Response(status_code=204)


@router.get("/teams/{team}/procurement_requests", summary="The team's procurement requests")
def procurement(team: str, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return S.list_procurement(tx, c.principal, team)


@router.patch("/teams/{team}/procurement_requests/{req_id}", summary="Change a procurement request's state (team admin)")
def patch_procurement(team: str, req_id: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return S.patch_procurement(tx, c.principal, c.actor, team, req_id, body if isinstance(body, dict) else {})


@router.delete("/teams/{team}/procurement_requests/{req_id}", status_code=204,
               summary="Cancel a procurement request (team admin)")
def cancel_procurement(team: str, req_id: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        S.cancel_procurement(tx, c.principal, c.actor, team, req_id)
    return Response(status_code=204)


# ----------------------------------------------------------------------------------- users
@router.get("/users/me/notifications", summary="My notifications")
def notifications(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return M.list_notifications(tx, c.principal)


@router.patch("/users/me/notifications", summary="Acknowledge all my notifications")
def ack_all(c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        return M.ack_all_notifications(tx, c.principal, c.actor)


@router.patch("/users/me/notifications/{notif_id}", summary="Acknowledge one notification")
def ack_one(notif_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return M.ack_notification(tx, c.principal, c.actor, notif_id, body or {})


@router.get("/users/me/sig_keys", summary="My signature keys")
def sig_keys(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return M.list_sig_keys(tx, c.principal)


@router.post("/users/me/sig_keys", summary="Create (or replace) my signature key")
def create_sig_key(c: Ctx = Depends(ctx), body: Any = Body(None)):
    from ...signing import service as SG
    with c.pool.tx() as tx:
        SG.create_key(tx, c.principal, c.actor, body or {})
    return Response(status_code=201)          # what 2.x answers (parity me.sigkeys-create, 2026-10-28)


@router.patch("/users/{user}", summary="Change a user, or a membership action")
@lock_3a(lockgate.usr04)
def patch_user(user: str, request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        if isinstance(body, dict) and "email" in body:
            # The email address is what selects an account at sign-in when binding is off, so changing it from a
            # browser needs a recent sign-in, as making an API key does.
            _recent_sign_in(tx, request, c.principal, "change an email address")
        return A.patch_user(tx, c.principal, c.actor, user, body or {})


@router.delete("/users/{user}", status_code=204, summary="Delete a user (sysadmin)")
def delete_user(user: str, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        A.delete_user(tx, c.principal, c.actor, user)
    return Response(status_code=204)


# ----------------------------------------------------------------------------------- my lists
@router.get("/apikeys", summary="My API keys (the hash is always null)")
def list_keys(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return M.list_keys(tx, c.principal)


RECENT_SIGN_IN_MINUTES = 15


def _recent_sign_in(tx, request, p, what="make an API key"):
    """A key made from a browser needs a sign-in in the last RECENT_SIGN_IN_MINUTES. A key keeps
    working after the session that made it ends, so a session somebody else got hold of (through a script on a page,
    say) could otherwise be turned into a credential that outlives every sign-out. A key presenting a key is not
    asked: it is already a key."""
    if getattr(p, "via", None) != "session":
        return
    from ...auth import sessions
    cookie = request.cookies.get(sessions.cookie_name(request.app.state.settings))
    row = sessions.row(tx, cookie) if cookie else None
    fresh = row is not None and tx.val("SELECT CAST(:c AS timestamptz) > now() - make_interval(mins => :m)",
                                       c=row["created_at"], m=RECENT_SIGN_IN_MINUTES)
    if not fresh:
        if what == "make an API key":
            raise errors.forbidden("Sign in again to make an API key: a key needs a sign-in in the last %d minutes."
                                   % RECENT_SIGN_IN_MINUTES, "Sign out, sign in, and make the key straight away.")
        raise errors.forbidden("Sign in again to %s: it needs a sign-in in the last %d minutes."
                               % (what, RECENT_SIGN_IN_MINUTES), "Sign out, sign in, and make the change straight away.")


@router.post("/apikeys", status_code=201, summary="Make an API key; its text is answered once")
def create_key(request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        _recent_sign_in(tx, request, c.principal)
        kid, key = M.create_key(tx, c.principal, c.actor, request.app.state.pepper(), body or {})
    return JSONResponse({"id": kid, "key": key}, status_code=201,
                        headers={"Location": c.location("apikeys/%d" % kid), "Cache-Control": "no-store"})


@router.delete("/apikeys/{key_id}", status_code=204, summary="Revoke an API key")
@lock_3a(lockgate.key03)
def delete_key(key_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        M.delete_key(tx, c.principal, c.actor, key_id)
    return Response(status_code=204)


@router.get("/todolist", summary="My to-do list")
def list_todo(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return M.list_todo(tx, c.principal)


@router.post("/todolist", status_code=201, summary="Add a to-do item")
def create_todo(c: Ctx = Depends(ctx), body: Any = Body(None)):
    body = body or {}
    with c.pool.tx() as tx:
        tid = RN.create_once(c, tx, "POST /api/v2/todolist", c.principal.team_id, body,
                             lambda: M.create_todo(tx, c.principal, c.actor, body),
                             lambda i: _todo_exists(tx, c, i))
    return Response(status_code=201, headers={"Location": c.location("todolist/%d" % tid)})


def _todo_exists(tx, c, todo_id):
    if not any(int(t["id"]) == todo_id for t in M.list_todo(tx, c.principal)):
        raise errors.not_found()


@router.patch("/todolist/{todo_id}", summary="Change or reorder a to-do item")
def patch_todo(todo_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return M.patch_todo(tx, c.principal, c.actor, todo_id, body or {})


@router.delete("/todolist/{todo_id}", status_code=204, summary="Remove a to-do item")
def delete_todo(todo_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        M.delete_todo(tx, c.principal, c.actor, todo_id)
    return Response(status_code=204)


@router.get("/favtags", summary="My favorite tags")
def list_favtags(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return M.list_favtags(tx, c.principal)


@router.post("/favtags", status_code=201, summary="Add a favorite tag")
def add_favtag(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        tid = M.add_favtag(tx, c.principal, c.actor, body or {})
    return Response(status_code=201, headers={"Location": c.location("favtags/%d" % tid)})


@router.delete("/favtags/{tag_id}", status_code=204, summary="Remove a favorite tag")
def delete_favtag(tag_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        M.delete_favtag(tx, c.principal, c.actor, tag_id)
    return Response(status_code=204)


# ---------------------------------------------------------------------------- site read sides
@router.get("/idps", summary="Identity providers (sysadmin)")
def list_idps(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return S.list_idps(tx, c.principal, SR.load(c.settings))


@router.get("/idps/{idp_id}", summary="One identity provider (sysadmin)")
def get_idp(idp_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return S.get_idp(tx, c.principal, idp_id, SR.load(c.settings))


@router.get("/idps_sources", summary="Identity provider metadata sources (sysadmin)")
def list_idp_sources(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return S.list_idp_sources(tx, c.principal)


@router.get("/exports", summary="The export queue (own; sysadmin all)")
def list_exports(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return S.list_exports(tx, c.principal)


@router.get("/storage_units", summary="Storage units with their full paths")
def storage_units(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return S.list_storage_units(tx, c.principal, request.query_params.get("hierarchy"))


@router.get("/storage_units/{unit_id}", summary="One storage unit, with its full path")
def storage_unit(unit_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return S.get_storage_unit(tx, c.principal, unit_id)


@router.get("/compounds", summary="Compounds of my teams")
def list_compounds(request: Request, c: Ctx = Depends(ctx)):
    q = request.query_params
    with c.pool.tx(readonly=True) as tx:
        return S.list_compounds(tx, c.principal, q.get("q"), q.get("limit"), q.get("offset"))


@router.get("/compounds/{compound_id}", summary="One compound")
def get_compound(compound_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return S.get_compound(tx, c.principal, compound_id)
