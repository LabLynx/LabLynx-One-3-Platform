# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Records of every kind and their sub-resources: tags, comments, steps, links, revisions and the
upload list.

Routers are thin: parse, call one service function in one transaction, shape the
answer. {kind:kind} is experiments | items | experiments_templates | items_types.
"""
import re
from typing import Any, Literal

from fastapi import APIRouter, Body, Depends, Request, Response
from fastapi.responses import JSONResponse

from ... import errors
from ...records import kinds as K
from ...records import service as S
from ...exports import render
from ...records import request_numbers as RN
from ...records import subs
from . import files
from .. import convertors  # noqa: F401  (registers {kind}, {links}, {lookup})
from ..deps import Ctx, acts_for, ctx, for_jobs, query_dict

router = APIRouter(prefix="/api/v2", tags=["records"])
KindName = Literal["experiments", "items", "experiments_templates", "items_types"]
LinkName = Literal["experiments_links", "items_links"]


def _created(c: Ctx, path):
    return Response(status_code=201, headers={"Location": c.location(path)})


def _prefs(c: Ctx, tx):
    return tx.val("SELECT prefs FROM oap.users WHERE id = :u", u=c.principal.user_id) or {}


# --------------------------------------------------------------------------------------- records
@router.get("/{kind:kind}", summary="List records the caller can read")
@acts_for
def list_records(kind: KindName, request: Request, c: Ctx = Depends(ctx)):
    q = query_dict(request)
    fmt = q.pop("format", None)
    with c.pool.tx(readonly=True) as tx:
        q["_prefs"] = _prefs(c, tx)
        if not fmt:      # each row arrives as its JSON text, written by the database, and is sent on as it is
            saved, links_cache = [], {}
            rows = S.list_records(tx, c.principal, K.get(kind), q, as_text=True, saved_metas=saved, links_cache=links_cache)
            c.request.state.read_count = len(rows)
            c.disclosed((K.get(kind), _row_id(r)) for r in rows)        # #103 R107 (2): every record in the list
            # a list that shows each record's fields (full=1, or a search) shows values copied from linked records too (R117),
            # and its entry names those records as a view's does
            c.request.state.shows_linked = bool(q.get("q") or q.get("extended") or str(q.get("full") or "") in ("1", "true"))
            if c.request.state.shows_linked and rows and isinstance(rows[0], dict) and len(saved) == len(rows):
                # worked out here from the rows already read, so the entry does not read every record again (D.5696)
                from ...records import private_links
                c.request.state.shown_linked = private_links.shown_from(tx, c.principal, saved, links_cache)
            if rows and isinstance(rows[0], str):
                return Response(("[" + ",".join(rows) + "]").encode("utf-8"), media_type="application/json")
            return JSONResponse(rows)
        # a list exports synchronously up to 500 records; above that, 413 and /exports.
        render.check_format(fmt)
        q["limit"] = str(render.SYNC_LIMIT + 1)
        q.setdefault("offset", "0")
        ids = [r["id"] for r in S.list_records(tx, c.principal, K.get(kind), q)]
        if len(ids) > render.SYNC_LIMIT:
            raise errors.OAPError(413, "Too many records to export at once.",
                                  "Up to %d; queue a larger export with POST /api/v2/exports." % render.SYNC_LIMIT)
        c.request.state.read_count = len(ids)
        c.disclosed((K.get(kind), i) for i in ids)
        return files.export_response(c, tx, K.get(kind), ids, fmt)


_ROW_ID = re.compile(r'\{\s*"id"\s*:\s*(-?[0-9]+)')


def _row_id(row):
    """A list row's record number: from the start of its JSON text, written by the database with id first, or the dict."""
    if isinstance(row, dict):
        return row["id"]
    return int(_ROW_ID.match(row).group(1))


@router.post("/{kind:kind}", status_code=201, summary="Create a record")
@acts_for
def create_record(kind: KindName, c: Ctx = Depends(ctx), body: Any = Body(None)):
    body = body if body is not None else {}
    with c.pool.tx() as tx:
        result, _again = RN.run(tx, c.principal, c.settings, c.request.headers.get(RN.HEADER), "POST /api/v2/{kind} " + kind,
                                _team_of(c, body), body,
                                lambda: {"status": 201, "kind": kind,
                                         "id": S.create(tx, c.principal, c.actor, K.get(kind), body)},
                                lambda r: _still_opens(tx, c, r))
    return _created(c, "%s/%d" % (kind, result["id"]))


def _team_of(c, body):
    t = body.get("team") if isinstance(body, dict) else None
    try:
        return int(t) if t not in (None, "") else c.principal.team_id
    except (TypeError, ValueError):
        return c.principal.team_id


def _still_opens(tx, c, result):
    """Whether the person can still open what a request number's first request made (#103 R37)."""
    from ...perms import engine
    row = S.fetch(tx, c.principal, K.get(result["kind"]), int(result["id"]), full=False, for_update=False)
    if row is None or row["state"] == 3 or engine.out_of_reach(c.principal, row) or not engine.check(c.principal, row, engine.READ):
        return False
    sub = result.get("sub")
    if sub == "steps":
        return bool(tx.val("SELECT 1 FROM oap.steps WHERE id = :i AND rid = :r AND deleted_at IS NULL",
                           i=int(result["sub_id"]), r=row["rid"]))
    if sub == "comments":
        return bool(tx.val("SELECT 1 FROM oap.comments WHERE id = :i AND rid = :r AND deleted_at IS NULL",
                           i=int(result["sub_id"]), r=row["rid"]))
    return sub is None


@router.get("/{kind:kind}/{rec_id}", summary="Read one record")
@acts_for
def read_record(kind: KindName, rec_id: int, request: Request, c: Ctx = Depends(ctx)):
    fmt = request.query_params.get("format")
    with c.pool.tx(readonly=True) as tx:
        if fmt:
            return files.export_response(c, tx, K.get(kind), [rec_id], fmt, single=True,
                                         changelog=request.query_params.get("changelog") != "0")
        return S.read(tx, c.principal, K.get(kind), rec_id, c.base_url,
                      with_changelog=request.query_params.get("changelog") != "0")


@router.patch("/{kind:kind}/{rec_id}", summary="Change fields, or perform an action (atomic)")
@acts_for
@for_jobs
def patch_record(kind: KindName, rec_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    # S.patch refuses an acting request's and a job's
    action = body.get("action") if isinstance(body, dict) and not c.principal.acting and not c.principal.job else None
    if action == "sign":
        from ...signing import service as SG
        with c.pool.tx() as tx:
            return _shown(c, tx, K.get(kind), rec_id, SG.sign(tx, c.settings, c.principal, c.actor, K.get(kind), rec_id, body, c.base_url))
    if action == "timestamp":
        from ...signing import service as SG
        done = SG.timestamp(c.pool, c.settings, c.principal, c.actor, K.get(kind), rec_id, c.base_url)
        with c.pool.tx() as tx:      # the authority has answered and that stands; only the record's being shown waits on its entry
            return _shown(c, tx, K.get(kind), rec_id, done)
    with c.pool.tx() as tx:
        return _shown(c, tx, K.get(kind), rec_id,
                      S.patch(tx, c.principal, c.actor, K.get(kind), rec_id, body if body is not None else {}, c.base_url))


def _shown(c, tx, kind, rec_id, answer):
    """A write's answer that carries the record is also a view of it (#103 R107 (1)): recorded in the write's transaction.
    An answer that is only the record's number (an application acting for a person, a job) shows nothing to record."""
    from ...audit import reads as audited
    if isinstance(answer, dict) and len(answer) > 1:
        audited.written_answer(c, tx, [(kind.id, rec_id)])
    return answer


@router.post("/{kind:kind}/{rec_id}", status_code=201, summary="Duplicate a record")
def duplicate_record(kind: KindName, rec_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    body = body or {}
    with c.pool.tx() as tx:
        result, _again = RN.run(tx, c.principal, c.settings, c.request.headers.get(RN.HEADER),
                                "POST /api/v2/{kind}/{id} %s %d" % (kind, rec_id), c.principal.team_id, body,
                                lambda: {"status": 201, "kind": kind,
                                         "id": S.duplicate(tx, c.principal, c.actor, K.get(kind), rec_id, body)},
                                lambda r: _still_opens(tx, c, r))
        if not _again:
            # #103 R107 (1): a duplicate reads the whole record, its body, fields, steps and links, into a copy the person
            # now holds, so it is a view of the source, saved in the same transaction as the copy
            from ...audit import reads as audited
            audited.written_answer(c, tx, [(K.get(kind).id, rec_id)])
    return _created(c, "%s/%d" % (kind, result["id"]))


@router.delete("/{kind:kind}/{rec_id}", status_code=204, summary="Delete (soft)")
def delete_record(kind: KindName, rec_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        S.delete(tx, c.principal, c.actor, K.get(kind), rec_id)
    return Response(status_code=204)


# ------------------------------------------------------------------------------------------- tags
@router.get("/{kind:kind}/{rec_id}/tags", summary="List a record's tags")
def list_tags(kind: KindName, rec_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return subs.list_tags(tx, c.principal, K.get(kind), rec_id)


@router.post("/{kind:kind}/{rec_id}/tags", status_code=201, summary="Add a tag")
@acts_for
def add_tag(kind: KindName, rec_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        tid = subs.add_tag(tx, c.principal, c.actor, K.get(kind), rec_id, body or {})
    return _created(c, "%s/%d/tags/%d" % (kind, rec_id, tid))


@router.delete("/{kind:kind}/{rec_id}/tags/{tag_id}", status_code=204, summary="Remove a tag")
def remove_tag(kind: KindName, rec_id: int, tag_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        subs.remove_tag(tx, c.principal, c.actor, K.get(kind), rec_id, tag_id)
    return Response(status_code=204)


# ---------------------------------------------------------------------------------------- steps
@router.get("/{kind:kind}/{rec_id}/steps", summary="List steps")
def list_steps(kind: KindName, rec_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return subs.steps(tx, c.principal, K.get(kind), rec_id)


@router.post("/{kind:kind}/{rec_id}/steps", status_code=201, summary="Add a step")
def add_step(kind: KindName, rec_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    body = body or {}
    with c.pool.tx() as tx:
        result, _again = RN.run(tx, c.principal, c.settings, c.request.headers.get(RN.HEADER),
                                "POST /api/v2/{kind}/{id}/steps %s %d" % (kind, rec_id), c.principal.team_id, body,
                                lambda: {"status": 201, "kind": kind, "id": rec_id, "sub": "steps",
                                         "sub_id": subs.add_step(tx, c.principal, c.actor, K.get(kind), rec_id, body)},
                                lambda r: _still_opens(tx, c, r))
    return _created(c, "%s/%d/steps/%d" % (kind, rec_id, result["sub_id"]))


@router.patch("/{kind:kind}/{rec_id}/steps/{step_id}", summary="Edit, finish, lock or reschedule a step")
def edit_step(kind: KindName, rec_id: int, step_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return _shown(c, tx, K.get(kind), rec_id, subs.edit_step(tx, c.principal, c.actor, K.get(kind), rec_id, step_id, body or {}))


@router.delete("/{kind:kind}/{rec_id}/steps/{step_id}", status_code=204, summary="Delete a step")
def delete_step(kind: KindName, rec_id: int, step_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        subs.delete_step(tx, c.principal, c.actor, K.get(kind), rec_id, step_id)
    return Response(status_code=204)


# ------------------------------------------------------------------------------------- comments
@router.get("/{kind:kind}/{rec_id}/comments", summary="List comments")
@acts_for
def list_comments(kind: KindName, rec_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return subs.comments(tx, c.principal, K.get(kind), rec_id)


@router.post("/{kind:kind}/{rec_id}/comments", status_code=201, summary="Add a comment")
@acts_for
@for_jobs
def add_comment(kind: KindName, rec_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    body = body or {}
    with c.pool.tx() as tx:
        result, _again = RN.run(tx, c.principal, c.settings, c.request.headers.get(RN.HEADER),
                                "POST /api/v2/{kind}/{id}/comments %s %d" % (kind, rec_id), c.principal.team_id, body,
                                lambda: {"status": 201, "kind": kind, "id": rec_id, "sub": "comments",
                                         "sub_id": subs.add_comment(tx, c.principal, c.actor, K.get(kind), rec_id, body)},
                                lambda r: _still_opens(tx, c, r))
    return _created(c, "%s/%d/comments/%d" % (kind, rec_id, result["sub_id"]))


@router.get("/{kind:kind}/{rec_id}/comments/{comment_id}", summary="Read one comment")
def get_comment(kind: KindName, rec_id: int, comment_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return subs.get_comment(tx, c.principal, K.get(kind), rec_id, comment_id)


@router.patch("/{kind:kind}/{rec_id}/comments/{comment_id}", summary="Edit own comment")
def edit_comment(kind: KindName, rec_id: int, comment_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return _shown(c, tx, K.get(kind), rec_id, subs.edit_comment(tx, c.principal, c.actor, K.get(kind), rec_id, comment_id, body or {}))


@router.delete("/{kind:kind}/{rec_id}/comments/{comment_id}", status_code=204, summary="Delete own comment")
def delete_comment(kind: KindName, rec_id: int, comment_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        subs.delete_comment(tx, c.principal, c.actor, K.get(kind), rec_id, comment_id)
    return Response(status_code=204)


# ------------------------------------------------------------------------------------ revisions
@router.get("/{kind:kind}/{rec_id}/revisions", summary="List body revisions")
def list_revisions(kind: KindName, rec_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return subs.revisions(tx, c.principal, K.get(kind), rec_id)


@router.get("/{kind:kind}/{rec_id}/revisions/{rev_id}", summary="Read one revision")
def get_revision(kind: KindName, rec_id: int, rev_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return subs.revision(tx, c.principal, K.get(kind), rec_id, rev_id)


@router.patch("/{kind:kind}/{rec_id}/revisions/{rev_id}", summary="Restore a revision as the current body")
def restore_revision(kind: KindName, rec_id: int, rev_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return _shown(c, tx, K.get(kind), rec_id, subs.restore_revision(tx, c.principal, c.actor, K.get(kind), rec_id, rev_id, body or {}, c.base_url))


# -------------------------------------------------------------------------------------- uploads
@router.get("/{kind:kind}/{rec_id}/uploads", summary="List attachments")
@acts_for
def list_uploads(kind: KindName, rec_id: int, request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return subs.uploads(tx, c.principal, K.get(kind), rec_id, request.query_params.get("state"))


# ---------------------------------------------------------------------------------------- links
@router.get("/{kind:kind}/{rec_id}/{links:links}", summary="List links to experiments or resources")
def list_links(kind: KindName, rec_id: int, links: LinkName, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return subs.links(tx, c.principal, K.get(kind), rec_id, links[:-6])


@router.post("/{kind:kind}/{rec_id}/{links:links}", status_code=201, summary="Link (body form, which 2.x answers with 500)")
def add_link_body(kind: KindName, rec_id: int, links: LinkName, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        subs.add_link(tx, c.principal, c.actor, K.get(kind), rec_id, links[:-6], None, body or {})
    return _created(c, "%s/%d/%s" % (kind, rec_id, links))


@router.post("/{kind:kind}/{rec_id}/items_links/{target_id}", status_code=201, summary="Link to an item")
@acts_for
def add_item_link(kind: KindName, rec_id: int, target_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    return add_link(kind, rec_id, "items_links", target_id, c, body)


@router.post("/{kind:kind}/{rec_id}/{links:links}/{target_id}", status_code=201, summary="Link to a record")
def add_link(kind: KindName, rec_id: int, links: LinkName, target_id: int, c: Ctx = Depends(ctx),
             body: Any = Body(None)):
    with c.pool.tx() as tx:
        subs.add_link(tx, c.principal, c.actor, K.get(kind), rec_id, links[:-6], target_id, body or {})
    return _created(c, "%s/%d/%s/%d" % (kind, rec_id, links, target_id))


@router.delete("/{kind:kind}/{rec_id}/{links:links}/{target_id}", status_code=204, summary="Remove a link")
def remove_link(kind: KindName, rec_id: int, links: LinkName, target_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        subs.remove_link(tx, c.principal, c.actor, K.get(kind), rec_id, links[:-6], target_id)
    return Response(status_code=204)
