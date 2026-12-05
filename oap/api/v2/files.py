# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Uploads and downloads, exports (format= on a record list or a record, and the export queue) and import.

Multipart bodies are parsed by FastAPI into a spooled temporary file; the bytes are then copied into
the content-addressed store with the hash computed during the copy (so equal bytes are stored
once), before the transaction.
"""
from typing import Any, Literal, Optional

from fastapi import APIRouter, Body, Depends, File, Form, Request, Response, UploadFile
from fastapi.responses import StreamingResponse

from ... import errors
from ...exports import importer, queue as exq, render
from ...files import filetype
from ...files import store as fstore
from ...files import uploads as U
from ...records import kinds as K
from ...records import request_numbers as RN
from .. import convertors  # noqa: F401
from ..deps import Ctx, acts_for, ctx, lock_open

router = APIRouter(tags=["files"])
KindName = Literal["experiments", "items", "experiments_templates", "items_types"]


def _chunks(upload: UploadFile):
    fh = upload.file
    fh.seek(0)
    return iter(lambda: fh.read(fstore.CHUNK), b"")


def _kept_type(upload: UploadFile):
    """SE13 (V5.2.2): the type kept is decided from the file's own first bytes and its name, never the type the
    sender stated; a name claiming a signed type over other bytes is refused (415) before anything is stored."""
    fh = upload.file
    fh.seek(0)
    head = fh.read(filetype.HEAD)
    fh.seek(0)
    return filetype.decide(upload.filename, head)


def _stored(c: Ctx, upload: UploadFile):
    with c.pool.tx(readonly=True) as tx:
        limit = U.max_bytes(tx)
    return U.put_stream(c.settings, _chunks(upload), limit)


def _stream(c: Ctx, up):
    st = fstore.for_settings(c.settings)
    try:
        fh = st.open(bytes(up["sha256"]))
    except FileNotFoundError:
        raise errors.OAPError(404, "The file is missing from the store.", "the blob check reports it")
    return StreamingResponse(fstore.iter_file(fh), media_type=up["mime"] or "application/octet-stream",
                             headers=U.download_headers(up))


# --------------------------------------------------------------------------------------- uploads
@router.post("/api/v2/{kind:kind}/{rec_id}/uploads", status_code=201, summary="Attach a file")
@acts_for
def add_upload(kind: KindName, rec_id: int, c: Ctx = Depends(ctx), file: UploadFile = File(...),
               comment: Optional[str] = Form(None)):
    with c.pool.tx(readonly=True) as tx:
        U.may_add(tx, c.principal, K.get(kind), rec_id)
    mime = _kept_type(file)
    sha, size = _stored(c, file)
    content = {"sha256": sha.hex(), "size": size, "name": file.filename, "type": file.content_type, "comment": comment}
    with c.pool.tx() as tx:
        uid = RN.create_once(c, tx, "POST /api/v2/{kind}/{id}/uploads %s %d" % (kind, rec_id), c.principal.team_id, content,
                             lambda: U.add(tx, c.settings, c.principal, c.actor, K.get(kind), rec_id, file.filename,
                                           mime, sha, size, comment=comment or None),
                             lambda i: U.for_download(tx, c.principal, K.get(kind), rec_id, i))
    return Response(status_code=201, headers={"Location": c.location("%s/%d/uploads/%d" % (kind, rec_id, uid))})


@router.get("/api/v2/{kind:kind}/{rec_id}/uploads/{upload_id}", summary="Read an attachment, or its bytes")
@acts_for
def get_upload(kind: KindName, rec_id: int, upload_id: int, request: Request, c: Ctx = Depends(ctx)):
    binary = request.query_params.get("format") == "binary"
    with c.pool.tx(readonly=True) as tx:
        up = U.for_download(tx, c.principal, K.get(kind), rec_id, upload_id)
        if not binary:
            row = U.subs._record(tx, c.principal, K.get(kind), rec_id, right="r", for_update=False)
            return U.shape(tx, row, upload_id)
    return _stream(c, up)


@router.post("/api/v2/{kind:kind}/{rec_id}/uploads/{upload_id}", status_code=201,
             summary="Replace a file with a new version")
def replace_upload(kind: KindName, rec_id: int, upload_id: int, c: Ctx = Depends(ctx), file: UploadFile = File(...),
                   action: str = Form("replace")):
    if action != "replace":
        raise errors.bad("Invalid action")
    with c.pool.tx(readonly=True) as tx:
        try:
            U.may_replace(tx, c.principal, K.get(kind), rec_id, upload_id)
        except errors.OAPError as ex:
            # A repeat under a request number finds the version it replaced already gone; the number decides (R37).
            if ex.status != 404 or c.request.headers.get(RN.HEADER) is None:
                raise
    mime = _kept_type(file)
    sha, size = _stored(c, file)
    content = {"sha256": sha.hex(), "size": size, "name": file.filename, "type": file.content_type}
    with c.pool.tx() as tx:
        uid = RN.create_once(c, tx, "POST /api/v2/{kind}/{id}/uploads/{upload_id} %s %d %d" % (kind, rec_id, upload_id),
                             c.principal.team_id, content,
                             lambda: U.replace(tx, c.settings, c.principal, c.actor, K.get(kind), rec_id, upload_id,
                                               file.filename, mime, sha, size),
                             lambda i: U.for_download(tx, c.principal, K.get(kind), rec_id, i))
    return Response(status_code=201, headers={"Location": c.location("%s/%d/uploads/%d" % (kind, rec_id, uid))})


@router.patch("/api/v2/{kind:kind}/{rec_id}/uploads/{upload_id}", summary="Describe or rename an attachment")
def edit_upload(kind: KindName, rec_id: int, upload_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        from ...audit import reads as audited
        answer = U.edit(tx, c.principal, c.actor, K.get(kind), rec_id, upload_id, body or {})
        if isinstance(answer, dict) and len(answer) > 1:       # #103 R107 (1): the answer shows the attachment's record
            audited.written_answer(c, tx, [(K.get(kind).id, rec_id)])
        return answer


@router.delete("/api/v2/{kind:kind}/{rec_id}/uploads/{upload_id}", status_code=204,
               summary="Remove an attachment")
def delete_upload(kind: KindName, rec_id: int, upload_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        U.remove(tx, c.principal, c.actor, K.get(kind), rec_id, upload_id)
    return Response(status_code=204)


@router.get("/app/download.php", summary="Compatibility download for links inside migrated bodies")
def compat_download(f: str, c: Ctx = Depends(ctx), name: Optional[str] = None, storage: Optional[str] = None):
    with c.pool.tx(readonly=True) as tx:
        up = U.by_storage_name(tx, c.principal, f)
    c.disclosed([(up["kind_id"], up["record_id"])])        # #103 R107: the record the file belongs to
    return _stream(c, up)


# --------------------------------------------------------------------------------------- exports
@router.post("/api/v2/exports", status_code=201, summary="Queue an export")
@lock_open
def queue_export(c: Ctx = Depends(ctx), body: Any = Body(None)):
    from ...audit import access
    with c.pool.tx() as tx:
        eid = exq.create(tx, c.principal, c.actor, body or {})
        # #103 R107 (1): a queued export's creation is recorded, with every record it names, in the same transaction
        access.write(tx, c.actor, "read.act_for" if c.principal.acting else "read.access", "export",
                     _export_records(tx.val("SELECT params FROM oap.exports WHERE id = :i", i=eid)),
                     route="POST /api/v2/exports", extra={"export_id": eid})
    return Response(status_code=201, headers={"Location": c.location("exports/%d" % eid)})


def _export_records(params):
    from ...records import kinds as K
    return [(K.get(code).id, int(i)) for code, ids in sorted(((params or {}).get("ids") or {}).items()) for i in ids]


@router.get("/api/v2/exports/{export_id}", summary="Export status or file")
def get_export(export_id: int, request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        row = exq.get(tx, c.principal, export_id)
        if request.query_params.get("format") == "binary" and row["state"] == 3 and row["sha256"] is not None:
            # #103 R107 (2): the file holds what its records held when it was made, so each download asks again whether this
            # person may still read every one of them; a record that is closed to them now refuses the whole download.
            exq.check_readable(tx, c.principal, row["params"])
    if request.query_params.get("format") != "binary":
        return exq.shape(row)
    if row["state"] != 3 or row["sha256"] is None:
        raise errors.bad("This export is not ready yet.")
    c.disclosed(_export_records(row["params"]))           # #103 R107: each download names every record the export holds
    fh = fstore.for_settings(c.settings).open(bytes(row["sha256"]))
    return StreamingResponse(fstore.iter_file(fh), media_type=render.MIME[row["format"]],
                             headers={"Content-Disposition": U.disposition(row["real_name"] or "export"),
                                      "X-Content-Type-Options": "nosniff"})


@router.delete("/api/v2/exports/{export_id}", status_code=204, summary="Delete an export")
def delete_export(export_id: int, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        exq.delete(tx, c.settings, c.principal, c.actor, export_id)
    return Response(status_code=204)


# ---------------------------------------------------------------------------------------- import
@router.get("/api/v2/import", summary="What the importer accepts")
def import_limits(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return importer.limits(tx)


@router.post("/api/v2/import", status_code=201, summary="Import a .eln or .csv file")
def do_import(c: Ctx = Depends(ctx), file: UploadFile = File(...), entity_type: Optional[str] = Form(None),
              category: Optional[str] = Form(None), owner: Optional[str] = Form(None),
              canread: Optional[str] = Form(None), canwrite: Optional[str] = Form(None)):
    fh = file.file
    fh.seek(0, 2)
    size = fh.tell()
    opts = {"entity_type": entity_type, "category": category, "owner": owner, "canread": canread, "canwrite": canwrite}
    number = c.request.headers.get(RN.HEADER)
    content = dict(opts, name=file.filename, sha256=_digest(fh) if number is not None else None)
    kind = entity_type or "experiments"
    with c.pool.tx() as tx:
        def make():
            made = []
            fh.seek(0)
            importer.run(tx, c.settings, c.principal, c.actor, file.filename, fh, size, opts, made=made)
            return {"status": 201, "kind": kind, "ids": made}
        result, again = RN.run(tx, c.principal, c.settings, number, "POST /api/v2/import", c.principal.team_id, content,
                               make, lambda r: True)
        n = len(result["ids"])
        if again:
            # One result for the whole request, limited to the items that person can still open (#103 R37).
            n = sum(1 for i in result["ids"] if _opens(tx, c, result["kind"], i))
            if n == 0:
                raise errors.not_found()
    # as in 2.x, import answers 201 with the number of records created in the id position.
    return Response(status_code=201, headers={"Location": c.location("import/%d" % n)})


def _digest(fh):
    import hashlib
    h = hashlib.sha256()
    fh.seek(0)
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk)
    fh.seek(0)
    return h.hexdigest()


def _opens(tx, c, kind, rec_id):
    from ...perms import engine
    from ...records import service as S
    row = S.fetch(tx, c.principal, K.get(kind), int(rec_id), full=False, for_update=False)
    return row is not None and row["state"] != 3 and not engine.out_of_reach(c.principal, row) \
        and engine.check(c.principal, row, engine.READ)


def export_response(c: Ctx, tx, kind, rows_or_ids, fmt, single=False, changelog=True):
    """The answer to a record list or a record with format= (synchronous up to 500 records)."""
    headers_ = {"X-Content-Type-Options": "nosniff"}
    if fmt in render.ARCHIVES:
        # written to a temporary file and sent on in pieces, never held in memory whole (F-003)
        fh, name = render.render(tx, c.settings, c.principal, kind, rows_or_ids, fmt, c.base_url, single=single,
                                 changelog=changelog, to_file=True)
        size = fh.seek(0, 2)
        fh.seek(0)
        headers_.update({"Content-Disposition": U.disposition(name), "Content-Length": str(size)})
        return StreamingResponse(render.chunks(fh), media_type=render.MIME[fmt], headers=headers_)
    data, name = render.render(tx, c.settings, c.principal, kind, rows_or_ids, fmt, c.base_url, single=single,
                               changelog=changelog)
    headers_["Content-Disposition"] = U.disposition(name)
    return Response(content=data, media_type=render.MIME[fmt], headers=headers_)
